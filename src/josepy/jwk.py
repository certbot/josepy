"""JSON Web Key."""

import abc
import functools
import json
import logging
import math
from typing import (
    Any,
    Callable,
    Dict,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
    Type,
    Union,
    cast,
)

import cryptography.exceptions
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

import josepy.util
from josepy import errors, json_util, util

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # pragma: no cover
    # cryptography < 47 has no ML-DSA support at all.
    mldsa = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

_PRIVATE_KEY_MEMBERS = frozenset(("d", "p", "q", "dp", "dq", "qi", "oth", "priv"))
"""Private key members: RSA and EC (RFC 7518, sections 6.2.2 and 6.3.2) and
AKP (RFC 9964)."""


@functools.lru_cache(maxsize=None)
def mldsa_supported() -> bool:
    """Whether the installed ``cryptography`` can use ML-DSA keys.

    ML-DSA needs a version of ``cryptography`` with the
    :mod:`~cryptography.hazmat.primitives.asymmetric.mldsa` module, built
    against a backend that implements ML-DSA. When this returns ``False``,
    `JWKAKP` keys for ML-DSA cannot be loaded, the ML-DSA JWS algorithms
    raise :class:`josepy.errors.Error` when signing, and verification with
    them returns ``False``.

    """
    if mldsa is None:  # pragma: no cover
        return False
    try:
        # Unsupported backends raise UnsupportedAlgorithm before looking at
        # the input; supported ones reject the empty key with ValueError.
        mldsa.MLDSA44PublicKey.from_public_bytes(b"")
    except cryptography.exceptions.UnsupportedAlgorithm:
        return False
    except ValueError:
        pass
    return True


class _MLDSAParams(NamedTuple):
    """One ML-DSA parameter set (RFC 9964 section 5, FIPS 204 table 2)."""

    alg: str
    pub_len: int
    sig_len: int
    public_cls: Any
    private_cls: Any

    @property
    def key_types(self) -> Tuple[Any, ...]:
        return tuple(cls for cls in (self.public_cls, self.private_cls) if cls is not None)


#: Length of the ML-DSA private key seed, which is what AKP "priv" holds.
_MLDSA_SEED_LEN = 32

_MLDSA_PARAMS: Dict[str, _MLDSAParams] = {
    alg: _MLDSAParams(
        alg=alg,
        pub_len=pub_len,
        sig_len=sig_len,
        public_cls=getattr(mldsa, prefix + "PublicKey", None),
        private_cls=getattr(mldsa, prefix + "PrivateKey", None),
    )
    for alg, pub_len, sig_len, prefix in (
        ("ML-DSA-44", 1312, 2420, "MLDSA44"),
        ("ML-DSA-65", 1952, 3309, "MLDSA65"),
        ("ML-DSA-87", 2592, 4627, "MLDSA87"),
    )
}


class JWK(json_util.TypedJSONObjectWithFields, metaclass=abc.ABCMeta):
    """JSON Web Key."""

    type_field_name = "kty"
    TYPES: Dict[str, Type["JWK"]] = {}
    cryptography_key_types: Tuple[Type[Any], ...] = ()
    """Subclasses should override."""

    required: Sequence[str] = NotImplemented
    """Required members of public key's representation as defined by JWK/JWA."""

    _thumbprint_json_dumps_params: Dict[str, Union[Optional[int], Sequence[str], bool]] = {
        # "no whitespace or line breaks before or after any syntactic
        # elements"
        "indent": None,
        "separators": (",", ":"),
        # "members ordered lexicographically by the Unicode [UNICODE]
        # code points of the member names"
        "sort_keys": True,
    }
    key: Any

    def thumbprint(
        self, hash_function: Callable[[], hashes.HashAlgorithm] = hashes.SHA256
    ) -> bytes:
        """Compute JWK Thumbprint.

        https://tools.ietf.org/html/rfc7638

        :returns: bytes

        """
        digest = hashes.Hash(hash_function(), backend=default_backend())
        digest.update(
            json.dumps(
                {k: v for k, v in self.to_json().items() if k in self.required},
                **self._thumbprint_json_dumps_params,  # type: ignore[arg-type]
            ).encode()
        )
        return digest.finalize()

    @classmethod
    def from_public_json(cls, jobj: Any) -> "JWK":
        """Deserialize a JWK that must be a public key.

        Use this instead of :meth:`from_json` for a key from untrusted input
        where only a public key is expected, such as the "jwk" JWS header
        (RFC 7515, section 4.1.3) or the key in an ACME account request.
        Building a private key takes time that grows with its size, so
        private key members are refused before any key is built. Symmetric
        ("oct") keys have no public form and are decoded as usual.

        :raises josepy.errors.DeserializationError: if ``jobj`` contains
            private key members

        """
        if isinstance(jobj, Mapping) and not _PRIVATE_KEY_MEMBERS.isdisjoint(jobj):
            raise errors.DeserializationError(
                "Expected a public key, found private key members: {0}".format(
                    ", ".join(sorted(_PRIVATE_KEY_MEMBERS.intersection(jobj)))
                )
            )
        return cast(JWK, cls.from_json(jobj))

    @abc.abstractmethod
    def public_key(self) -> "JWK":  # pragma: no cover
        """Generate JWK with public key.

        For symmetric cryptosystems, this would return ``self``.

        """
        raise NotImplementedError()

    @classmethod
    def _load_cryptography_key(
        cls, data: bytes, password: Optional[bytes] = None, backend: Optional[Any] = None
    ) -> Any:
        backend = default_backend() if backend is None else backend
        exceptions = {}

        # private key?
        loader_private: Any
        for loader_private in (
            serialization.load_pem_private_key,
            serialization.load_der_private_key,
        ):
            try:
                return loader_private(data, password, backend)
            except (ValueError, TypeError, cryptography.exceptions.UnsupportedAlgorithm) as error:
                exceptions[str(loader_private)] = error

        # public key?
        loader_public: Any
        for loader_public in (serialization.load_pem_public_key, serialization.load_der_public_key):
            try:
                return loader_public(data, backend)
            except (ValueError, cryptography.exceptions.UnsupportedAlgorithm) as error:
                exceptions[str(loader_public)] = error

        # no luck
        raise errors.Error("Unable to deserialize key: {0}".format(exceptions))

    @classmethod
    def load(
        cls, data: bytes, password: Optional[bytes] = None, backend: Optional[Any] = None
    ) -> "JWK":
        """Load serialized key as JWK.

        :param str data: Public or private key serialized as PEM or DER.
        :param str password: Optional password.
        :param backend: A `.PEMSerializationBackend` and
            `.DERSerializationBackend` provider.

        :raises errors.Error: if unable to deserialize, or unsupported
            JWK algorithm

        :returns: JWK of an appropriate type.
        :rtype: `JWK`

        """
        try:
            key = cls._load_cryptography_key(data, password, backend)
        except errors.Error as error:
            logger.debug("Loading symmetric key, asymmetric failed: %s", error)
            return JWKOct(key=data)

        if cls.typ is not NotImplemented and not isinstance(key, cls.cryptography_key_types):
            raise errors.Error(
                "Unable to deserialize {0} into {1}".format(key.__class__, cls.__class__)
            )
        for jwk_cls in cls.TYPES.values():
            if isinstance(key, jwk_cls.cryptography_key_types):
                return jwk_cls(key=key)
        raise errors.Error("Unsupported algorithm: {0}".format(key.__class__))


@JWK.register
class JWKOct(JWK):
    """Symmetric JWK."""

    typ = "oct"
    __slots__ = ("key",)
    required = ("k", JWK.type_field_name)
    key: bytes

    def fields_to_partial_json(self) -> Dict[str, str]:
        # TODO: An "alg" member SHOULD also be present to identify the
        # algorithm intended to be used with the key, unless the
        # application uses another means or convention to determine
        # the algorithm used.
        return {"k": json_util.encode_b64jose(self.key)}

    @classmethod
    def fields_from_json(cls, jobj: Mapping[str, Any]) -> "JWKOct":
        return cls(key=json_util.decode_b64jose(jobj["k"]))

    def public_key(self) -> "JWKOct":
        return self


@JWK.register
class JWKRSA(JWK):
    """RSA JWK.

    :ivar key: :class:`~cryptography.hazmat.primitives.asymmetric.rsa.RSAPrivateKey`
        or :class:`~cryptography.hazmat.primitives.asymmetric.rsa.RSAPublicKey` wrapped
        in :class:`~josepy.util.ComparableRSAKey`

    """

    typ = "RSA"
    cryptography_key_types = (rsa.RSAPublicKey, rsa.RSAPrivateKey)
    __slots__ = ("key",)
    required = ("e", JWK.type_field_name, "n")
    key: josepy.util.ComparableRSAKey

    max_private_key_bits: int = 8192
    """Largest modulus, in bits, that :meth:`fields_from_json` accepts for a
    private key. Building and checking an RSA private key takes time that
    grows quickly with its size, so this bounds the cost of decoding
    untrusted input. It applies to every JWK decode, including trusted key
    files; set it higher on this class to load larger private keys. Public
    keys and :meth:`JWK.load` are not limited."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        if "key" in kwargs and not isinstance(kwargs["key"], util.ComparableRSAKey):
            kwargs["key"] = util.ComparableRSAKey(kwargs["key"])
        super().__init__(*args, **kwargs)

    @classmethod
    def _encode_param(cls, data: int) -> str:
        """Encode Base64urlUInt.
        :type data: long
        :rtype: unicode
        """
        length = max(data.bit_length(), 8)  # decoding 0
        length = math.ceil(length / 8)
        return json_util.encode_b64jose(data.to_bytes(byteorder="big", length=length))

    @classmethod
    def _decode_param(cls, data: str) -> int:
        """Decode Base64urlUInt."""
        try:
            binary = json_util.decode_b64jose(data)
            if not binary:
                raise errors.DeserializationError()
            return int.from_bytes(binary, byteorder="big")
        except ValueError:  # invalid literal for long() with base 16
            raise errors.DeserializationError()

    def public_key(self) -> "JWKRSA":
        return type(self)(key=self.key.public_key())

    @classmethod
    def fields_from_json(cls, jobj: Mapping[str, Any]) -> "JWKRSA":
        n, e = (cls._decode_param(jobj[x]) for x in ("n", "e"))
        public_numbers = rsa.RSAPublicNumbers(e=e, n=n)

        # public key
        if "d" not in jobj:
            return cls(key=public_numbers.public_key(default_backend()))

        # private key
        if n.bit_length() > cls.max_private_key_bits:
            raise errors.DeserializationError(
                "RSA private keys larger than {0} bits are not supported; "
                "see JWKRSA.max_private_key_bits".format(cls.max_private_key_bits)
            )
        d = cls._decode_param(jobj["d"])
        if (
            "p" in jobj
            or "q" in jobj
            or "dp" in jobj
            or "dq" in jobj
            or "qi" in jobj
            or "oth" in jobj
        ):
            # "If the producer includes any of the other private
            # key parameters, then all of the others MUST be
            # present, with the exception of "oth", which MUST
            # only be present when more than two prime factors
            # were used."
            (
                p,
                q,
                dp,
                dq,
                qi,
            ) = all_params = tuple(jobj.get(x) for x in ("p", "q", "dp", "dq", "qi"))
            if tuple(param for param in all_params if param is None):
                raise errors.Error("Some private parameters are missing: {0}".format(all_params))
            p, q, dp, dq, qi = tuple(cls._decode_param(str(x)) for x in all_params)
            # Checking a prime costs more the larger it is, so a key with one
            # large and one small prime would get around the size bound above.
            if max(p.bit_length(), q.bit_length()) > n.bit_length() // 2 + 16:
                raise errors.DeserializationError(
                    "RSA private keys with unbalanced primes are not supported"
                )

            # TODO: check for oth
        else:
            # Recovering p and q from d alone can take a long time for crafted
            # input (for example a prime n), with no useful bound on the cost.
            raise errors.DeserializationError(
                "RSA private keys without the CRT members (p, q, dp, dq, qi) are not supported"
            )

        key = rsa.RSAPrivateNumbers(p, q, d, dp, dq, qi, public_numbers).private_key(
            default_backend()
        )

        return cls(key=key)

    def fields_to_partial_json(self) -> Dict[str, Any]:
        if isinstance(self.key._wrapped, rsa.RSAPublicKey):
            numbers = self.key.public_numbers()
            params = {
                "n": numbers.n,
                "e": numbers.e,
            }
        else:  # rsa.RSAPrivateKey
            private = self.key.private_numbers()
            public = self.key.public_key().public_numbers()
            params = {
                "n": public.n,
                "e": public.e,
                "d": private.d,
                "p": private.p,
                "q": private.q,
                "dp": private.dmp1,
                "dq": private.dmq1,
                "qi": private.iqmp,
            }
        return {key: self._encode_param(value) for key, value in params.items()}


@JWK.register
class JWKEC(JWK):
    """EC JWK.

    :ivar key: :class:`~cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePrivateKey`
        or :class:`~cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePublicKey` wrapped
        in :class:`~josepy.util.ComparableECKey`

    """

    typ = "EC"
    __slots__ = ("key",)
    cryptography_key_types = (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)
    required = ("crv", JWK.type_field_name, "x", "y")
    key: josepy.util.ComparableECKey

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        if "key" in kwargs and not isinstance(kwargs["key"], util.ComparableECKey):
            kwargs["key"] = util.ComparableECKey(kwargs["key"])
        super().__init__(*args, **kwargs)

    @classmethod
    def _encode_param(cls, data: int, length: int) -> str:
        """Encode Base64urlUInt.
        :type data: long
        :type key_size: long
        :rtype: unicode
        """
        return json_util.encode_b64jose(data.to_bytes(byteorder="big", length=length))

    @classmethod
    def _decode_param(cls, data: str, name: str, valid_length: int) -> int:
        """Decode Base64urlUInt."""
        try:
            binary = json_util.decode_b64jose(data)
            if len(binary) != valid_length:
                raise errors.DeserializationError(
                    f'Expected parameter "{name}" to be {valid_length} bytes '
                    f"after base64-decoding; got {len(binary)} bytes instead"
                )
            return int.from_bytes(binary, byteorder="big")
        except ValueError:  # invalid literal for long() with base 16
            raise errors.DeserializationError()

    @classmethod
    def _curve_name_to_crv(cls, curve_name: str) -> str:
        if curve_name == "secp256r1":
            return "P-256"
        if curve_name == "secp384r1":
            return "P-384"
        if curve_name == "secp521r1":
            return "P-521"
        raise errors.SerializationError()

    @classmethod
    def _crv_to_curve(cls, crv: str) -> ec.EllipticCurve:
        # crv is case-sensitive
        if crv == "P-256":
            return ec.SECP256R1()
        if crv == "P-384":
            return ec.SECP384R1()
        if crv == "P-521":
            return ec.SECP521R1()
        raise errors.DeserializationError()

    @classmethod
    def expected_length_for_curve(cls, curve: ec.EllipticCurve) -> int:
        if isinstance(curve, ec.SECP256R1):
            return 32
        elif isinstance(curve, ec.SECP384R1):
            return 48
        elif isinstance(curve, ec.SECP521R1):
            return 66
        raise ValueError(f"Unexpected curve: {curve}")

    def fields_to_partial_json(self) -> Dict[str, Any]:
        params = {}
        if isinstance(self.key._wrapped, ec.EllipticCurvePublicKey):
            public = self.key.public_numbers()
        elif isinstance(self.key._wrapped, ec.EllipticCurvePrivateKey):
            private = self.key.private_numbers()
            public = self.key.public_key().public_numbers()
            params["d"] = private.private_value
        else:
            raise errors.SerializationError(
                "Supplied key is neither of type EllipticCurvePublicKey "
                "nor EllipticCurvePrivateKey"
            )
        params["x"] = public.x
        params["y"] = public.y
        params = {
            key: self._encode_param(value, self.expected_length_for_curve(public.curve))
            for key, value in params.items()
        }
        params["crv"] = self._curve_name_to_crv(public.curve.name)
        return params

    @classmethod
    def fields_from_json(cls, jobj: Mapping[str, Any]) -> "JWKEC":
        curve = cls._crv_to_curve(jobj["crv"])
        expected_length = cls.expected_length_for_curve(curve)
        x, y = (cls._decode_param(jobj[n], n, expected_length) for n in ("x", "y"))
        public_numbers = ec.EllipticCurvePublicNumbers(x=x, y=y, curve=curve)

        # private key
        if "d" not in jobj:
            return cls(key=public_numbers.public_key(default_backend()))

        # private key
        d = cls._decode_param(jobj["d"], "d", expected_length)
        key = ec.EllipticCurvePrivateNumbers(d, public_numbers).private_key(default_backend())
        return cls(key=key)

    def public_key(self) -> "JWKEC":
        # Unlike RSAPrivateKey, EllipticCurvePrivateKey does not contain public_key()
        if hasattr(self.key, "public_key"):
            key = self.key.public_key()
        else:
            key = self.key.public_numbers().public_key(default_backend())
        return type(self)(key=key)


@JWK.register
class JWKAKP(JWK):
    """Algorithm Key Pair (AKP) JWK, as defined by RFC 9964.

    Only the ML-DSA algorithms (``ML-DSA-44``, ``ML-DSA-65`` and
    ``ML-DSA-87``) are supported. The ``alg`` member is required for AKP
    keys and is derived from the type of the wrapped key. Private keys are
    serialized as the 32-byte ML-DSA seed, as RFC 9964 requires.

    Using this class requires a ``cryptography`` installation with ML-DSA
    support; see `mldsa_supported`.

    :ivar key: An ML-DSA private or public key from
        :mod:`cryptography.hazmat.primitives.asymmetric.mldsa`, wrapped in
        :class:`~josepy.util.ComparableMLDSAKey`

    """

    typ = "AKP"
    __slots__ = ("key",)
    cryptography_key_types = tuple(
        cls for params in _MLDSA_PARAMS.values() for cls in params.key_types
    )
    required = ("alg", JWK.type_field_name, "pub")
    key: josepy.util.ComparableMLDSAKey

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        if "key" in kwargs and not isinstance(kwargs["key"], util.ComparableMLDSAKey):
            kwargs["key"] = util.ComparableMLDSAKey(kwargs["key"])
        super().__init__(*args, **kwargs)
        self._params_for_key(self.key._wrapped)

    @classmethod
    def _params_for_alg(cls, alg: str) -> _MLDSAParams:
        """Get the parameter set of an ML-DSA ``alg``.

        :raises errors.Error: if ``alg`` isn't an ML-DSA algorithm, or the
            installed ``cryptography`` doesn't support ML-DSA.

        """
        if alg not in _MLDSA_PARAMS:
            raise errors.Error("Unsupported AKP algorithm: {0!r}".format(alg))
        if not mldsa_supported():
            raise errors.Error(
                "{0} requires a cryptography build with ML-DSA support (cryptography "
                ">= 47 built against AWS-LC or BoringSSL, or cryptography >= 48 "
                "with OpenSSL >= 3.5)".format(alg)
            )
        return _MLDSA_PARAMS[alg]

    @classmethod
    def _params_for_key(cls, key: Any) -> _MLDSAParams:
        """Get the parameter set of an unwrapped ``cryptography`` ML-DSA key.

        :raises errors.SerializationError: if ``key`` isn't an ML-DSA key.

        """
        for params in _MLDSA_PARAMS.values():
            if isinstance(key, params.key_types):
                return params
        raise errors.SerializationError(
            "Supplied key is not an ML-DSA key: {0}".format(key.__class__)
        )

    @property
    def alg(self) -> str:
        """The JWS algorithm name of this key, e.g. ``"ML-DSA-65"``."""
        return self._params_for_key(self.key._wrapped).alg

    def public_key(self) -> "JWKAKP":
        return type(self)(key=self.key.public_key())

    def fields_to_partial_json(self) -> Dict[str, Any]:
        wrapped: Any = self.key._wrapped
        public: Any = self.key.public_key()._wrapped
        params = self._params_for_key(wrapped)
        jobj = {"alg": params.alg, "pub": json_util.encode_b64jose(public.public_bytes_raw())}
        if isinstance(wrapped, params.private_cls):
            jobj["priv"] = json_util.encode_b64jose(wrapped.private_bytes_raw())
        return jobj

    @classmethod
    def fields_from_json(cls, jobj: Mapping[str, Any]) -> "JWKAKP":
        for member in ("alg", "pub", "priv"):
            if member not in jobj:
                if member in cls.required:
                    raise errors.DeserializationError(
                        'AKP key is missing required member "{0}"'.format(member)
                    )
            elif not isinstance(jobj[member], str):
                raise errors.DeserializationError(
                    'AKP member "{0}" must be a string'.format(member)
                )
        try:
            params = cls._params_for_alg(jobj["alg"])
        except errors.Error as error:
            raise errors.DeserializationError(error)

        pub = json_util.decode_b64jose(jobj["pub"])
        if len(pub) != params.pub_len:
            raise errors.DeserializationError(
                "AKP pub is {0} bytes, but {1} public keys are {2} bytes".format(
                    len(pub), params.alg, params.pub_len
                )
            )
        try:
            public_key = params.public_cls.from_public_bytes(pub)
        except ValueError as error:
            raise errors.DeserializationError(error)

        if "priv" not in jobj:
            return cls(key=public_key)

        seed = json_util.decode_b64jose(jobj["priv"], size=_MLDSA_SEED_LEN)
        private_key = params.private_cls.from_seed_bytes(seed)
        # RFC 9964 section 7.4: reject keys whose pub and priv don't match.
        if private_key.public_key().public_bytes_raw() != pub:
            raise errors.DeserializationError("AKP pub does not match the key derived from priv")
        return cls(key=private_key)
