"""Minimal dependency-free RSA/X.509 generation for the local MITM CA.

Only the small subset needed by :mod:`api_proxy` is implemented:

* RSA-2048 key generation (probabilistic primes, PKCS#1 v1.5 signatures)
* self-signed CA and host leaf certificates with SAN / KeyUsage / EKU
* PEM encoding accepted by Python's :mod:`ssl` and Android

Keeping this in-tree avoids a native ``cryptography`` dependency, which is
not available in every Windows Python installation.
"""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import math
import secrets
from dataclasses import dataclass
from typing import List, Tuple

# ── DER primitives ───────────────────────────────────────────────────

TAG_BOOLEAN = 0x01
TAG_INTEGER = 0x02
TAG_BIT_STRING = 0x03
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_UTF8 = 0x0C
TAG_SEQUENCE = 0x30
TAG_SET = 0x31
TAG_UTC_TIME = 0x17
TAG_GENERALIZED_TIME = 0x18

OID_RSA = bytes.fromhex("2a864886f70d010101")
OID_SHA256_RSA = bytes.fromhex("2a864886f70d01010b")
OID_CN = bytes.fromhex("550403")
OID_O = bytes.fromhex("55040a")
OID_BASIC_CONSTRAINTS = bytes.fromhex("551d13")
OID_KEY_USAGE = bytes.fromhex("551d0f")
OID_SAN = bytes.fromhex("551d11")
OID_EKU = bytes.fromhex("551d25")
OID_SKI = bytes.fromhex("551d0e")
OID_AKI = bytes.fromhex("551d23")
OID_SERVER_AUTH = bytes.fromhex("2b06010505070301")

SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")

SMALL_PRIMES = (
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67,
    71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139,
    149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223,
    227, 229, 233, 239, 241, 251,
)


def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def der_integer(value: int) -> bytes:
    if value < 0:
        raise ValueError("negative integer")
    if value == 0:
        raw = b"\x00"
    else:
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
    return tlv(TAG_INTEGER, raw)


def der_boolean(value: bool) -> bytes:
    return tlv(TAG_BOOLEAN, b"\xff" if value else b"\x00")


def der_null() -> bytes:
    return b"\x05\x00"


def der_oid(encoded: bytes) -> bytes:
    return tlv(TAG_OID, encoded)


def der_utf8(value: str) -> bytes:
    return tlv(TAG_UTF8, value.encode("utf-8"))


def der_octet(value: bytes) -> bytes:
    return tlv(TAG_OCTET_STRING, value)


def der_bit_string(value: bytes, unused: int = 0) -> bytes:
    return tlv(TAG_BIT_STRING, bytes([unused]) + value)


def der_sequence(*parts: bytes) -> bytes:
    return tlv(TAG_SEQUENCE, b"".join(parts))


def der_set(*parts: bytes) -> bytes:
    return tlv(TAG_SET, b"".join(parts))


def der_utc_time(value: _dt.datetime) -> bytes:
    value = value.astimezone(_dt.timezone.utc)
    if value.year >= 2050:
        text = value.strftime("%Y%m%d%H%M%SZ")
        return tlv(TAG_GENERALIZED_TIME, text.encode("ascii"))
    text = value.strftime("%y%m%d%H%M%SZ")
    return tlv(TAG_UTC_TIME, text.encode("ascii"))


# ── RSA ──────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class RSAKey:
    n: int
    e: int
    d: int
    p: int
    q: int

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8


def _is_probable_prime(candidate: int, rounds: int = 24) -> bool:
    if candidate < 2:
        return False
    for prime in SMALL_PRIMES:
        if candidate == prime:
            return True
        if candidate % prime == 0:
            return False
    exponent = candidate - 1
    shifts = 0
    while exponent % 2 == 0:
        exponent //= 2
        shifts += 1
    for _ in range(rounds):
        base = secrets.randbelow(candidate - 3) + 2
        value = pow(base, exponent, candidate)
        if value in (1, candidate - 1):
            continue
        for _ in range(shifts - 1):
            value = pow(value, 2, candidate)
            if value == candidate - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits: int) -> int:
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if candidate % 65537 == 0:
            continue
        if _is_probable_prime(candidate):
            return candidate


def generate_rsa_key(bits: int = 2048) -> RSAKey:
    if bits < 1024 or bits % 2:
        raise ValueError("RSA size must be an even number >= 1024")
    e = 65537
    half = bits // 2
    while True:
        p = _generate_prime(half)
        q = _generate_prime(half)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) != 1:
            continue
        d = pow(e, -1, phi)
        return RSAKey(n=n, e=e, d=d, p=p, q=q)


def _rsa_public_der(key: RSAKey) -> bytes:
    return der_sequence(der_integer(key.n), der_integer(key.e))


def _rsa_private_der(key: RSAKey) -> bytes:
    dp = key.d % (key.p - 1)
    dq = key.d % (key.q - 1)
    qi = pow(key.q, -1, key.p)
    return der_sequence(
        der_integer(0),
        der_integer(key.n),
        der_integer(key.e),
        der_integer(key.d),
        der_integer(key.p),
        der_integer(key.q),
        der_integer(dp),
        der_integer(dq),
        der_integer(qi),
    )


def _spki(key: RSAKey) -> bytes:
    algorithm = der_sequence(der_oid(OID_RSA), der_null())
    return der_sequence(algorithm, der_bit_string(_rsa_public_der(key)))


def _sign(key: RSAKey, data: bytes) -> bytes:
    digest_info = SHA256_DIGEST_INFO + hashlib.sha256(data).digest()
    size = key.size_bytes
    if len(digest_info) + 11 > size:
        raise ValueError("RSA key too small for SHA-256 signature")
    padding = b"\xff" * (size - len(digest_info) - 3)
    encoded = b"\x00\x01" + padding + b"\x00" + digest_info
    signature = pow(int.from_bytes(encoded, "big"), key.d, key.n)
    return signature.to_bytes(size, "big")


# ── names and extensions ─────────────────────────────────────────────


def _name(cn: str, organization: str = "app-kai") -> bytes:
    common = der_set(der_sequence(der_oid(OID_CN), der_utf8(cn)))
    org = der_set(der_sequence(der_oid(OID_O), der_utf8(organization)))
    return der_sequence(common, org)


def _algorithm() -> bytes:
    return der_sequence(der_oid(OID_SHA256_RSA), der_null())


def _extension(oid: bytes, value: bytes, critical: bool = False) -> bytes:
    parts = [der_oid(oid)]
    if critical:
        parts.append(der_boolean(True))
    parts.append(der_octet(value))
    return der_sequence(*parts)


def _key_usage(bits: int, unused: int) -> bytes:
    return der_bit_string(bytes([bits]), unused)


def _subject_key_id(key: RSAKey) -> bytes:
    return hashlib.sha1(_rsa_public_der(key)).digest()


def _certificate(
    subject_cn: str,
    issuer_cn: str,
    subject_key: RSAKey,
    issuer_key: RSAKey,
    serial: int,
    not_before: _dt.datetime,
    not_after: _dt.datetime,
    is_ca: bool,
    san: bytes = b"",
    issuer_subject_der: bytes = b"",
    issuer_key_id: bytes = b"",
) -> bytes:
    subject = _name(subject_cn)
    issuer = issuer_subject_der or _name(issuer_cn)
    extensions: List[bytes] = []
    if is_ca:
        extensions.append(
            _extension(
                OID_BASIC_CONSTRAINTS,
                der_sequence(der_boolean(True), der_integer(1)),
                critical=True,
            )
        )
        extensions.append(_extension(OID_KEY_USAGE, _key_usage(0x06, 1), critical=True))
    else:
        extensions.append(
            _extension(OID_BASIC_CONSTRAINTS, der_sequence(), critical=True)
        )
        extensions.append(_extension(OID_KEY_USAGE, _key_usage(0xA0, 5), critical=True))
        if san:
            extensions.append(_extension(OID_SAN, der_sequence(san)))
        extensions.append(
            _extension(OID_EKU, der_sequence(der_oid(OID_SERVER_AUTH)))
        )
    key_id = _subject_key_id(subject_key)
    extensions.append(_extension(OID_SKI, der_octet(key_id)))
    if issuer_key_id:
        extensions.append(
            _extension(OID_AKI, der_sequence(tlv(0x80, issuer_key_id)))
        )

    tbs = der_sequence(
        tlv(0xA0, der_integer(2)),
        der_integer(serial),
        _algorithm(),
        issuer,
        der_sequence(der_utc_time(not_before), der_utc_time(not_after)),
        subject,
        _spki(subject_key),
        tlv(0xA3, der_sequence(*extensions)),
    )
    return der_sequence(tbs, _algorithm(), der_bit_string(_sign(issuer_key, tbs)))


def _new_serial() -> int:
    return secrets.randbits(63) | 1


def create_ca(key: RSAKey, cn: str = "app-kai Local CA") -> bytes:
    now = _dt.datetime.now(_dt.timezone.utc)
    return _certificate(
        subject_cn=cn,
        issuer_cn=cn,
        subject_key=key,
        issuer_key=key,
        serial=_new_serial(),
        not_before=now - _dt.timedelta(minutes=5),
        not_after=now + _dt.timedelta(days=3650),
        is_ca=True,
    )


def create_leaf(
    key: RSAKey,
    ca_key: RSAKey,
    ca_cert_der: bytes,
    ca_cn: str,
    host: str,
    is_ip: bool,
) -> bytes:
    now = _dt.datetime.now(_dt.timezone.utc)
    if is_ip:
        import ipaddress

        san = tlv(0x87, ipaddress.ip_address(host).packed)
    else:
        san = tlv(0x82, host.encode("idna"))
    # Parse the CA subject from the CA certificate so issuer == subject.
    ca_subject = _extract_tbs_subject(ca_cert_der)
    ca_key_id = _subject_key_id(ca_key)
    return _certificate(
        subject_cn=host,
        issuer_cn=ca_cn,
        subject_key=key,
        issuer_key=ca_key,
        serial=_new_serial(),
        not_before=now - _dt.timedelta(minutes=5),
        not_after=now + _dt.timedelta(days=365),
        is_ca=False,
        san=san,
        issuer_subject_der=ca_subject,
        issuer_key_id=ca_key_id,
    )


def _read_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
    tag = data[offset]
    offset += 1
    first = data[offset]
    offset += 1
    if first & 0x80:
        count = first & 0x7F
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    else:
        length = first
    content = data[offset : offset + length]
    if len(content) != length:
        raise ValueError("truncated DER")
    return tag, content, offset + length


def _extract_tbs_subject(cert_der: bytes) -> bytes:
    tag, cert_content, _ = _read_tlv(cert_der, 0)
    if tag != TAG_SEQUENCE:
        raise ValueError("not a certificate")
    tag, tbs_content, _ = _read_tlv(cert_content, 0)
    if tag != TAG_SEQUENCE:
        raise ValueError("not a tbsCertificate")
    offset = 0
    index = 0
    while offset < len(tbs_content):
        tag, _content, next_offset = _read_tlv(tbs_content, offset)
        # [0] version, serial, signature, issuer, validity, subject
        if index == 5:
            return tbs_content[offset:next_offset]
        offset = next_offset
        index += 1
    raise ValueError("subject not found")


def pem(label: str, der: bytes) -> bytes:
    body = base64.b64encode(der).decode("ascii")
    lines = [body[index : index + 64] for index in range(0, len(body), 64)]
    return (
        f"-----BEGIN {label}-----\n".encode("ascii")
        + "\n".join(lines).encode("ascii")
        + f"\n-----END {label}-----\n".encode("ascii")
    )


def private_key_pem(key: RSAKey) -> bytes:
    return pem("RSA PRIVATE KEY", _rsa_private_der(key))


def certificate_pem(cert_der: bytes) -> bytes:
    return pem("CERTIFICATE", cert_der)


def subject_hash_old(cert_der: bytes) -> str:
    subject = _extract_tbs_subject(cert_der)
    digest = hashlib.md5(subject).digest()
    return "%08x" % int.from_bytes(digest[:4], "little")
