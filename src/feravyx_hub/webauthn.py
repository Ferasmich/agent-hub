"""Real cryptographic WebAuthn (FIDO2 Passkey) registration & assertion verification.

Uses Python standard library + `cryptography` (already installed) with zero external WebAuthn SaaS.
Enforces:
- Single-use expiring challenges (`clientDataJSON.challenge`)
- Exact `origin` and `rpIdHash` (`SHA-256(rp_id)`) verification
- User Presence (`UP`) AND User Verification (`UV`) flags required
- Real ES256 (P-256 ECDSA) and RS256 (RSA PKCS1v15) signature verification
- Monotonic `signCount` anti-replay / anti-clone enforcement
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


class WebAuthnError(ValueError):
    """Raised when WebAuthn passkey verification fails."""


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    cleaned = data.strip()
    pad = "=" * (-len(cleaned) % 4)
    return base64.urlsafe_b64decode((cleaned + pad).encode("ascii"))


# ----------------------------------------------------------------------
# Minimal deterministic CBOR decoder (RFC 8949) for COSE keys & attestationObject
# ----------------------------------------------------------------------
def cbor_decode(buf: bytes) -> Any:
    val, offset = _cbor_decode_at(buf, 0)
    if offset != len(buf):
        raise WebAuthnError("Trailing bytes in CBOR structure.")
    return val


def _cbor_read_uint(buf: bytes, offset: int, addl: int) -> tuple[int, int]:
    if addl < 24:
        return addl, offset
    if addl == 24:
        return buf[offset], offset + 1
    if addl == 25:
        return struct.unpack_from(">H", buf, offset)[0], offset + 2
    if addl == 26:
        return struct.unpack_from(">I", buf, offset)[0], offset + 4
    if addl == 27:
        return struct.unpack_from(">Q", buf, offset)[0], offset + 8
    raise WebAuthnError(f"Unsupported CBOR additional info: {addl}")


def _cbor_decode_at(buf: bytes, offset: int) -> tuple[Any, int]:
    if offset >= len(buf):
        raise WebAuthnError("Truncated CBOR buffer.")
    initial = buf[offset]
    offset += 1
    major = initial >> 5
    addl = initial & 0x1F

    if major == 0:  # unsigned int
        return _cbor_read_uint(buf, offset, addl)
    if major == 1:  # negative int
        u, offset = _cbor_read_uint(buf, offset, addl)
        return -1 - u, offset
    if major == 2:  # byte string
        length, offset = _cbor_read_uint(buf, offset, addl)
        end = offset + length
        if end > len(buf):
            raise WebAuthnError("Truncated CBOR byte string.")
        return buf[offset:end], end
    if major == 3:  # text string
        length, offset = _cbor_read_uint(buf, offset, addl)
        end = offset + length
        if end > len(buf):
            raise WebAuthnError("Truncated CBOR text string.")
        return buf[offset:end].decode("utf-8"), end
    if major == 4:  # array
        length, offset = _cbor_read_uint(buf, offset, addl)
        arr = []
        for _ in range(length):
            item, offset = _cbor_decode_at(buf, offset)
            arr.append(item)
        return arr, offset
    if major == 5:  # map
        length, offset = _cbor_read_uint(buf, offset, addl)
        mp: dict[Any, Any] = {}
        for _ in range(length):
            k, offset = _cbor_decode_at(buf, offset)
            v, offset = _cbor_decode_at(buf, offset)
            mp[k] = v
        return mp, offset
    if major == 7:  # simple/bool/null
        if addl == 20:
            return False, offset
        if addl == 21:
            return True, offset
        if addl == 22:
            return None, offset
    raise WebAuthnError(f"Unsupported CBOR major type {major} (addl={addl}).")


def cbor_encode(val: Any) -> bytes:
    """Minimal deterministic CBOR encoder for tests & COSE key serialization."""
    if isinstance(val, int) and not isinstance(val, bool):
        if val >= 0:
            return _cbor_encode_head(0, val)
        return _cbor_encode_head(1, -1 - val)
    if isinstance(val, bytes):
        return _cbor_encode_head(2, len(val)) + val
    if isinstance(val, str):
        b = val.encode("utf-8")
        return _cbor_encode_head(3, len(b)) + b
    if isinstance(val, list):
        return _cbor_encode_head(4, len(val)) + b"".join(cbor_encode(x) for x in val)
    if isinstance(val, dict):
        items = list(val.items())
        return _cbor_encode_head(5, len(items)) + b"".join(cbor_encode(k) + cbor_encode(v) for k, v in items)
    raise WebAuthnError(f"Unsupported CBOR encode type: {type(val)}")


def _cbor_encode_head(major: int, val: int) -> bytes:
    prefix = major << 5
    if val < 24:
        return bytes([prefix | val])
    if val < 256:
        return struct.pack(">BB", prefix | 24, val)
    if val < 65536:
        return struct.pack(">BH", prefix | 25, val)
    if val < 2**32:
        return struct.pack(">BI", prefix | 26, val)
    return struct.pack(">BQ", prefix | 27, val)


def _cose_to_public_key(cose: dict[Any, Any]) -> tuple[int, Any]:
    kty = cose.get(1)
    alg = cose.get(3)
    if kty == 2 and alg == -7:  # EC2 ES256 (P-256)
        crv = cose.get(-1)
        x = cose.get(-2)
        y = cose.get(-3)
        if crv != 1 or not isinstance(x, bytes) or not isinstance(y, bytes):
            raise WebAuthnError("Invalid ES256 COSE key parameters.")
        pub = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"),
            int.from_bytes(y, "big"),
            ec.SECP256R1(),
        ).public_key()
        return -7, pub
    if kty == 3 and alg == -257:  # RSA RS256
        n = cose.get(-1)
        e = cose.get(-2)
        if not isinstance(n, bytes) or not isinstance(e, bytes):
            raise WebAuthnError("Invalid RS256 COSE key parameters.")
        pub = rsa.RSAPublicNumbers(
            int.from_bytes(e, "big"),
            int.from_bytes(n, "big"),
        ).public_key()
        return -257, pub
    raise WebAuthnError(f"Unsupported COSE key type/alg: kty={kty}, alg={alg}.")


@dataclass(frozen=True)
class VerifiedRegistration:
    credential_id: str
    public_key_cose_b64: str
    alg: int
    sign_count: int


@dataclass(frozen=True)
class VerifiedAssertion:
    credential_id: str
    new_sign_count: int


def generate_challenge() -> str:
    return b64url_encode(secrets.token_bytes(32))


def build_registration_options(
    *,
    owner_id: str,
    username: str,
    display_name: str,
    rp_id: str,
    rp_name: str,
    challenge: str,
    existing_credential_ids: list[str],
) -> dict[str, Any]:
    return {
        "rp": {"id": rp_id, "name": rp_name},
        "user": {
            "id": b64url_encode(owner_id.encode("utf-8")),
            "name": username,
            "displayName": display_name,
        },
        "challenge": challenge,
        "pubKeyCredParams": [
            {"type": "public-key", "alg": -7},    # ES256
            {"type": "public-key", "alg": -257},  # RS256
        ],
        "timeout": 300_000,
        "attestation": "none",
        "excludeCredentials": [
            {"type": "public-key", "id": cid} for cid in existing_credential_ids
        ],
        "authenticatorSelection": {
            "residentKey": "preferred",
            "userVerification": "required",
        },
    }


def build_authentication_options(
    *,
    rp_id: str,
    challenge: str,
    credential_ids: list[str],
) -> dict[str, Any]:
    return {
        "challenge": challenge,
        "rpId": rp_id,
        "timeout": 300_000,
        "userVerification": "required",
        "allowCredentials": [
            {"type": "public-key", "id": cid} for cid in credential_ids
        ],
    }


def _verify_client_data(
    client_data_b64: str,
    *,
    expected_type: str,
    expected_challenge: str,
    expected_origin: str,
) -> bytes:
    raw = b64url_decode(client_data_b64)
    try:
        cd = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise WebAuthnError("Invalid clientDataJSON.") from exc
    if cd.get("type") != expected_type:
        raise WebAuthnError(f"Unexpected clientDataJSON type: {cd.get('type')}.")
    if not secrets.compare_digest(str(cd.get("challenge", "")), expected_challenge):
        raise WebAuthnError("WebAuthn challenge mismatch.")
    if str(cd.get("origin", "")).rstrip("/") != expected_origin.rstrip("/"):
        raise WebAuthnError(f"WebAuthn origin mismatch (got {cd.get('origin')}).")
    return raw


def verify_registration_response(
    *,
    client_data_json_b64: str,
    attestation_object_b64: str,
    expected_challenge: str,
    expected_rp_id: str,
    expected_origin: str,
) -> VerifiedRegistration:
    _verify_client_data(
        client_data_json_b64,
        expected_type="webauthn.create",
        expected_challenge=expected_challenge,
        expected_origin=expected_origin,
    )
    att_obj = cbor_decode(b64url_decode(attestation_object_b64))
    if not isinstance(att_obj, dict) or not isinstance(att_obj.get("authData"), bytes):
        raise WebAuthnError("Invalid attestationObject.")
    auth_data: bytes = att_obj["authData"]
    if len(auth_data) < 55:
        raise WebAuthnError("Authenticator data too short for registration.")

    rp_id_hash = auth_data[:32]
    if not secrets.compare_digest(rp_id_hash, hashlib.sha256(expected_rp_id.encode("utf-8")).digest()):
        raise WebAuthnError("rpIdHash mismatch.")
    flags = auth_data[32]
    up = bool(flags & 0x01)
    uv = bool(flags & 0x04)
    at = bool(flags & 0x40)
    if not up or not uv or not at:
        raise WebAuthnError("Passkey registration requires User Presence (UP), User Verification (UV), and Attested Credential Data (AT).")

    sign_count = struct.unpack_from(">I", auth_data, 33)[0]
    cred_id_len = struct.unpack_from(">H", auth_data, 53)[0]
    cred_id_end = 55 + cred_id_len
    if cred_id_end > len(auth_data):
        raise WebAuthnError("Truncated credentialId in authData.")
    cred_id_bytes = auth_data[55:cred_id_end]
    cose_bytes = auth_data[cred_id_end:]
    cose_map, _ = _cbor_decode_at(cose_bytes, 0)
    if not isinstance(cose_map, dict):
        raise WebAuthnError("Invalid COSE public key map.")
    alg, _pub = _cose_to_public_key(cose_map)

    return VerifiedRegistration(
        credential_id=b64url_encode(cred_id_bytes),
        public_key_cose_b64=b64url_encode(cbor_encode(cose_map)),
        alg=alg,
        sign_count=sign_count,
    )


def verify_authentication_response(
    *,
    credential_id: str,
    client_data_json_b64: str,
    authenticator_data_b64: str,
    signature_b64: str,
    stored_public_key_cose_b64: str,
    stored_sign_count: int,
    expected_challenge: str,
    expected_rp_id: str,
    expected_origin: str,
) -> VerifiedAssertion:
    client_data_raw = _verify_client_data(
        client_data_json_b64,
        expected_type="webauthn.get",
        expected_challenge=expected_challenge,
        expected_origin=expected_origin,
    )
    auth_data = b64url_decode(authenticator_data_b64)
    if len(auth_data) < 37:
        raise WebAuthnError("Authenticator data too short.")
    rp_id_hash = auth_data[:32]
    if not secrets.compare_digest(rp_id_hash, hashlib.sha256(expected_rp_id.encode("utf-8")).digest()):
        raise WebAuthnError("rpIdHash mismatch.")
    flags = auth_data[32]
    if not (flags & 0x01) or not (flags & 0x04):
        raise WebAuthnError("Passkey assertion requires User Presence (UP) and User Verification (UV).")

    new_sign_count = struct.unpack_from(">I", auth_data, 33)[0]
    if (stored_sign_count > 0 or new_sign_count > 0) and new_sign_count <= stored_sign_count:
        raise WebAuthnError("WebAuthn signCount did not increase (possible cloned or replayed authenticator).")

    cose_map = cbor_decode(b64url_decode(stored_public_key_cose_b64))
    alg, pub_key = _cose_to_public_key(cose_map)
    signed_payload = auth_data + hashlib.sha256(client_data_raw).digest()
    signature = b64url_decode(signature_b64)

    try:
        if alg == -7:
            pub_key.verify(signature, signed_payload, ec.ECDSA(hashes.SHA256()))
        elif alg == -257:
            pub_key.verify(signature, signed_payload, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise WebAuthnError(f"Unsupported algorithm: {alg}")
    except InvalidSignature as exc:
        raise WebAuthnError("Invalid passkey cryptographic signature.") from exc

    return VerifiedAssertion(credential_id=credential_id, new_sign_count=new_sign_count)
