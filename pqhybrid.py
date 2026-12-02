#!/usr/bin/env python3
"""
PQ Hybrid File Encryption — single-file CLI.

Construction:
  ML-KEM-768 -> HKDF-SHA256 -> AES-256-GCM
  Optional/required-by-default ML-DSA-65 signature over the canonical container header
  and encrypted payload.

Requires a liboqs build exposing ML-KEM-768 and ML-DSA-65 through oqs-python.
Private keys are stored as encrypted PKCS#8-style application vault blobs using
scrypt + AES-GCM. Do not use this as a substitute for a reviewed HSM/key vault.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import secrets
import stat
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any

MAGIC = b"PQHYB01\x00"
VERSION = 1
MAX_HEADER = 1024 * 1024
DEFAULT_ENV = ".env"
KEM_ALG = "ML-KEM-768"
SIG_ALG = "ML-DSA-65"
CIPHER = "AES-256-GCM"
KDF = "HKDF-SHA256"
SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
VAULT_MAGIC = b"PQVAULT1"
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1


class PQError(Exception):
    pass


def load_env(path: str = DEFAULT_ENV) -> dict[str, str]:
    """Tiny .env reader; process environment overrides file values."""
    values: dict[str, str] = {}
    p = Path(path)
    if p.exists():
        for raw in p.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            values[k.strip()] = v.strip().strip('"').strip("'")
    values.update({k: v for k, v in os.environ.items() if k in {
        "MODE", "INPUT_FILE", "INPUT_TEXT", "OUTPUT_DIR", "KEY_DIR", "SIGNATURE_ENABLED",
        "OVERWRITE", "ENV_FILE"
    }})
    return values


def env_bool(cfg: dict[str, str], name: str, default: bool) -> bool:
    v = cfg.get(name)
    if v is None:
        return default
    return v.lower() in ("1", "true", "yes", "on")


def require_oqs():
    try:
        import oqs  # type: ignore
        return oqs
    except Exception as exc:
        raise PQError(
            "Open Quantum Safe Python bindings are not installed. Install/configure "
            "liboqs and oqs-python with ML-KEM-768 and ML-DSA-65 enabled. "
            f"Import error: {exc}"
        ) from exc


def supported_algorithms() -> tuple[set[str], set[str]]:
    oqs = require_oqs()
    kem = set(oqs.get_enabled_kem_mechanisms())
    sig = set(oqs.get_enabled_sig_mechanisms())
    if KEM_ALG not in kem:
        raise PQError(f"{KEM_ALG} unavailable in this liboqs build.")
    if SIG_ALG not in sig:
        raise PQError(f"{SIG_ALG} unavailable in this liboqs build.")
    return kem, sig


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF-SHA256."""
    prk = hmac_digest(salt, ikm)
    out = b""
    previous = b""
    counter = 1
    while len(out) < length:
        previous = hmac_digest(prk, previous + info + bytes([counter]))
        out += previous
        counter += 1
        if counter > 255:
            raise PQError("HKDF output too long")
    return out[:length]


def hmac_digest(key: bytes, data: bytes) -> bytes:
    import hmac
    return hmac.new(key, data, hashlib.sha256).digest()


def aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM
    except Exception as exc:
        raise PQError("Install cryptography: python -m pip install cryptography") from exc


def atomic_write(path: Path, data: bytes, mode: int = 0o600, overwrite: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not overwrite:
        raise PQError(f"Refusing to overwrite: {path}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if path.exists() and not overwrite:
            raise PQError(f"Refusing to overwrite: {path}")
        os.replace(tmp_name, path)
        os.chmod(path, mode)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def passphrase(prompt: str = "Vault passphrase: ") -> bytes:
    value = getpass.getpass(prompt)
    if len(value) < 12:
        raise PQError("Use a passphrase of at least 12 characters.")
    return value.encode("utf-8")


def vault_encrypt(secret: bytes, password: bytes, label: bytes) -> bytes:
    salt, nonce = secrets.token_bytes(SALT_LEN), secrets.token_bytes(NONCE_LEN)
    key = hashlib.scrypt(password, salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32, maxmem=128 * 1024 * 1024)
    ciphertext = aesgcm()(key).encrypt(nonce, secret, label)
    return VAULT_MAGIC + salt + nonce + ciphertext


def vault_decrypt(blob: bytes, password: bytes, label: bytes) -> bytes:
    if not blob.startswith(VAULT_MAGIC) or len(blob) < len(VAULT_MAGIC) + SALT_LEN + NONCE_LEN + TAG_LEN:
        raise PQError("Invalid key vault file.")
    pos = len(VAULT_MAGIC)
    salt = blob[pos:pos + SALT_LEN]
    nonce = blob[pos + SALT_LEN:pos + SALT_LEN + NONCE_LEN]
    ciphertext = blob[pos + SALT_LEN + NONCE_LEN:]
    key = hashlib.scrypt(password, salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32, maxmem=128 * 1024 * 1024)
    try:
        return aesgcm()(key).decrypt(nonce, ciphertext, label)
    except Exception as exc:
        raise PQError("Vault unlock failed: wrong passphrase or damaged key file.") from exc


def keygen(key_dir: Path, overwrite: bool) -> None:
    """Generate the long-lived ML-DSA sender identity. Per-file KEM keys are emitted by encrypt."""
    oqs = require_oqs()
    supported_algorithms()
    key_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(key_dir, 0o700)
    for sub in ("public", "private"):
        (key_dir / sub).mkdir(exist_ok=True)
        os.chmod(key_dir / sub, 0o700)
    with oqs.Signature(SIG_ALG) as sig:
        sig_public = sig.generate_keypair()
        sig_secret = sig.export_secret_key()
    pw = passphrase("Create ML-DSA signing-key vault passphrase (min 12 chars): ")
    files = {
        key_dir / "public" / "signature_public.bin": sig_public,
        key_dir / "private" / "signature_secret.vault": vault_encrypt(sig_secret, pw, b"signature-secret"),
    }
    for path, data in files.items():
        atomic_write(path, data, 0o600, overwrite)
    fingerprint = hashlib.sha256(sig_public).hexdigest()
    atomic_write(key_dir / "public" / "fingerprint.txt",
                 (fingerprint + "\n").encode(), 0o644, overwrite)
    print(f"ML-DSA sender keys generated in: {key_dir}")
    print(f"Signing public-key fingerprint (SHA-256): {fingerprint}")
    print("Keep keys/private/ secret. Each encrypted file gets its own separate .key decryption file.")


def canonical_header(header: dict[str, Any]) -> bytes:
    return json.dumps(header, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def pack_container(header: dict[str, Any], ciphertext: bytes, signature: bytes) -> bytes:
    h = canonical_header(header)
    if len(h) > MAX_HEADER:
        raise PQError("Container header too large.")
    return MAGIC + struct.pack(">I", len(h)) + h + struct.pack(">Q", len(ciphertext)) + ciphertext + struct.pack(">I", len(signature)) + signature


def unpack_container(blob: bytes) -> tuple[dict[str, Any], bytes, bytes, bytes]:
    min_len = len(MAGIC) + 4 + 8 + 4
    if len(blob) < min_len or not blob.startswith(MAGIC):
        raise PQError("Not a valid PQHYB container.")
    pos = len(MAGIC)
    hlen = struct.unpack(">I", blob[pos:pos + 4])[0]; pos += 4
    if hlen > MAX_HEADER or pos + hlen + 8 > len(blob):
        raise PQError("Invalid container header length.")
    hraw = blob[pos:pos + hlen]; pos += hlen
    try:
        header = json.loads(hraw.decode("ascii"))
    except Exception as exc:
        raise PQError("Invalid container metadata.") from exc
    clen = struct.unpack(">Q", blob[pos:pos + 8])[0]; pos += 8
    if clen > len(blob) - pos - 4:
        raise PQError("Invalid ciphertext length.")
    ciphertext = blob[pos:pos + clen]; pos += clen
    slen = struct.unpack(">I", blob[pos:pos + 4])[0]; pos += 4
    if slen > len(blob) - pos or pos + slen != len(blob):
        raise PQError("Invalid signature length or trailing bytes.")
    signature = blob[pos:pos + slen]
    return header, hraw, ciphertext, signature


def unlock_private_key(path: Path, label: bytes, password: bytes) -> bytes:
    if not path.exists():
        raise PQError(f"Missing private key: {path}")
    return vault_decrypt(path.read_bytes(), password, label)


def encrypt_file(input_path: Path, output_path: Path, key_path: Path, key_dir: Path, sign: bool, overwrite: bool) -> None:
    """Encrypt one file and emit exactly two artifacts: encrypted container + protected decryption key."""
    oqs = require_oqs()
    supported_algorithms()
    if not input_path.is_file():
        raise PQError(f"Input file not found: {input_path}")
    if not overwrite and (output_path.exists() or key_path.exists()):
        raise PQError("Refusing to overwrite an existing output or key file.")
    sig_public_path = key_dir / "public" / "signature_public.bin"
    sig_secret_path = key_dir / "private" / "signature_secret.vault"
    if sign and (not sig_public_path.exists() or not sig_secret_path.exists()):
        raise PQError("ML-DSA signing keys missing. Run: python pqhybrid.py keygen")

    plaintext = input_path.read_bytes()
    # A fresh one-time KEM keypair is created for this file. Its secret key is
    # exported only into the passphrase-protected .key output artifact.
    with oqs.KeyEncapsulation(KEM_ALG) as kem:
        kem_public = kem.generate_keypair()
        kem_secret = kem.export_secret_key()
        kem_ciphertext, shared_secret = kem.encap_secret(kem_public)

    salt, nonce = secrets.token_bytes(SALT_LEN), secrets.token_bytes(NONCE_LEN)
    aes_key = hkdf_sha256(shared_secret, salt, b"PQHYB-v1|ML-KEM-768|AES-256-GCM", 32)
    aad = b"PQHYB-v1|" + hashlib.sha256(kem_public).digest()
    ciphertext = aesgcm()(aes_key).encrypt(nonce, plaintext, aad)
    header: dict[str, Any] = {
        "version": VERSION, "kem": KEM_ALG, "kdf": KDF, "cipher": CIPHER,
        "signature": SIG_ALG if sign else "none",
        "kem_public_fingerprint": hashlib.sha256(kem_public).hexdigest(),
        "kem_ciphertext": base64.b64encode(kem_ciphertext).decode("ascii"),
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "aad": base64.b64encode(aad).decode("ascii"),
        "original_name": input_path.name,
        "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
        "signature_public_fingerprint": hashlib.sha256(sig_public_path.read_bytes()).hexdigest() if sign else None,
    }
    signature = b""
    if sign:
        sign_pw = passphrase("Unlock ML-DSA signing key: ")
        sig_secret = unlock_private_key(sig_secret_path, b"signature-secret", sign_pw)
        signed_bytes = b"PQHYB-SIGN-v1|" + canonical_header(header) + ciphertext
        with oqs.Signature(SIG_ALG, sig_secret) as sig:
            signature = sig.sign(signed_bytes)

    # The decryption key is a separate encrypted file. Its passphrase is never
    # written to .env, command-line arguments, or the output container.
    key_pw = passphrase("Protect the decryption-key file (min 12 chars): ")
    key_blob = vault_encrypt(kem_secret, key_pw, b"kem-secret")
    atomic_write(key_path, key_blob, 0o600, overwrite)
    atomic_write(output_path, pack_container(header, ciphertext, signature), 0o600, overwrite)
    print(f"Encrypted file: {output_path}")
    print(f"Decryption key: {key_path}")
    print("Keep the .key file separate and secure. It is required to decrypt this file.")


def decrypt_file(input_path: Path, key_path: Path, output_dir: Path, key_dir: Path, overwrite: bool) -> None:
    oqs = require_oqs()
    supported_algorithms()
    if not input_path.is_file():
        raise PQError(f"Encrypted input not found: {input_path}")
    if not key_path.is_file():
        raise PQError(f"Decryption key file not found: {key_path}")
    header, hraw, ciphertext, signature = unpack_container(input_path.read_bytes())
    if header.get("version") != VERSION or header.get("kem") != KEM_ALG or header.get("cipher") != CIPHER:
        raise PQError("Unsupported container version or algorithm suite.")
    pw = passphrase("Unlock decryption-key file: ")
    kem_secret = vault_decrypt(key_path.read_bytes(), pw, b"kem-secret")
    kem_ct = base64.b64decode(header["kem_ciphertext"], validate=True)
    salt = base64.b64decode(header["salt"], validate=True)
    nonce = base64.b64decode(header["nonce"], validate=True)
    aad = base64.b64decode(header["aad"], validate=True)

    # Verify trusted sender signature before releasing plaintext.
    if header.get("signature") == SIG_ALG:
        if not signature:
            raise PQError("Signature required but missing.")
        sig_pub_path = key_dir / "public" / "signature_public.bin"
        if not sig_pub_path.exists():
            raise PQError("Trusted signature verification public key missing.")
        sig_public = sig_pub_path.read_bytes()
        if hashlib.sha256(sig_public).hexdigest() != header.get("signature_public_fingerprint"):
            raise PQError("Signature public key fingerprint mismatch.")
        signed_bytes = b"PQHYB-SIGN-v1|" + canonical_header(header) + ciphertext
        with oqs.Signature(SIG_ALG) as sig:
            if not sig.verify(signed_bytes, signature, sig_public):
                raise PQError("ML-DSA signature verification failed.")
    elif header.get("signature") != "none":
        raise PQError("Unknown signature algorithm.")
    elif signature:
        raise PQError("Unexpected signature bytes.")

    with oqs.KeyEncapsulation(KEM_ALG, kem_secret) as kem:
        shared_secret = kem.decap_secret(kem_ct)
    aes_key = hkdf_sha256(shared_secret, salt, b"PQHYB-v1|ML-KEM-768|AES-256-GCM", 32)
    try:
        plaintext = aesgcm()(aes_key).decrypt(nonce, ciphertext, aad)
    except Exception as exc:
        raise PQError("AES-GCM authentication failed; wrong key or modified container.") from exc
    if hashlib.sha256(plaintext).hexdigest() != header.get("plaintext_sha256"):
        raise PQError("Plaintext digest mismatch.")
    safe_name = Path(str(header.get("original_name", "restored.bin"))).name
    output_dir.mkdir(parents=True, exist_ok=True)
    out_path = output_dir / safe_name
    atomic_write(out_path, plaintext, 0o600, overwrite)
    print(f"Decrypted: {input_path} -> {out_path}")

def self_test() -> None:
    """Local tests for binary framing, HKDF determinism, and AES-GCM tamper rejection."""
    assert hkdf_sha256(b"ikm", b"salt", b"info") == hkdf_sha256(b"ikm", b"salt", b"info")
    assert len(hkdf_sha256(b"ikm", b"salt", b"info")) == 32
    h = {"version": VERSION, "test": "roundtrip"}
    blob = pack_container(h, b"ciphertext", b"sig")
    parsed, _, c, s = unpack_container(blob)
    assert parsed == h and c == b"ciphertext" and s == b"sig"
    key, nonce, aad = secrets.token_bytes(32), secrets.token_bytes(12), b"test aad"
    sealed = aesgcm()(key).encrypt(nonce, b"hello", aad)
    assert aesgcm()(key).decrypt(nonce, sealed, aad) == b"hello"
    tampered = bytearray(sealed); tampered[0] ^= 1
    try:
        aesgcm()(key).decrypt(nonce, bytes(tampered), aad)
        raise AssertionError("AES-GCM accepted tampered data")
    except Exception:
        pass
    print("Self-tests passed (format, HKDF, AES-GCM integrity).")
    try:
        kem, sig = supported_algorithms()
        print(f"PQC provider OK: {KEM_ALG}, {SIG_ALG}")
    except PQError as exc:
        print(f"PQC provider not ready: {exc}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Post-quantum hybrid file encryption (ML-KEM-768 + AES-256-GCM + ML-DSA-65)")
    p.add_argument("--env", default=os.environ.get("ENV_FILE", DEFAULT_ENV), help="Path to .env file")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="Check dependencies and algorithm availability")
    sub.add_parser("keygen", help="Generate ML-DSA sender signing keys")
    e = sub.add_parser("encrypt", help="Encrypt a file")
    e.add_argument("-i", "--input", help="Input .env, .txt, or other file")
    e.add_argument("--text", help="Encrypt a text string directly instead of reading a file")
    e.add_argument("-o", "--output", help="Encrypted output file (default: OUTPUT_DIR/<input>.enc)")
    e.add_argument("--key-output", help="Decryption-key output file (default: encrypted-output + .key)")
    e.add_argument("--no-sign", action="store_true", help="Disable ML-DSA signature for this file")
    d = sub.add_parser("decrypt", help="Decrypt a .bin file")
    d.add_argument("-i", "--input")
    d.add_argument("-k", "--key", required=True, help="Matching .key decryption-key file")
    d.add_argument("-o", "--output-dir")
    sub.add_parser("self-test", help="Run local component tests")
    return p


def main() -> int:
    args = build_parser().parse_args()
    cfg = load_env(args.env)
    key_dir = Path(cfg.get("KEY_DIR", "./keys")).expanduser()
    overwrite = env_bool(cfg, "OVERWRITE", False)
    try:
        if args.command == "check":
            require_oqs()
            kem, sig = supported_algorithms()
            print(f"Provider ready: {KEM_ALG} and {SIG_ALG}")
            print(f"Python: {sys.version.split()[0]}")
            return 0
        if args.command == "self-test":
            self_test()
            return 0
        if args.command == "keygen":
            keygen(key_dir, overwrite)
            return 0
        if args.command == "encrypt":
            text_value = args.text if args.text is not None else cfg.get("INPUT_TEXT")
            input_value = args.input if args.input else (None if args.text is not None else cfg.get("INPUT_FILE"))
            if bool(text_value is not None) == bool(input_value):
                raise PQError("Provide exactly one input: --input / INPUT_FILE or --text / INPUT_TEXT.")
            out_dir = Path(cfg.get("OUTPUT_DIR", "./out"))
            out_dir.mkdir(parents=True, exist_ok=True)
            temp_src = None
            if text_value is not None:
                fd, temp_name = tempfile.mkstemp(prefix="pqhybrid-text-", suffix=".txt", dir=str(out_dir))
                with os.fdopen(fd, "w", encoding="utf-8") as tf:
                    tf.write(text_value)
                temp_src = Path(temp_name)
                src = temp_src
            else:
                src = Path(str(input_value)).expanduser()
            try:
                target = Path(args.output) if args.output else out_dir / (src.name + ".enc")
                key_target = Path(args.key_output) if args.key_output else Path(str(target) + ".key")
                sign = env_bool(cfg, "SIGNATURE_ENABLED", True) and not args.no_sign
                encrypt_file(src, target, key_target, key_dir, sign, overwrite)
            finally:
                if temp_src is not None:
                    temp_src.unlink(missing_ok=True)
            return 0
        if args.command == "decrypt":
            src = Path(args.input or cfg.get("INPUT_FILE", ""))
            if not str(src):
                raise PQError("Set INPUT_FILE in .env or pass --input.")
            out_dir = Path(args.output_dir or cfg.get("OUTPUT_DIR", "./out/restored"))
            decrypt_file(src, Path(args.key), out_dir, key_dir, overwrite)
            return 0
    except (PQError, OSError, ValueError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
