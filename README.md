# PQ Hybrid Encryption

A single-file Python CLI prototype for hybrid post-quantum file encryption.

It combines post-quantum key encapsulation, authenticated symmetric encryption, and a post-quantum digital signature:

- **ML-KEM-768** — encapsulates a fresh per-file shared secret.
- **HKDF-SHA256** — derives the symmetric encryption key.
- **AES-256-GCM** — encrypts and authenticates the file contents.
- **ML-DSA-65** — signs the encrypted container (enabled by default).
- **scrypt + AES-GCM** — protects private key material stored in local vault files.

> [!WARNING]
> This is an experimental, unaudited prototype—not production-ready cryptographic software. Do not use it to protect critical, regulated, or high-value data. Cryptographic implementations, key lifecycle, metadata handling, dependency versions, and operational security need independent review before production use. There is no classical-cryptography fallback: the tool stops if the required PQ algorithms are unavailable.

## How it works

For each encryption operation, the tool creates a fresh ML-KEM-768 keypair, encapsulates a shared secret, derives an AES key, and encrypts the input with AES-256-GCM. It writes two output files:

1. `<name>.enc` — encrypted container, including the KEM encapsulation and (by default) ML-DSA signature.
2. `<name>.enc.key` — matching per-file KEM decryption key protected by a passphrase.

The ML-DSA signing identity is separate and long-lived. Generate it once with `keygen`. Keep its private vault secret; distribute its public key to recipients who need to verify signatures.

## Requirements

- Python 3.10+
- `cryptography`
- Open Quantum Safe `liboqs` with **ML-KEM-768** and **ML-DSA-65** enabled
- `oqs-python` bindings compatible with the installed `liboqs`

Install the Python dependency:

```bash
python3 -m pip install -r requirements.txt
```

Install and configure `liboqs` and `oqs-python` using the upstream instructions:  
https://github.com/open-quantum-safe/liboqs-python

The Python bindings do not replace the native `liboqs` dependency. Make sure the native library can be found by the runtime.

## Quick start

Clone the repository and enter it:

```bash
git clone https://github.com/theaathish/pq-hybrid-encryption.git
cd pq-hybrid-encryption
```

Check the runtime and required algorithms:

```bash
python3 pqhybrid.py check
python3 pqhybrid.py self-test
```

Generate the ML-DSA signing identity (one-time setup):

```bash
python3 pqhybrid.py keygen
```

You will be prompted to create a vault passphrase of at least 12 characters. Use a strong, unique passphrase and store it separately from the key files.

### Encrypt a file

```bash
python3 pqhybrid.py encrypt --input ./secrets.env
```

By default, this creates files under `./out/`:

- `out/secrets.env.enc`
- `out/secrets.env.enc.key`

You can set explicit output paths:

```bash
python3 pqhybrid.py encrypt \
  --input ./notes.txt \
  --output ./out/notes.txt.enc \
  --key-output ./out/notes.txt.enc.key
```

### Encrypt text directly

```bash
python3 pqhybrid.py encrypt --text "Confidential message"
```

### Decrypt

Use the matching `.key` file created during encryption:

```bash
python3 pqhybrid.py decrypt \
  --input ./out/secrets.env.enc \
  --key ./out/secrets.env.enc.key \
  --output-dir ./restored
```

The tool prompts for the decryption-key vault passphrase. The decrypted file is written to the selected output directory.

## Optional .env configuration

Copy the example and edit it:

```bash
cp .env.example .env
```

Set exactly one input mode:

```dotenv
# File input:
INPUT_FILE=./secrets.env

# Or direct text input:
# INPUT_TEXT=Confidential message

OUTPUT_DIR=./out
KEY_DIR=./keys
SIGNATURE_ENABLED=true
OVERWRITE=false
```

Then run:

```bash
python3 pqhybrid.py encrypt
```

The program reads `.env` by default. You can specify another configuration file with `--env PATH`. Process environment variables override values from the file.

**Never place passwords, API tokens, production secrets, private keys, or decryption keys in `.env` files that you intend to encrypt or publish.** The repository ignores local `.env` files and key/output directories by default.

## Key management

- `keys/public/signature_public.bin` — ML-DSA public verification key; distribute through a trusted channel.
- `keys/public/fingerprint.txt` — SHA-256 fingerprint of that public key; verify the fingerprint out-of-band.
- `keys/private/signature_secret.vault` — encrypted ML-DSA signing secret; keep private and backed up securely.
- Each encryption creates its own `.key` file containing the per-file KEM secret key protected by a passphrase.

For signature verification on another machine, place the trusted sender's `signature_public.bin` in that machine's configured public-key directory. Verify its fingerprint through a separate trusted channel. The per-file `.key` file and its passphrase are both required for decryption; protect them separately.

Losing the matching `.key` file or its passphrase can make the encrypted data unrecoverable. Anyone who obtains both may be able to decrypt that file.

## Repository layout

```text
pq-hybrid-encryption/
├── pqhybrid.py
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

Runtime data, generated keys, encrypted files, and test outputs are intentionally not committed.

## Security notes

- Use a unique, strong vault passphrase (12 characters minimum; longer is recommended).
- Keep private signing-key vaults and per-file `.key` files out of source control and public/shared folders.
- Transfer decryption-key files through a separate secure channel from encrypted files where practical.
- Verify the sender public-key fingerprint independently before trusting signatures.
- Keep backups of encrypted data and matching key files in separate secure locations.
- Do not treat a successful self-test as a security audit or proof of production readiness.

## License

No license has been granted yet. Until a license is added, all rights are reserved by the copyright holder.
