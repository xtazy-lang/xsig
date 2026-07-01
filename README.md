# xsig - Hybrid Cryptographic Signing Utility

`xsig` is a command-line interface (CLI) utility for creating and managing hybrid cryptographic keys and signed identity records using classic RSA and post-quantum ML-DSA (standardized CRYSTALS-Dilithium).


## Features

- **Hybrid Signatures**: Combines classic RSA (4096-bit, PSS padding, SHA-256) and post-quantum ML-DSA-65 (FIPS 204) algorithms.
- **Envelope Encryption Model**:
  - The master passphrase encrypts the master private key and an internal **wrapping password** (256 random bytes base64-encoded).
  - Every child key's password is auto-generated (2048 bits of random entropy) and encrypted using this internal wrapping password.
  - Master passphrase rotation is extremely efficient and only re-encrypts the master key and the wrapping password. Child password files remain completely untouched.
- **Safe Directory and File Permissions**: Creates storage directories with `0700` permissions and private/password files with `0600` permissions on Unix-like systems.
- **Atomic Operations**: Atomic private file updates prevent corruption, and any failures during child key creation automatically clean up incomplete state.
- **Pure Rust**: Built using modern, well-maintained Rust cryptographic crates with no manual implementation of cryptographic primitives.

---

## Storage Layout

All data is stored in the `~/.xsig` directory:

```
~/.xsig/
├── master.public             # Master public key record
├── master.private            # Encrypted master private key record
├── password-of.xpassword     # Encrypted internal wrapping password
└── <child_name>/             # Child key directory
    ├── <child_name>.public   # Child public key record
    ├── <child_name>.private  # Encrypted child private key record
    ├── <child_name>.xsig     # Signed hybrid identity record
    └── <child_name>.xpassword # Encrypted child password
```

---

## File Formats

All record files are single-line ASCII text with fields separated exclusively by `|`. No JSON is used.

### 1. Public Key Files (`master.public`, `<child_name>.public`)
Contains the base64-encoded public keys:
```
<rsa_public_b64>|<mldsa_public_b64>
```
* `rsa_public_b64`: RSA public key encoded as PKCS#8 SubjectPublicKeyInfo (SPKI) DER.
* `mldsa_public_b64`: Raw bytes of the ML-DSA-65 public key.

### 2. Encrypted Private Key Files (`master.private`, `<child_name>.private`)
Contains the key derivation parameters and AES-256-GCM ciphertext:
```
xsig_priv_v1|argon2id|aes256gcm|<salt_b64>|<nonce_b64>|<ciphertext_b64>
```
* `xsig_priv_v1`: Format version identifier.
* `argon2id`: Key derivation function identifier.
* `aes256gcm`: Symmetric encryption algorithm identifier.
* `salt_b64`: 16-byte random Argon2id salt.
* `nonce_b64`: 12-byte random AES-GCM nonce.
* `ciphertext_b64`: AES-256-GCM encrypted bytes of the string `rsa_private_b64|mldsa_private_b64`.

### 3. Encrypted Wrapping Password File (`password-of.xpassword`)
Contains the encrypted internal wrapping password:
```
xsig_password_of_v1|argon2id|aes256gcm|<salt_b64>|<nonce_b64>|<ciphertext_b64>
```
* `xsig_password_of_v1`: Format version identifier.
* `ciphertext_b64`: AES-256-GCM encrypted bytes of the internal wrapping password (encrypted using the master passphrase).

### 4. Encrypted Child Password File (`<child_name>.xpassword`)
Contains the encrypted child password:
```
xsig_xpassword_v1|argon2id|aes256gcm|<salt_b64>|<nonce_b64>|<ciphertext_b64>
```
* `xsig_xpassword_v1`: Format version identifier.
* `ciphertext_b64`: AES-256-GCM encrypted bytes of the generated child password (encrypted using the internal wrapping password).

### 5. Signed Identity Record (`<child_name>.xsig`)
Contains the child identity payload and the master signatures that authenticate it:
```
<child_name>|<child_rsa_pub_b64>|<child_mldsa_pub_b64>|<master_rsa_signature_b64>|<master_mldsa_signature_b64>
```
* `master_rsa_signature_b64`: RSA-PSS signature of the payload using the master private key.
* `master_mldsa_signature_b64`: ML-DSA-65 signature of the payload using the master private key.
* **Signed Payload**: The exact bytes signed by both master keys are: `<child_name>|<child_rsa_pub_b64>|<child_mldsa_pub_b64>`.

### 6. Signed File Record (`.xsigfile`)
Contains the standalone master-signed delegation metadata along with the child's signatures validating the target file:
```
<child_name>|<child_rsa_pub_b64>|<child_mldsa_pub_b64>|<master_rsa_signature_b64>|<master_mldsa_signature_b64>|<child_rsa_file_signature_b64>|<child_mldsa_file_signature_b64>
```
* The first five fields are identical to the child delegation record (`.xsig`).
* `child_rsa_file_signature_b64`: RSA-PSS signature over the raw 32-byte SHA-256 digest of the signed file.
* `child_mldsa_file_signature_b64`: ML-DSA-65 signature over the raw 32-byte SHA-256 digest of the signed file.

---

## Build & Installation Instructions

To compile and build `xsig`, you must have Rust and Cargo installed (edition 2021, Rust 1.70+ recommended).

### Automated Installation (macOS & Linux)
You can use the provided `install.sh` script to build the binary in release mode and install it to `/usr/local/bin`:

```bash
./install.sh
```

### Manual Build
Alternatively, you can build and run the tests manually:

```bash
# Build the binary in release mode
cargo build --release

# Run the tests to verify correctness
cargo test
```

The compiled binary will be available at `./target/release/xsig`.

---

## Usage Examples

### 1. Create a Master Key
Generate the RSA-4096 and ML-DSA-65 master keypairs, and an internal wrapping password. You will be prompted to enter and confirm a master passphrase.
```bash
xsig create --master
```

### 2. Create a Child Key
Create a new child keypair (e.g., `device_01`) signed by the master key.
```bash
xsig create device_01
```
* **Password Generation**: Unlike master keys, child keys do not use user-entered passphrases. Instead, the tool automatically generates a cryptographically secure 2048-bit random password, encrypts the child private key with it, and stores the password encrypted with the wrapping password in `<child_name>.xpassword`.
* **Workflow**: The tool prompts only for the master passphrase to decrypt the master private key and the wrapping password. It then writes the child keys and `<child_name>.xpassword` securely.

### 3. Copy a Child Password to Clipboard
Retrieve the generated child password and copy it directly to the system clipboard. The password is never printed on screen.
```bash
xsig copy-passwd device_01
```
* **Workflow**: The tool prompts for the master passphrase, decrypts the wrapping password, uses it to decrypt the child's password, and copies it to the clipboard.
* **Warning**: A warning is printed notifying you that the password remains in the clipboard until overwritten.

### 4. Rotate the Master Passphrase
Change the master passphrase.
```bash
xsig passwd --master
```
* **Workflow**: The tool prompts for the old master passphrase, decrypts `master.private` and `password-of.xpassword`, and re-encrypts both using the new master passphrase.
* **Efficiency**: Because of the envelope encryption model, child `<child_name>.xpassword` files remain completely unchanged.

### 5. Sign a File
Sign a release file (e.g., `targets.tsv`) using a child private key and delegation record. The child private key's password must be provided via `stdin`.
```bash
printf '%s' "$CHILD_PASSWORD" | xsig sign \
  --private ~/.xsig/device_01/device_01.private \
  --delegation ~/.xsig/device_01/device_01.xsig \
  --file targets.tsv
```
* **Output**: By default, it writes to `<file>.xsigfile` (e.g., `targets.tsv.xsigfile`). You can override this using `--out`.

### 6. Verify a Signed File
Verify a signed file's signature chain against the master public key:
```bash
xsig verify \
  --master-public ~/.xsig/master.public \
  --file targets.tsv \
  --signature targets.tsv.xsigfile
```
* **Workflow**: The tool parses the master public key, validates the delegation record signatures, computes the SHA-256 digest of `targets.tsv`, and verifies both child signatures. Exits `0` on success and non-zero on failure.

---

## Reusable Library API

`xsig` can be imported as a library for Rust projects (e.g., verification in downstream clients). Disable default features to avoid compiling CLI-only dependencies:

```toml
[dependencies]
xsig = { version = "0.1.0", default-features = false }
```

### API Examples

#### 1. Verifying a File with a Hardcoded Master Public Key
```rust
const MASTER_PUBLIC: &str = include_str!("keys/master.public");

let verified = xsig::verify_file_with_master_public(
    MASTER_PUBLIC,
    &file_bytes,
    &xsigfile_record_text,
)?;

println!("Verification succeeded! Signed by child key: {}", verified.child_name);
```

#### 2. Signing a File Programmatically
```rust
let xsigfile_content = xsig::sign_file_with_delegation(
    &encrypted_child_private_record,
    &child_password,
    &delegation_record,
    &file_bytes,
)?;
```

## License

This project is dual-licensed. You can use it under:

* **[MIT License](LICENSE-MIT)**
* **[ARAF License](LICENSE-ARAF)**
