#[cfg(feature = "cli")]
mod cli_impl {
    use clap::{Parser, Subcommand};
    use std::path::{Path, PathBuf};

    use xsig::crypto::{
        b64_decode, b64_encode, decrypt_aes, encrypt_aes, generate_mldsa_keypair,
        generate_rsa_keypair, mldsa_sign, rsa_private_from_der, rsa_private_to_der,
        rsa_public_to_der, rsa_sign,
    };
    use xsig::decrypt_private_record;
    use xsig::error::XsigError;
    use xsig::storage::{
        create_child_dir_secure, create_dir_all_secure, enforce_storage_root_permissions,
        get_storage_root, read_file_to_string, write_private_file_secure, write_public_file_secure,
    };

    #[derive(Parser)]
    #[command(
        name = "xsig",
        about = "Hybrid cryptographic signing CLI utility",
        version = "0.1.0"
    )]
    pub struct Cli {
        #[command(subcommand)]
        pub command: Commands,
    }

    #[derive(Subcommand)]
    pub enum Commands {
        /// Create a master or child key
        Create {
            /// Create the master key
            #[arg(long, conflicts_with = "name")]
            master: bool,

            /// Name of the child key to create
            #[arg(required_unless_present = "master")]
            name: Option<String>,
        },
        /// Rotate master passphrase
        Passwd {
            /// Rotate master passphrase
            #[arg(long, conflicts_with = "name")]
            master: bool,

            /// Key name to rotate (not supported for child keys)
            #[arg(required_unless_present = "master")]
            name: Option<String>,
        },
        /// Copy the generated password for a child key to the clipboard
        CopyPasswd {
            /// Name of the child key
            name: String,
        },
        /// Sign a file with a master-authorized child key
        Sign {
            /// Path to the encrypted child private key record
            #[arg(long)]
            private: PathBuf,
            /// Path to the master-signed child delegation record
            #[arg(long)]
            delegation: PathBuf,
            /// Path to the file being signed
            #[arg(long)]
            file: PathBuf,
            /// Optional output path
            #[arg(long)]
            out: Option<PathBuf>,
        },
        /// Verify a signed file against a master public key
        Verify {
            /// Path to the master public key record
            #[arg(long)]
            master_public: PathBuf,
            /// Path to the file whose signature is being verified
            #[arg(long)]
            file: PathBuf,
            /// Path to the .xsigfile record
            #[arg(long)]
            signature: PathBuf,
        },
    }

    pub fn run(cli: Cli) -> Result<(), XsigError> {
        match cli.command {
            Commands::Create { master, name } => {
                if master {
                    create_master_key()
                } else if let Some(child) = name {
                    if child == "master" {
                        return Err(XsigError::Custom("Use: xsig create --master".to_string()));
                    }
                    create_child_key(&child)
                } else {
                    Err(XsigError::Custom(
                        "Error: Missing key name or --master flag".to_string(),
                    ))
                }
            }
            Commands::Passwd { master, name } => {
                if master {
                    passwd_master_key()
                } else if let Some(key_name) = name {
                    if key_name == "master" {
                        return Err(XsigError::Custom("Use: xsig passwd --master".to_string()));
                    }
                    Err(XsigError::Custom(
                        "Error: xsig passwd does not support child key rotation.".to_string(),
                    ))
                } else {
                    Err(XsigError::Custom(
                        "Error: Missing --master flag".to_string(),
                    ))
                }
            }
            Commands::CopyPasswd { name } => copy_child_password(&name),
            Commands::Sign {
                private,
                delegation,
                file,
                out,
            } => handle_sign(&private, &delegation, &file, out.as_deref()),
            Commands::Verify {
                master_public,
                file,
                signature,
            } => handle_verify(&master_public, &file, &signature),
        }
    }

    fn prompt_password_secure(prompt: &str) -> Result<String, XsigError> {
        use std::io::{self, IsTerminal, Write};
        if io::stdin().is_terminal() {
            let pass = rpassword::prompt_password(prompt)?;
            Ok(pass)
        } else {
            io::stderr().write_all(prompt.as_bytes())?;
            io::stderr().flush()?;

            let mut buffer = String::new();
            io::stdin().read_line(&mut buffer)?;
            let trimmed = buffer
                .trim_end_matches('\n')
                .trim_end_matches('\r')
                .to_string();
            Ok(trimmed)
        }
    }

    fn prompt_new_passphrase(prompt_msg: &str, confirm_msg: &str) -> Result<String, XsigError> {
        let p1 = prompt_password_secure(prompt_msg)?;
        if p1.is_empty() {
            return Err(XsigError::Custom(
                "Error: Passphrase cannot be empty".to_string(),
            ));
        }
        let p2 = prompt_password_secure(confirm_msg)?;
        if p1 != p2 {
            return Err(XsigError::Custom(
                "Error: Passphrases do not match".to_string(),
            ));
        }
        Ok(p1)
    }

    fn validate_child_name(name: &str) -> Result<(), XsigError> {
        if name == "master" {
            return Err(XsigError::Custom(
                "Error: 'master' is a reserved name and cannot be used for child keys".to_string(),
            ));
        }
        if name.is_empty() {
            return Err(XsigError::Custom(
                "Error: Key name cannot be empty".to_string(),
            ));
        }
        for c in name.chars() {
            if !c.is_ascii_lowercase() && !c.is_ascii_digit() && c != '_' {
                return Err(XsigError::Custom(format!(
                    "Error: Key name '{}' is invalid. It must contain only lowercase letters, numbers, and underscores (^[a-z0-9_]+$)",
                    name
                )));
            }
        }
        Ok(())
    }

    fn decrypt_private_file(file_path: &Path, passphrase: &str) -> Result<String, XsigError> {
        let content = read_file_to_string(file_path)?;
        decrypt_private_record(&content, passphrase)
    }

    fn decrypt_xpassword_file(file_path: &Path, passphrase: &str) -> Result<String, XsigError> {
        let content = read_file_to_string(file_path)?;
        let fields: Vec<&str> = content.trim().split('|').collect();
        if fields.len() != 6 {
            return Err(XsigError::Custom(
                "Malformed xpassword file: incorrect field count".to_string(),
            ));
        }
        if fields[0] != "xsig_xpassword_v1" || fields[1] != "argon2id" || fields[2] != "aes256gcm" {
            return Err(XsigError::Custom(
                "Unsupported xpassword file format".to_string(),
            ));
        }

        let salt = b64_decode(fields[3])?;
        if salt.is_empty() {
            return Err(XsigError::Custom(
                "Invalid xpassword: Argon2 salt cannot be empty".to_string(),
            ));
        }

        let nonce = b64_decode(fields[4])?;
        if nonce.len() != 12 {
            return Err(XsigError::Custom(
                "Invalid xpassword: AES-GCM nonce must be exactly 12 bytes".to_string(),
            ));
        }

        let ciphertext = b64_decode(fields[5])?;
        if ciphertext.is_empty() {
            return Err(XsigError::Custom(
                "Invalid xpassword: ciphertext cannot be empty".to_string(),
            ));
        }

        let plaintext_bytes = decrypt_aes(&ciphertext, &salt, &nonce, passphrase.as_bytes())
            .map_err(|_| XsigError::Custom("Incorrect passphrase".to_string()))?;

        let plaintext_str = String::from_utf8(plaintext_bytes)
            .map_err(|_| XsigError::Custom("Decrypted password is not valid UTF-8".to_string()))?;

        Ok(plaintext_str)
    }

    fn decrypt_password_of_file(file_path: &Path, passphrase: &str) -> Result<String, XsigError> {
        let content = read_file_to_string(file_path)?;
        let fields: Vec<&str> = content.trim().split('|').collect();
        if fields.len() != 6 {
            return Err(XsigError::Custom(
                "Malformed password-of file: incorrect field count".to_string(),
            ));
        }
        if fields[0] != "xsig_password_of_v1" || fields[1] != "argon2id" || fields[2] != "aes256gcm"
        {
            return Err(XsigError::Custom(
                "Unsupported password-of file format".to_string(),
            ));
        }

        let salt = b64_decode(fields[3])?;
        if salt.is_empty() {
            return Err(XsigError::Custom(
                "Invalid password-of: Argon2 salt cannot be empty".to_string(),
            ));
        }

        let nonce = b64_decode(fields[4])?;
        if nonce.len() != 12 {
            return Err(XsigError::Custom(
                "Invalid password-of: AES-GCM nonce must be exactly 12 bytes".to_string(),
            ));
        }

        let ciphertext = b64_decode(fields[5])?;
        if ciphertext.is_empty() {
            return Err(XsigError::Custom(
                "Invalid password-of: ciphertext cannot be empty".to_string(),
            ));
        }

        let plaintext_bytes = decrypt_aes(&ciphertext, &salt, &nonce, passphrase.as_bytes())
            .map_err(|_| XsigError::Custom("Incorrect passphrase".to_string()))?;

        let plaintext_str = String::from_utf8(plaintext_bytes).map_err(|_| {
            XsigError::Custom("Decrypted wrapping password is not valid UTF-8".to_string())
        })?;

        Ok(plaintext_str)
    }

    fn generate_child_password() -> String {
        use rand::RngCore;
        let mut bytes = [0u8; 256];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        b64_encode(&bytes)
    }

    fn copy_to_clipboard(text: &str) -> Result<(), XsigError> {
        #[cfg(debug_assertions)]
        {
            if let Ok(mock_path) = std::env::var("XSIG_MOCK_CLIPBOARD") {
                std::fs::write(&mock_path, text).map_err(|e| {
                    XsigError::Custom(format!("Failed to write to mock clipboard: {}", e))
                })?;
                return Ok(());
            }
        }
        let mut clipboard = arboard::Clipboard::new()
            .map_err(|e| XsigError::Custom(format!("Failed to initialize clipboard: {}", e)))?;
        clipboard.set_text(text.to_string()).map_err(|e| {
            XsigError::Custom(format!("Failed to copy password to clipboard: {}", e))
        })?;
        Ok(())
    }

    fn create_master_key() -> Result<(), XsigError> {
        let storage_root = get_storage_root()?;
        create_dir_all_secure(&storage_root)?;
        enforce_storage_root_permissions(&storage_root)?;

        let public_path = storage_root.join("master.public");
        let private_path = storage_root.join("master.private");
        let password_of_path = storage_root.join("password-of.xpassword");

        if public_path.exists() || private_path.exists() || password_of_path.exists() {
            return Err(XsigError::Custom(
                "Error: Master key already exists".to_string(),
            ));
        }

        let passphrase =
            prompt_new_passphrase("Enter master passphrase: ", "Confirm master passphrase: ")?;

        println!("Generating master keys (RSA-4096 and ML-DSA-65)...");
        let (rsa_priv, rsa_pub) = generate_rsa_keypair()?;
        let (mldsa_pub_bytes, mldsa_priv_bytes) = generate_mldsa_keypair()?;

        // Generate internal wrapping password (256 random bytes, base64 encoded)
        let wrapping_password = generate_child_password();

        // Encode public keys
        let rsa_pub_b64 = b64_encode(&rsa_public_to_der(&rsa_pub)?);
        let mldsa_pub_b64 = b64_encode(&mldsa_pub_bytes);
        let public_content = format!("{}|{}", rsa_pub_b64, mldsa_pub_b64);

        // Encode private keys
        let rsa_priv_b64 = b64_encode(&rsa_private_to_der(&rsa_priv)?);
        let mldsa_priv_b64 = b64_encode(&mldsa_priv_bytes);
        let private_plaintext = format!("{}|{}", rsa_priv_b64, mldsa_priv_b64);

        // Encrypt private plaintext with master passphrase
        let encrypted = encrypt_aes(private_plaintext.as_bytes(), passphrase.as_bytes())?;
        let private_content = format!(
            "xsig_priv_v1|argon2id|aes256gcm|{}|{}|{}",
            b64_encode(&encrypted.salt),
            b64_encode(&encrypted.nonce),
            b64_encode(&encrypted.ciphertext)
        );

        // Encrypt wrapping password with master passphrase
        let encrypted_wrap = encrypt_aes(wrapping_password.as_bytes(), passphrase.as_bytes())?;
        let wrap_content = format!(
            "xsig_password_of_v1|argon2id|aes256gcm|{}|{}|{}",
            b64_encode(&encrypted_wrap.salt),
            b64_encode(&encrypted_wrap.nonce),
            b64_encode(&encrypted_wrap.ciphertext)
        );

        // Save public key
        write_public_file_secure(&public_path, &public_content)?;

        // Save private key
        if let Err(e) = write_private_file_secure(&private_path, &private_content) {
            let _ = std::fs::remove_file(&public_path);
            return Err(e);
        }

        // Save password-of key
        if let Err(e) = write_private_file_secure(&password_of_path, &wrap_content) {
            let _ = std::fs::remove_file(&public_path);
            let _ = std::fs::remove_file(&private_path);
            return Err(e);
        }

        println!("Master key created successfully.");
        Ok(())
    }

    fn passwd_master_key() -> Result<(), XsigError> {
        let storage_root = get_storage_root()?;
        enforce_storage_root_permissions(&storage_root)?;

        let private_path = storage_root.join("master.private");
        let password_of_path = storage_root.join("password-of.xpassword");

        if !private_path.exists() || !password_of_path.exists() {
            return Err(XsigError::Custom(
                "Error: master private key or wrapping password file does not exist".to_string(),
            ));
        }

        let old_passphrase = prompt_password_secure("Enter old master passphrase: ")?;

        // Decrypt master private key and password-of wrapping password to verify passphrase
        let decrypted_plaintext = decrypt_private_file(&private_path, &old_passphrase)?;
        let wrapping_password = decrypt_password_of_file(&password_of_path, &old_passphrase)?;

        let new_passphrase = prompt_new_passphrase(
            "Enter new master passphrase: ",
            "Confirm new master passphrase: ",
        )?;

        println!("Re-encrypting master private key...");
        let encrypted = encrypt_aes(decrypted_plaintext.as_bytes(), new_passphrase.as_bytes())?;
        let private_content = format!(
            "xsig_priv_v1|argon2id|aes256gcm|{}|{}|{}",
            b64_encode(&encrypted.salt),
            b64_encode(&encrypted.nonce),
            b64_encode(&encrypted.ciphertext)
        );

        println!("Re-encrypting wrapping password...");
        let encrypted_wrap = encrypt_aes(wrapping_password.as_bytes(), new_passphrase.as_bytes())?;
        let wrap_content = format!(
            "xsig_password_of_v1|argon2id|aes256gcm|{}|{}|{}",
            b64_encode(&encrypted_wrap.salt),
            b64_encode(&encrypted_wrap.nonce),
            b64_encode(&encrypted_wrap.ciphertext)
        );

        let backup_private_path = storage_root.join("master.private.bak");
        let backup_password_of_path = storage_root.join("password-of.xpassword.bak");

        let tmp_private_path = storage_root.join("master.private.tmp");
        let tmp_password_of_path = storage_root.join("password-of.xpassword.tmp");

        // 1. Write new contents to .tmp files securely
        write_private_file_secure(&tmp_private_path, &private_content)?;
        if let Err(e) = write_private_file_secure(&tmp_password_of_path, &wrap_content) {
            let _ = std::fs::remove_file(&tmp_private_path);
            return Err(e);
        }

        // 2. Create backups of original files
        let create_backups = || -> Result<(), std::io::Error> {
            std::fs::copy(&private_path, &backup_private_path)?;
            std::fs::copy(&password_of_path, &backup_password_of_path)?;
            Ok(())
        };

        if let Err(e) = create_backups() {
            let _ = std::fs::remove_file(&tmp_private_path);
            let _ = std::fs::remove_file(&tmp_password_of_path);
            let _ = std::fs::remove_file(&backup_private_path);
            let _ = std::fs::remove_file(&backup_password_of_path);
            return Err(XsigError::Custom(format!(
                "Failed to create backup files for rotation: {}",
                e
            )));
        }

        // 3. Perform the renames
        let perform_update = || -> Result<(), std::io::Error> {
            std::fs::rename(&tmp_password_of_path, &password_of_path)?;

            #[cfg(debug_assertions)]
            if std::env::var("XSIG_FAIL_SECOND_RENAME").is_ok() {
                return Err(std::io::Error::other("Injected failure"));
            }

            std::fs::rename(&tmp_private_path, &private_path)?;
            Ok(())
        };

        if let Err(e) = perform_update() {
            // Rollback: copy backup files back to original paths
            let _ = std::fs::copy(&backup_private_path, &private_path);
            let _ = std::fs::copy(&backup_password_of_path, &password_of_path);

            // Clean up
            let _ = std::fs::remove_file(&tmp_private_path);
            let _ = std::fs::remove_file(&tmp_password_of_path);
            let _ = std::fs::remove_file(&backup_private_path);
            let _ = std::fs::remove_file(&backup_password_of_path);

            return Err(XsigError::Custom(format!(
                "Rotation failed, rolled back to original state: {}",
                e
            )));
        }

        // 4. Clean up backups on success
        let _ = std::fs::remove_file(&backup_private_path);
        let _ = std::fs::remove_file(&backup_password_of_path);

        println!("Master passphrase updated successfully.");
        Ok(())
    }

    fn create_child_key(child_name: &str) -> Result<(), XsigError> {
        // 1. Validate child name
        validate_child_name(child_name)?;

        let storage_root = get_storage_root()?;
        enforce_storage_root_permissions(&storage_root)?;

        let master_public_path = storage_root.join("master.public");
        let master_private_path = storage_root.join("master.private");
        let password_of_path = storage_root.join("password-of.xpassword");

        // 2. If master key does not exist, fail
        if !master_public_path.exists()
            || !master_private_path.exists()
            || !password_of_path.exists()
        {
            return Err(XsigError::Custom(
                "No master key found. Create it first with: xsig create --master".to_string(),
            ));
        }

        // Preflight check: Fail early if the child directory already exists
        let child_dir = storage_root.join(child_name);
        if child_dir.exists() {
            return Err(XsigError::Custom(format!(
                "Error: Key directory already exists: {}",
                child_dir.display()
            )));
        }

        // 3. Prompt for master passphrase
        let master_passphrase = prompt_password_secure("Enter master passphrase: ")?;

        // 4. Decrypt master private key and password-of wrapping password
        println!("Decrypting master private key and wrapping password...");
        let master_plaintext = decrypt_private_file(&master_private_path, &master_passphrase)?;
        let wrapping_password = decrypt_password_of_file(&password_of_path, &master_passphrase)?;

        let master_fields: Vec<&str> = master_plaintext.split('|').collect();
        if master_fields.len() != 2 {
            return Err(XsigError::Custom(
                "Malformed master private key content".to_string(),
            ));
        }
        let master_rsa_priv = rsa_private_from_der(&b64_decode(master_fields[0])?)?;
        let master_mldsa_priv_bytes = b64_decode(master_fields[1])?;

        // 5. Generate child password (2048-bit random password, base64 encoded)
        let child_password = generate_child_password();

        // 6. Generate child key pairs
        println!(
            "Generating child keys for '{}' (RSA-4096 and ML-DSA-65)...",
            child_name
        );
        let (child_rsa_priv, child_rsa_pub) = generate_rsa_keypair()?;
        let (child_mldsa_pub_bytes, child_mldsa_priv_bytes) = generate_mldsa_keypair()?;

        // 7. Construct and sign child identity payload
        let child_rsa_pub_b64 = b64_encode(&rsa_public_to_der(&child_rsa_pub)?);
        let child_mldsa_pub_b64 = b64_encode(&child_mldsa_pub_bytes);
        let payload_str = format!(
            "{}|{}|{}",
            child_name, child_rsa_pub_b64, child_mldsa_pub_b64
        );

        let rsa_sig = rsa_sign(&master_rsa_priv, payload_str.as_bytes())?;
        let mldsa_sig = mldsa_sign(&master_mldsa_priv_bytes, payload_str.as_bytes())?;

        // 8. Write files to child directory atomically
        create_child_dir_secure(&child_dir)?;

        let write_files = || -> Result<(), XsigError> {
            // Write child public key
            let child_public_path = child_dir.join(format!("{}.public", child_name));
            let child_public_content = format!("{}|{}", child_rsa_pub_b64, child_mldsa_pub_b64);
            write_public_file_secure(&child_public_path, &child_public_content)?;

            // Write child private key (encrypted with the generated child_password)
            let child_private_path = child_dir.join(format!("{}.private", child_name));
            let child_private_plaintext = format!(
                "{}|{}",
                b64_encode(&rsa_private_to_der(&child_rsa_priv)?),
                b64_encode(&child_mldsa_priv_bytes)
            );
            let encrypted = encrypt_aes(
                child_private_plaintext.as_bytes(),
                child_password.as_bytes(),
            )?;
            let child_private_content = format!(
                "xsig_priv_v1|argon2id|aes256gcm|{}|{}|{}",
                b64_encode(&encrypted.salt),
                b64_encode(&encrypted.nonce),
                b64_encode(&encrypted.ciphertext)
            );
            write_private_file_secure(&child_private_path, &child_private_content)?;

            // Write child signed identity record (.xsig)
            let child_xsig_path = child_dir.join(format!("{}.xsig", child_name));
            let child_xsig_content = format!(
                "{}|{}|{}|{}|{}",
                child_name,
                child_rsa_pub_b64,
                child_mldsa_pub_b64,
                b64_encode(&rsa_sig),
                b64_encode(&mldsa_sig)
            );
            write_public_file_secure(&child_xsig_path, &child_xsig_content)?;

            // Write child password file (<child_name>.xpassword, encrypted with the wrapping_password, permissions 0600)
            let xpassword_path = child_dir.join(format!("{}.xpassword", child_name));
            let password_encrypted =
                encrypt_aes(child_password.as_bytes(), wrapping_password.as_bytes())?;
            let xpassword_content = format!(
                "xsig_xpassword_v1|argon2id|aes256gcm|{}|{}|{}",
                b64_encode(&password_encrypted.salt),
                b64_encode(&password_encrypted.nonce),
                b64_encode(&password_encrypted.ciphertext)
            );
            write_private_file_secure(&xpassword_path, &xpassword_content)?;

            Ok(())
        };

        if let Err(e) = write_files() {
            if child_dir.exists() {
                let _ = std::fs::remove_dir_all(&child_dir);
            }
            return Err(e);
        }

        println!("Child key '{}' created successfully.", child_name);
        Ok(())
    }

    fn copy_child_password(child_name: &str) -> Result<(), XsigError> {
        // 1. Validate child name
        validate_child_name(child_name)?;

        let storage_root = get_storage_root()?;
        enforce_storage_root_permissions(&storage_root)?;

        let child_dir = storage_root.join(child_name);
        let xpassword_path = child_dir.join(format!("{}.xpassword", child_name));
        let password_of_path = storage_root.join("password-of.xpassword");

        // 2. Fail if <child_name>.xpassword does not exist
        if !xpassword_path.exists() {
            return Err(XsigError::Custom(format!(
                "No stored password found for key '{}'. This key may have been created before generated child passwords were supported.",
                child_name
            )));
        }

        if !password_of_path.exists() {
            return Err(XsigError::Custom(
                "No master password-of key found. Make sure your master key is initialized."
                    .to_string(),
            ));
        }

        // 3. Prompt for master passphrase
        let master_passphrase = prompt_password_secure("Enter master passphrase: ")?;

        // 4. Decrypt password-of wrapping password
        let wrapping_password = decrypt_password_of_file(&password_of_path, &master_passphrase)?;

        // 5. Decrypt <child_name>.xpassword using the wrapping password
        let decrypted_password = decrypt_xpassword_file(&xpassword_path, &wrapping_password)?;

        // 6. Copy the password to the system clipboard
        copy_to_clipboard(&decrypted_password)?;

        println!("Password copied to clipboard.");
        println!("Warning: The password remains in the clipboard until overwritten.");

        Ok(())
    }

    fn handle_sign(
        private: &Path,
        delegation: &Path,
        file: &Path,
        out: Option<&Path>,
    ) -> Result<(), XsigError> {
        // 1. Read child private key record content
        let encrypted_child_private_record = read_file_to_string(private)?;

        // 2. Read delegation record content
        let delegation_record = read_file_to_string(delegation)?;

        // 3. Read file bytes
        let file_bytes = std::fs::read(file).map_err(|e| {
            XsigError::Custom(format!("Failed to read file '{}': {}", file.display(), e))
        })?;

        // 4. Read password from stdin
        let mut password = String::new();
        std::io::stdin()
            .read_line(&mut password)
            .map_err(|e| XsigError::Custom(format!("Failed to read password from stdin: {}", e)))?;
        let password = password
            .trim_end_matches('\n')
            .trim_end_matches('\r')
            .to_string();
        if password.is_empty() {
            return Err(XsigError::Custom(
                "Error: No password provided on stdin".to_string(),
            ));
        }

        // 5. Compute signature via the reusable library API
        let xsigfile_content = xsig::sign_file_with_delegation(
            &encrypted_child_private_record,
            &password,
            &delegation_record,
            &file_bytes,
        )?;

        // 6. Determine output file path
        let out_path = match out {
            Some(p) => p.to_path_buf(),
            None => {
                let mut os_str = file.as_os_str().to_os_string();
                os_str.push(".xsigfile");
                PathBuf::from(os_str)
            }
        };

        // 7. Write output
        std::fs::write(&out_path, xsigfile_content.as_bytes()).map_err(|e| {
            XsigError::Custom(format!(
                "Failed to write signature to '{}': {}",
                out_path.display(),
                e
            ))
        })?;

        Ok(())
    }

    fn handle_verify(master_public: &Path, file: &Path, signature: &Path) -> Result<(), XsigError> {
        // 1. Read master public key record
        let master_public_record = read_file_to_string(master_public)?;

        // 2. Read file bytes
        let file_bytes = std::fs::read(file).map_err(|e| {
            XsigError::Custom(format!("Failed to read file '{}': {}", file.display(), e))
        })?;

        // 3. Read signature record (.xsigfile)
        let xsigfile_record = read_file_to_string(signature)?;

        // 4. Call verify_file_with_master_public
        let verified = xsig::verify_file_with_master_public(
            &master_public_record,
            &file_bytes,
            &xsigfile_record,
        )?;

        println!("Signature verified successfully.");
        println!("Verified child key: {}", verified.child_name);

        Ok(())
    }
}

#[cfg(feature = "cli")]
fn main() {
    use clap::Parser;
    let cli = cli_impl::Cli::parse();
    if let Err(e) = cli_impl::run(cli) {
        eprintln!("{}", e);
        std::process::exit(1);
    }
}

#[cfg(not(feature = "cli"))]
fn main() {
    eprintln!("Error: CLI feature is not enabled.");
    std::process::exit(1);
}
