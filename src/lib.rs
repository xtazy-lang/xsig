pub mod crypto;
pub mod error;
pub mod storage;

use crate::error::XsigError;

pub struct VerifiedXsigFile {
    pub child_name: String,
}

pub fn decrypt_private_record(content: &str, passphrase: &str) -> Result<String, XsigError> {
    let fields: Vec<&str> = content.trim().split('|').collect();
    if fields.len() != 6 {
        return Err(XsigError::Custom(
            "Malformed private key file: incorrect field count".to_string(),
        ));
    }
    if fields[0] != "xsig_priv_v1" || fields[1] != "argon2id" || fields[2] != "aes256gcm" {
        return Err(XsigError::Custom(
            "Unsupported private key file format".to_string(),
        ));
    }

    let salt = crypto::b64_decode(fields[3])?;
    if salt.is_empty() {
        return Err(XsigError::Custom(
            "Invalid private key: Argon2 salt cannot be empty".to_string(),
        ));
    }

    let nonce = crypto::b64_decode(fields[4])?;
    if nonce.len() != 12 {
        return Err(XsigError::Custom(
            "Invalid private key: AES-GCM nonce must be exactly 12 bytes".to_string(),
        ));
    }

    let ciphertext = crypto::b64_decode(fields[5])?;
    if ciphertext.is_empty() {
        return Err(XsigError::Custom(
            "Invalid private key: ciphertext cannot be empty".to_string(),
        ));
    }

    let plaintext_bytes = crypto::decrypt_aes(&ciphertext, &salt, &nonce, passphrase.as_bytes())
        .map_err(|_| XsigError::Custom("Incorrect passphrase".to_string()))?;

    let plaintext_str = String::from_utf8(plaintext_bytes)
        .map_err(|_| XsigError::Custom("Decrypted private key is not valid UTF-8".to_string()))?;

    Ok(plaintext_str)
}

pub fn sign_file_with_delegation(
    encrypted_child_private_record: &str,
    child_password: &str,
    delegation_record: &str,
    file_bytes: &[u8],
) -> Result<String, XsigError> {
    // 1. Decrypt private key record
    let child_plaintext = decrypt_private_record(encrypted_child_private_record, child_password)?;
    let child_fields: Vec<&str> = child_plaintext.split('|').collect();
    if child_fields.len() != 2 {
        return Err(XsigError::Custom(
            "Malformed child private key content".to_string(),
        ));
    }
    let child_rsa_priv = crypto::rsa_private_from_der(&crypto::b64_decode(child_fields[0])?)?;
    let child_mldsa_priv_bytes = crypto::b64_decode(child_fields[1])?;

    // 2. Parse delegation record
    let delegation_fields: Vec<&str> = delegation_record.trim().split('|').collect();
    if delegation_fields.len() != 5 {
        return Err(XsigError::Custom(
            "Malformed child delegation record: incorrect field count".to_string(),
        ));
    }
    let child_name = delegation_fields[0];
    let child_rsa_pub_b64 = delegation_fields[1];
    let child_mldsa_pub_b64 = delegation_fields[2];
    let master_rsa_signature_b64 = delegation_fields[3];
    let master_mldsa_signature_b64 = delegation_fields[4];

    // 3. Compute file digest
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(file_bytes);
    let file_digest = hasher.finalize();

    // 4. Sign file digest
    let rsa_sig = crypto::rsa_sign(&child_rsa_priv, &file_digest)?;
    let mldsa_sig = crypto::mldsa_sign(&child_mldsa_priv_bytes, &file_digest)?;

    // 5. Verify the produced child file signatures against the child public keys from the delegation
    // before writing the .xsigfile. This catches mismatched --private and --delegation inputs early.
    let child_rsa_pub_bytes = crypto::b64_decode(child_rsa_pub_b64)?;
    let child_rsa_pub = crypto::rsa_public_from_der(&child_rsa_pub_bytes)?;
    let child_mldsa_pub_bytes = crypto::b64_decode(child_mldsa_pub_b64)?;

    let rsa_ok = crypto::rsa_verify(&child_rsa_pub, &file_digest, &rsa_sig)?;
    let mldsa_ok = crypto::mldsa_verify(&child_mldsa_pub_bytes, &file_digest, &mldsa_sig)?;

    if !rsa_ok || !mldsa_ok {
        return Err(XsigError::Custom(
            "Signing fails: --private does not match the child public keys in --delegation"
                .to_string(),
        ));
    }

    // 6. Return .xsigfile contents (7 fields)
    let child_rsa_file_sig_b64 = crypto::b64_encode(&rsa_sig);
    let child_mldsa_file_sig_b64 = crypto::b64_encode(&mldsa_sig);

    Ok(format!(
        "{}|{}|{}|{}|{}|{}|{}",
        child_name,
        child_rsa_pub_b64,
        child_mldsa_pub_b64,
        master_rsa_signature_b64,
        master_mldsa_signature_b64,
        child_rsa_file_sig_b64,
        child_mldsa_file_sig_b64
    ))
}

pub fn verify_file_with_master_public(
    master_public_record: &str,
    file_bytes: &[u8],
    xsigfile_record: &str,
) -> Result<VerifiedXsigFile, XsigError> {
    // 1. Parse master public record
    let master_fields: Vec<&str> = master_public_record.trim().split('|').collect();
    if master_fields.len() != 2 {
        return Err(XsigError::Custom(
            "Malformed master public key record: incorrect field count".to_string(),
        ));
    }
    let master_rsa_pub_bytes = crypto::b64_decode(master_fields[0])?;
    let master_rsa_pub = crypto::rsa_public_from_der(&master_rsa_pub_bytes)?;
    let master_mldsa_pub_bytes = crypto::b64_decode(master_fields[1])?;

    // 2. Parse xsigfile record
    let xsig_fields: Vec<&str> = xsigfile_record.trim().split('|').collect();
    if xsig_fields.len() != 7 {
        return Err(XsigError::Custom(
            "Malformed xsigfile record: incorrect field count".to_string(),
        ));
    }
    let child_name = xsig_fields[0];
    let child_rsa_pub_b64 = xsig_fields[1];
    let child_mldsa_pub_b64 = xsig_fields[2];
    let master_rsa_signature_b64 = xsig_fields[3];
    let master_mldsa_signature_b64 = xsig_fields[4];
    let child_rsa_file_signature_b64 = xsig_fields[5];
    let child_mldsa_file_signature_b64 = xsig_fields[6];

    // 3. Reconstruct delegation payload
    let delegation_payload = format!(
        "{}|{}|{}",
        child_name, child_rsa_pub_b64, child_mldsa_pub_b64
    );

    // 4. Verify master signatures over delegation payload
    let master_rsa_sig = crypto::b64_decode(master_rsa_signature_b64)?;
    let master_mldsa_sig = crypto::b64_decode(master_mldsa_signature_b64)?;

    let rsa_delegation_ok = crypto::rsa_verify(
        &master_rsa_pub,
        delegation_payload.as_bytes(),
        &master_rsa_sig,
    )?;
    let mldsa_delegation_ok = crypto::mldsa_verify(
        &master_mldsa_pub_bytes,
        delegation_payload.as_bytes(),
        &master_mldsa_sig,
    )?;

    if !rsa_delegation_ok || !mldsa_delegation_ok {
        return Err(XsigError::Custom(
            "Invalid delegation: master signatures do not match delegation record".to_string(),
        ));
    }

    // 5. Compute file digest
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(file_bytes);
    let file_digest = hasher.finalize();

    // 6. Verify child signatures over raw 32-byte digest
    let child_rsa_pub_bytes = crypto::b64_decode(child_rsa_pub_b64)?;
    let child_rsa_pub = crypto::rsa_public_from_der(&child_rsa_pub_bytes)?;
    let child_mldsa_pub_bytes = crypto::b64_decode(child_mldsa_pub_b64)?;

    let child_rsa_sig = crypto::b64_decode(child_rsa_file_signature_b64)?;
    let child_mldsa_sig = crypto::b64_decode(child_mldsa_file_signature_b64)?;

    let rsa_file_ok = crypto::rsa_verify(&child_rsa_pub, &file_digest, &child_rsa_sig)?;
    let mldsa_file_ok =
        crypto::mldsa_verify(&child_mldsa_pub_bytes, &file_digest, &child_mldsa_sig)?;

    if !rsa_file_ok || !mldsa_file_ok {
        return Err(XsigError::Custom(
            "Invalid signature: child signatures do not match file digest".to_string(),
        ));
    }

    Ok(VerifiedXsigFile {
        child_name: child_name.to_string(),
    })
}
