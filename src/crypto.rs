use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::{prelude::BASE64_STANDARD, Engine};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use rand::{rngs::OsRng, RngCore};
use rsa::{
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey},
    pss::{BlindedSigningKey, VerifyingKey},
    signature::{RandomizedSigner, SignatureEncoding, Verifier as RsaVerifier},
    RsaPrivateKey, RsaPublicKey,
};
use sha2::Sha256;
use std::convert::TryFrom;

use crate::error::XsigError;

// --- Base64 Helpers ---
pub fn b64_encode(data: &[u8]) -> String {
    BASE64_STANDARD.encode(data)
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>, XsigError> {
    BASE64_STANDARD.decode(s.trim()).map_err(XsigError::Base64)
}

// --- KDF (Argon2id) ---
pub fn derive_key(passphrase: &[u8], salt: &[u8]) -> Result<[u8; 32], XsigError> {
    let mut key = [0u8; 32];
    argon2::Argon2::default()
        .hash_password_into(passphrase, salt, &mut key)
        .map_err(|e| XsigError::Custom(format!("Argon2 derivation failed: {}", e)))?;
    Ok(key)
}

// --- Symmetric Encryption (AES-256-GCM) ---
pub struct EncryptedData {
    pub salt: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

pub fn encrypt_aes(plaintext: &[u8], passphrase: &[u8]) -> Result<EncryptedData, XsigError> {
    // Generate 16-byte random salt
    let mut salt = vec![0u8; 16];
    OsRng.fill_bytes(&mut salt);

    // Generate 12-byte random nonce
    let mut nonce_bytes = vec![0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);

    // Derive key
    let key = derive_key(passphrase, &salt)?;

    // Initialize cipher and encrypt
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| XsigError::Custom(format!("Failed to initialize AES-GCM: {}", e)))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| XsigError::Custom(format!("AES-GCM encryption failed: {}", e)))?;

    Ok(EncryptedData {
        salt,
        nonce: nonce_bytes,
        ciphertext,
    })
}

pub fn decrypt_aes(
    ciphertext: &[u8],
    salt: &[u8],
    nonce_bytes: &[u8],
    passphrase: &[u8],
) -> Result<Vec<u8>, XsigError> {
    // Derive key
    let key = derive_key(passphrase, salt)?;

    // Initialize cipher and decrypt
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| XsigError::Custom(format!("Failed to initialize AES-GCM: {}", e)))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| XsigError::Custom(format!("AES-GCM decryption failed: {}", e)))?;

    Ok(plaintext)
}

// --- Classic Crypto (RSA-4096 / RSA-PSS with SHA-256) ---
pub fn generate_rsa_keypair() -> Result<(RsaPrivateKey, RsaPublicKey), XsigError> {
    let mut rng = OsRng;
    let priv_key = RsaPrivateKey::new(&mut rng, 4096)?;
    let pub_key = RsaPublicKey::from(&priv_key);
    Ok((priv_key, pub_key))
}

pub fn rsa_private_to_der(priv_key: &RsaPrivateKey) -> Result<Vec<u8>, XsigError> {
    let doc = priv_key
        .to_pkcs8_der()
        .map_err(|e| XsigError::Custom(format!("Failed to encode private key to PKCS#8: {}", e)))?;
    Ok(doc.as_bytes().to_vec())
}

pub fn rsa_private_from_der(der: &[u8]) -> Result<RsaPrivateKey, XsigError> {
    RsaPrivateKey::from_pkcs8_der(der)
        .map_err(|e| XsigError::Custom(format!("Invalid private key DER: {}", e)))
}

pub fn rsa_public_to_der(pub_key: &RsaPublicKey) -> Result<Vec<u8>, XsigError> {
    let doc = pub_key.to_public_key_der().map_err(|e| {
        XsigError::Custom(format!(
            "Failed to encode public key to SubjectPublicKeyInfo: {}",
            e
        ))
    })?;
    Ok(doc.as_bytes().to_vec())
}

pub fn rsa_public_from_der(der: &[u8]) -> Result<RsaPublicKey, XsigError> {
    RsaPublicKey::from_public_key_der(der)
        .map_err(|e| XsigError::Custom(format!("Invalid public key DER: {}", e)))
}

pub fn rsa_sign(priv_key: &RsaPrivateKey, payload: &[u8]) -> Result<Vec<u8>, XsigError> {
    let mut rng = OsRng;
    let signing_key = BlindedSigningKey::<Sha256>::new(priv_key.clone());
    let sig = signing_key.sign_with_rng(&mut rng, payload);
    Ok(sig.to_bytes().to_vec())
}

pub fn rsa_verify(
    pub_key: &RsaPublicKey,
    payload: &[u8],
    sig_bytes: &[u8],
) -> Result<bool, XsigError> {
    let verifying_key = VerifyingKey::<Sha256>::new(pub_key.clone());
    let sig = rsa::pss::Signature::try_from(sig_bytes)
        .map_err(|e| XsigError::Custom(format!("Invalid RSA signature format: {}", e)))?;
    let is_valid = verifying_key.verify(payload, &sig).is_ok();
    Ok(is_valid)
}

// --- Post-Quantum Crypto (ML-DSA-65 / Dilithium3) ---
pub fn generate_mldsa_keypair() -> Result<(Vec<u8>, Vec<u8>), XsigError> {
    let (pk, sk) = ml_dsa_65::try_keygen().map_err(XsigError::Fips204)?;
    Ok((pk.into_bytes().to_vec(), sk.into_bytes().to_vec()))
}

pub fn mldsa_sign(sk_bytes: &[u8], message: &[u8]) -> Result<Vec<u8>, XsigError> {
    let sk_array: <ml_dsa_65::PrivateKey as SerDes>::ByteArray = sk_bytes
        .try_into()
        .map_err(|_| XsigError::Custom("Invalid ML-DSA-65 private key length".to_string()))?;
    let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_array).map_err(XsigError::Fips204)?;
    let sig = sk.try_sign(message, &[]).map_err(XsigError::Fips204)?;
    Ok(sig.to_vec())
}

pub fn mldsa_verify(pk_bytes: &[u8], message: &[u8], sig_bytes: &[u8]) -> Result<bool, XsigError> {
    let pk_array: <ml_dsa_65::PublicKey as SerDes>::ByteArray = pk_bytes
        .try_into()
        .map_err(|_| XsigError::Custom("Invalid ML-DSA-65 public key length".to_string()))?;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_array).map_err(XsigError::Fips204)?;

    // In fips204, the signature is a [u8; 3309] raw array
    let sig_array: [u8; 3309] = sig_bytes
        .try_into()
        .map_err(|_| XsigError::Custom("Invalid ML-DSA-65 signature length".to_string()))?;

    let is_valid = pk.verify(message, &sig_array, &[]);
    Ok(is_valid)
}
