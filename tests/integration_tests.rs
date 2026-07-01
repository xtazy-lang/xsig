use std::io::Write;
use std::process::{Command, Stdio};
use xsig::crypto::{b64_decode, mldsa_verify, rsa_public_from_der, rsa_verify};

// Find the path to the compiled binary under test
fn get_bin_path() -> std::path::PathBuf {
    let mut path = std::env::current_exe().expect("Failed to get current exe path");
    path.pop(); // Pop test executable name
    if path.ends_with("deps") {
        path.pop(); // Pop "deps"
    }
    path.push("xsig");
    path
}

// Create a unique temporary directory for a test sandbox
fn temp_dir(name: &str) -> std::path::PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!("xsig_test_{}_{}", name, rand::random::<u32>()));
    std::fs::create_dir_all(&path).unwrap();
    path
}

// Helper to spawn the xsig binary and feed it stdin inputs
fn run_xsig(args: &[&str], inputs: &[&str], sandbox_home: &str) -> std::process::Output {
    let bin = get_bin_path();
    let mut cmd = Command::new(bin);
    cmd.args(args);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.stdin(Stdio::piped());

    // Redirect home to the sandbox directory to isolate the test
    cmd.env("HOME", sandbox_home);

    // Set mock clipboard file path inside the sandbox
    let mock_cb_path = std::path::PathBuf::from(sandbox_home).join("mock_clipboard.txt");
    cmd.env("XSIG_MOCK_CLIPBOARD", mock_cb_path);

    let mut child = cmd.spawn().expect("Failed to spawn process");

    if !inputs.is_empty() {
        let mut stdin = child.stdin.take().expect("Failed to open stdin");
        for input in inputs {
            writeln!(stdin, "{}", input).expect("Failed to write to stdin");
        }
    }

    child.wait_with_output().expect("Failed to wait for child")
}

#[test]
fn test_master_creation() {
    let test_home = temp_dir("master_creation");
    let test_home_str = test_home.to_str().unwrap();
    let storage_root = test_home.join(".xsig");

    // 1. Create master key
    let output = run_xsig(
        &["create", "--master"],
        &["password123", "password123"],
        test_home_str,
    );

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Check files exist in ~/.xsig (which is sandbox_home/.xsig)
    let pub_path = storage_root.join("master.public");
    let priv_path = storage_root.join("master.private");
    let wrap_path = storage_root.join("password-of.xpassword");
    assert!(pub_path.exists());
    assert!(priv_path.exists());
    assert!(wrap_path.exists());

    // Check permissions on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let root_meta = std::fs::metadata(&storage_root).unwrap();
        assert_eq!(root_meta.mode() & 0o777, 0o700);

        let priv_meta = std::fs::metadata(&priv_path).unwrap();
        assert_eq!(priv_meta.mode() & 0o777, 0o600);

        let wrap_meta = std::fs::metadata(&wrap_path).unwrap();
        assert_eq!(wrap_meta.mode() & 0o777, 0o600);
    }

    // 2. Creating it again must fail
    let output2 = run_xsig(
        &["create", "--master"],
        &["password123", "password123"],
        test_home_str,
    );
    assert!(!output2.status.success());
    let stderr = String::from_utf8_lossy(&output2.stderr);
    assert!(stderr.contains("Error: Master key already exists"));
}

#[test]
fn test_master_passwd() {
    let test_home = temp_dir("master_passwd");
    let test_home_str = test_home.to_str().unwrap();

    // 1. Create master
    let output = run_xsig(
        &["create", "--master"],
        &["old_pass", "old_pass"],
        test_home_str,
    );
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // 2. Passwd with wrong password -> should fail
    let output_wrong = run_xsig(
        &["passwd", "--master"],
        &["wrong_pass", "new_pass", "new_pass"],
        test_home_str,
    );
    assert!(!output_wrong.status.success());

    // 3. Passwd with correct password -> should succeed
    let output_ok = run_xsig(
        &["passwd", "--master"],
        &["old_pass", "new_pass", "new_pass"],
        test_home_str,
    );
    assert!(
        output_ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output_ok.stderr)
    );

    // 4. Verify we can decrypt with the new password by creating a child key
    let output_child = run_xsig(&["create", "child"], &["new_pass"], test_home_str);
    assert!(
        output_child.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output_child.stderr)
    );

    // Verify it fails with the old password
    let output_child_old = run_xsig(&["create", "child2"], &["old_pass"], test_home_str);
    assert!(!output_child_old.status.success());
}

#[test]
fn test_child_validation() {
    let test_home = temp_dir("child_validation");
    let test_home_str = test_home.to_str().unwrap();

    // Create master first
    let output = run_xsig(
        &["create", "--master"],
        &["master_pass", "master_pass"],
        test_home_str,
    );
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // 1. Invalid child name (uppercase)
    let output_upper = run_xsig(&["create", "Child"], &["master_pass"], test_home_str);
    assert!(!output_upper.status.success());
    let stderr = String::from_utf8_lossy(&output_upper.stderr);
    assert!(stderr.contains("Error: Key name"));

    // 2. Invalid child name (special chars)
    let output_spec = run_xsig(&["create", "child-key"], &["master_pass"], test_home_str);
    assert!(!output_spec.status.success());
}

#[test]
fn test_child_creation_and_signature_verification() {
    let test_home = temp_dir("child_signature");
    let test_home_str = test_home.to_str().unwrap();
    let storage_root = test_home.join(".xsig");

    // 1. Create master
    let output = run_xsig(
        &["create", "--master"],
        &["master_pass", "master_pass"],
        test_home_str,
    );
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // 2. Create child key "child_key"
    let output_child = run_xsig(&["create", "child_key"], &["master_pass"], test_home_str);
    assert!(
        output_child.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output_child.stderr)
    );

    // 3. Verify child files exist
    let child_dir = storage_root.join("child_key");
    let child_pub_path = child_dir.join("child_key.public");
    let child_priv_path = child_dir.join("child_key.private");
    let child_xsig_path = child_dir.join("child_key.xsig");
    let child_xpass_path = child_dir.join("child_key.xpassword");
    let password_of_path = storage_root.join("password-of.xpassword");

    assert!(child_pub_path.exists());
    assert!(child_priv_path.exists());
    assert!(child_xsig_path.exists());
    assert!(child_xpass_path.exists());
    assert!(password_of_path.exists());

    // Check permissions on child private key, child_key.xpassword, and password-of
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let child_priv_meta = std::fs::metadata(&child_priv_path).unwrap();
        assert_eq!(child_priv_meta.mode() & 0o777, 0o600);

        let child_xpass_meta = std::fs::metadata(&child_xpass_path).unwrap();
        assert_eq!(child_xpass_meta.mode() & 0o777, 0o600);

        let password_of_meta = std::fs::metadata(&password_of_path).unwrap();
        assert_eq!(password_of_meta.mode() & 0o777, 0o600);
    }

    // 4. Verify password-of.xpassword format and decrypt it
    let wrap_content = std::fs::read_to_string(&password_of_path).unwrap();
    let wrap_fields: Vec<&str> = wrap_content.trim().split('|').collect();
    assert_eq!(wrap_fields.len(), 6);
    assert_eq!(wrap_fields[0], "xsig_password_of_v1");
    assert_eq!(wrap_fields[1], "argon2id");
    assert_eq!(wrap_fields[2], "aes256gcm");

    let wrap_salt = b64_decode(wrap_fields[3]).unwrap();
    let wrap_nonce = b64_decode(wrap_fields[4]).unwrap();
    let wrap_ciphertext = b64_decode(wrap_fields[5]).unwrap();

    let wrapping_password_bytes =
        xsig::crypto::decrypt_aes(&wrap_ciphertext, &wrap_salt, &wrap_nonce, b"master_pass")
            .unwrap();
    let wrapping_password = String::from_utf8(wrapping_password_bytes).unwrap();

    // Verify wrapping password base64-decodes to exactly 256 bytes
    let decoded_wrapping_bytes = b64_decode(&wrapping_password).unwrap();
    assert_eq!(decoded_wrapping_bytes.len(), 256);

    // 5. Verify the child's child_key.xpassword format and decrypt it using the wrapping password
    let xpass_content = std::fs::read_to_string(&child_xpass_path).unwrap();
    let xpass_fields: Vec<&str> = xpass_content.trim().split('|').collect();
    assert_eq!(xpass_fields.len(), 6);
    assert_eq!(xpass_fields[0], "xsig_xpassword_v1");
    assert_eq!(xpass_fields[1], "argon2id");
    assert_eq!(xpass_fields[2], "aes256gcm");

    let xpass_salt = b64_decode(xpass_fields[3]).unwrap();
    let xpass_nonce = b64_decode(xpass_fields[4]).unwrap();
    let xpass_ciphertext = b64_decode(xpass_fields[5]).unwrap();

    // Decrypting with master_pass must fail (envelope encryption!)
    assert!(xsig::crypto::decrypt_aes(
        &xpass_ciphertext,
        &xpass_salt,
        &xpass_nonce,
        b"master_pass",
    )
    .is_err());

    // Decrypting with wrapping_password must succeed
    let decrypted_password_bytes = xsig::crypto::decrypt_aes(
        &xpass_ciphertext,
        &xpass_salt,
        &xpass_nonce,
        wrapping_password.as_bytes(),
    )
    .unwrap();
    let decrypted_password = String::from_utf8(decrypted_password_bytes).unwrap();

    // Verify the decrypted child password base64-decodes to exactly 256 bytes
    let decoded_password_bytes = b64_decode(&decrypted_password).unwrap();
    assert_eq!(decoded_password_bytes.len(), 256);

    // 6. Verify the decrypted child password successfully decrypts the child's private key
    let child_priv_content = std::fs::read_to_string(&child_priv_path).unwrap();
    let child_priv_fields: Vec<&str> = child_priv_content.trim().split('|').collect();
    assert_eq!(child_priv_fields.len(), 6);
    assert_eq!(child_priv_fields[0], "xsig_priv_v1");

    let child_salt = b64_decode(child_priv_fields[3]).unwrap();
    let child_nonce = b64_decode(child_priv_fields[4]).unwrap();
    let child_ciphertext = b64_decode(child_priv_fields[5]).unwrap();

    let child_keys_plaintext_bytes = xsig::crypto::decrypt_aes(
        &child_ciphertext,
        &child_salt,
        &child_nonce,
        decrypted_password.as_bytes(),
    )
    .unwrap();
    let child_keys_plaintext = String::from_utf8(child_keys_plaintext_bytes).unwrap();
    assert!(child_keys_plaintext.contains('|'));

    // 7. Leak Prevention Check
    // Verify that child password and wrapping password are NEVER printed to stdout/stderr
    let create_stdout = String::from_utf8_lossy(&output_child.stdout);
    let create_stderr = String::from_utf8_lossy(&output_child.stderr);
    assert!(!create_stdout.contains(&decrypted_password));
    assert!(!create_stderr.contains(&decrypted_password));
    assert!(!create_stdout.contains(&wrapping_password));
    assert!(!create_stderr.contains(&wrapping_password));

    // 8. Cryptographically verify the signatures in .xsig
    let master_pub_content = std::fs::read_to_string(storage_root.join("master.public")).unwrap();
    let master_pub_fields: Vec<&str> = master_pub_content.trim().split('|').collect();
    assert_eq!(master_pub_fields.len(), 2);
    let master_rsa_pub_bytes = b64_decode(master_pub_fields[0]).unwrap();
    let master_mldsa_pub_bytes = b64_decode(master_pub_fields[1]).unwrap();

    let child_xsig_content = std::fs::read_to_string(&child_xsig_path).unwrap();
    let child_xsig_fields: Vec<&str> = child_xsig_content.trim().split('|').collect();
    assert_eq!(child_xsig_fields.len(), 5);

    let child_name = child_xsig_fields[0];
    let child_rsa_pub_b64 = child_xsig_fields[1];
    let child_mldsa_pub_b64 = child_xsig_fields[2];
    let rsa_sig_b64 = child_xsig_fields[3];
    let mldsa_sig_b64 = child_xsig_fields[4];

    assert_eq!(child_name, "child_key");

    let payload = format!(
        "{}|{}|{}",
        child_name, child_rsa_pub_b64, child_mldsa_pub_b64
    );
    let rsa_sig_bytes = b64_decode(rsa_sig_b64).unwrap();
    let mldsa_sig_bytes = b64_decode(mldsa_sig_b64).unwrap();
    let master_rsa_pub = rsa_public_from_der(&master_rsa_pub_bytes).unwrap();

    let rsa_ok = rsa_verify(&master_rsa_pub, payload.as_bytes(), &rsa_sig_bytes).unwrap();
    assert!(rsa_ok, "RSA signature verification failed");

    let mldsa_ok = mldsa_verify(
        &master_mldsa_pub_bytes,
        payload.as_bytes(),
        &mldsa_sig_bytes,
    )
    .unwrap();
    assert!(mldsa_ok, "ML-DSA signature verification failed");

    // 9. Verify copy-passwd copies the generated password successfully to the mock clipboard
    let output_copy = run_xsig(
        &["copy-passwd", "child_key"],
        &["master_pass"],
        test_home_str,
    );
    assert!(
        output_copy.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output_copy.stderr)
    );
    let stdout = String::from_utf8_lossy(&output_copy.stdout);
    assert!(stdout.contains("Password copied to clipboard."));
    assert!(stdout.contains("Warning: The password remains in the clipboard"));

    // Verify copy-passwd output does NOT print the decrypted child password or wrapping password
    let copy_stderr = String::from_utf8_lossy(&output_copy.stderr);
    assert!(!stdout.contains(&decrypted_password));
    assert!(!copy_stderr.contains(&decrypted_password));
    assert!(!stdout.contains(&wrapping_password));
    assert!(!copy_stderr.contains(&wrapping_password));

    // Read the mock clipboard file and assert it matches the child password
    let mock_cb_path = test_home.join("mock_clipboard.txt");
    assert!(mock_cb_path.exists());
    let cb_text = std::fs::read_to_string(&mock_cb_path).unwrap();
    assert_eq!(cb_text, decrypted_password);

    // 10. Verify wrong master passphrase cannot decrypt child_key.xpassword or password-of
    let output_wrong_copy = run_xsig(
        &["copy-passwd", "child_key"],
        &["wrong_pass"],
        test_home_str,
    );
    assert!(!output_wrong_copy.status.success());

    // 11. Verify copy-passwd fails for invalid child names
    let output_invalid_copy = run_xsig(
        &["copy-passwd", "invalid-name"],
        &["master_pass"],
        test_home_str,
    );
    assert!(!output_invalid_copy.status.success());

    // 12. Verify copy-passwd master fails
    let output_master_copy = run_xsig(&["copy-passwd", "master"], &["master_pass"], test_home_str);
    assert!(!output_master_copy.status.success());

    // Backup clean files for rotation testing
    let xpass_backup = std::fs::read_to_string(&child_xpass_path).unwrap();
    let wrap_backup = std::fs::read_to_string(&password_of_path).unwrap();

    // 13. Verify copy-passwd fails clearly when child_key.xpassword is missing
    std::fs::remove_file(&child_xpass_path).unwrap();
    let output_missing = run_xsig(
        &["copy-passwd", "child_key"],
        &["master_pass"],
        test_home_str,
    );
    assert!(!output_missing.status.success());
    let stderr_missing = String::from_utf8_lossy(&output_missing.stderr);
    assert!(stderr_missing.contains("No stored password found for key 'child_key'."));

    // 14. Negative tests: Malformed files fail clearly and do not panic
    // Write malformed child_key.xpassword (wrong prefix)
    let malformed_content = "wrong_prefix|argon2id|aes256gcm|salt|nonce|ciphertext";
    std::fs::write(&child_xpass_path, malformed_content).unwrap();
    let output_malformed_xpass = run_xsig(
        &["copy-passwd", "child_key"],
        &["master_pass"],
        test_home_str,
    );
    assert!(!output_malformed_xpass.status.success());
    let stderr_malformed = String::from_utf8_lossy(&output_malformed_xpass.stderr);
    assert!(stderr_malformed.contains("Unsupported xpassword file format"));

    // Write malformed password-of.xpassword (wrong prefix)
    let malformed_wrap_content = "wrong_prefix|argon2id|aes256gcm|salt|nonce|ciphertext";
    std::fs::write(&password_of_path, malformed_wrap_content).unwrap();
    let output_malformed_wrap = run_xsig(
        &["copy-passwd", "child_key"],
        &["master_pass"],
        test_home_str,
    );
    assert!(!output_malformed_wrap.status.success());
    let stderr_malformed_wrap = String::from_utf8_lossy(&output_malformed_wrap.stderr);
    assert!(stderr_malformed_wrap.contains("Unsupported password-of file format"));

    // Restore clean child key and password-of for rotation testing
    std::fs::write(&child_xpass_path, &xpass_backup).unwrap();
    std::fs::write(&password_of_path, &wrap_backup).unwrap();

    let xpass_before_rot = std::fs::read_to_string(&child_xpass_path).unwrap();

    // 15. Verify passwd --master re-encrypts ONLY master.private and password-of.xpassword
    // child_key/child_key.xpassword must remain completely unchanged!
    let output_rot = run_xsig(
        &["passwd", "--master"],
        &["master_pass", "new_master_pass", "new_master_pass"],
        test_home_str,
    );
    assert!(
        output_rot.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output_rot.stderr)
    );

    // Verify child_key/child_key.xpassword content is EXACTLY the same (unchanged)
    let xpass_after_rot = std::fs::read_to_string(&child_xpass_path).unwrap();
    assert_eq!(
        xpass_before_rot, xpass_after_rot,
        "Child child_key.xpassword was modified during rotation"
    );

    // Verify old master passphrase no longer works to copy the child password
    let output_old_copy_rot = run_xsig(
        &["copy-passwd", "child_key"],
        &["master_pass"],
        test_home_str,
    );
    assert!(!output_old_copy_rot.status.success());

    // Verify new master passphrase works to copy the child password (via the wrapping key)
    let output_new_copy_rot = run_xsig(
        &["copy-passwd", "child_key"],
        &["new_master_pass"],
        test_home_str,
    );
    assert!(
        output_new_copy_rot.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output_new_copy_rot.stderr)
    );

    let cb_text_rot = std::fs::read_to_string(&mock_cb_path).unwrap();
    // Verify the decrypted password is still correct
    assert_eq!(cb_text_rot, decrypted_password);
}

#[test]
fn test_master_passwd_rollback_on_failure() {
    let test_home = temp_dir("master_passwd_rollback");
    let test_home_str = test_home.to_str().unwrap();
    let storage_root = test_home.join(".xsig");

    // 1. Create master
    let output = run_xsig(
        &["create", "--master"],
        &["old_pass", "old_pass"],
        test_home_str,
    );
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let original_private = std::fs::read_to_string(storage_root.join("master.private")).unwrap();
    let original_password_of =
        std::fs::read_to_string(storage_root.join("password-of.xpassword")).unwrap();

    // 2. Run passwd --master with failure injection enabled
    let bin = get_bin_path();
    let mut cmd = Command::new(bin);
    cmd.args(["passwd", "--master"]);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.stdin(Stdio::piped());
    cmd.env("HOME", test_home_str);
    cmd.env("XSIG_FAIL_SECOND_RENAME", "1"); // Enable failure injection!

    let mut child = cmd.spawn().expect("Failed to spawn process");
    {
        let mut stdin = child.stdin.take().expect("Failed to open stdin");
        writeln!(stdin, "old_pass").unwrap();
        writeln!(stdin, "new_pass").unwrap();
        writeln!(stdin, "new_pass").unwrap();
    }
    let output_rot = child.wait_with_output().unwrap();
    assert!(!output_rot.status.success());
    let stderr = String::from_utf8_lossy(&output_rot.stderr);
    assert!(stderr.contains("Rotation failed, rolled back to original state"));

    // 3. Verify that the files were rolled back and are identical to the originals
    let current_private = std::fs::read_to_string(storage_root.join("master.private")).unwrap();
    let current_password_of =
        std::fs::read_to_string(storage_root.join("password-of.xpassword")).unwrap();
    assert_eq!(original_private, current_private);
    assert_eq!(original_password_of, current_password_of);

    // Verify no backup or temp files are left behind
    assert!(!storage_root.join("master.private.bak").exists());
    assert!(!storage_root.join("password-of.xpassword.bak").exists());
    assert!(!storage_root.join("master.private.tmp").exists());
    assert!(!storage_root.join("password-of.xpassword.tmp").exists());
}

#[test]
fn test_file_signing_and_verification() {
    let test_home = temp_dir("file_sign_verify");
    let test_home_str = test_home.to_str().unwrap();
    let storage_root = test_home.join(".xsig");

    // 1. Create master key
    let output_master = run_xsig(
        &["create", "--master"],
        &["master_pass", "master_pass"],
        test_home_str,
    );
    assert!(output_master.status.success());

    // 2. Create child key "child_key"
    let output_child = run_xsig(&["create", "child_key"], &["master_pass"], test_home_str);
    assert!(output_child.status.success());

    // Get the child's password from the mock clipboard
    let output_copy = run_xsig(
        &["copy-passwd", "child_key"],
        &["master_pass"],
        test_home_str,
    );
    assert!(output_copy.status.success());

    let mock_cb_path = test_home.join("mock_clipboard.txt");
    let child_password = std::fs::read_to_string(&mock_cb_path).unwrap();

    // Paths of files generated
    let master_pub_path = storage_root.join("master.public");
    let child_priv_path = storage_root.join("child_key/child_key.private");
    let child_xsig_path = storage_root.join("child_key/child_key.xsig");

    // 3. Create a target file to sign
    let target_file_path = test_home.join("targets.tsv");
    std::fs::write(&target_file_path, b"mock release metadata content").unwrap();

    // 4. Sign file using CLI
    let output_sign = run_xsig(
        &[
            "sign",
            "--private",
            child_priv_path.to_str().unwrap(),
            "--delegation",
            child_xsig_path.to_str().unwrap(),
            "--file",
            target_file_path.to_str().unwrap(),
        ],
        &[&child_password],
        test_home_str,
    );
    assert!(
        output_sign.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output_sign.stderr)
    );

    // By default, it writes to <file>.xsigfile
    let sig_file_path = test_home.join("targets.tsv.xsigfile");
    assert!(sig_file_path.exists());

    // Read signature
    let sig_content = std::fs::read_to_string(&sig_file_path).unwrap();
    let fields: Vec<&str> = sig_content.trim().split('|').collect();
    assert_eq!(fields.len(), 7);

    // Verify first 5 fields match the delegation record
    let delegation_content = std::fs::read_to_string(&child_xsig_path).unwrap();
    let delegation_fields: Vec<&str> = delegation_content.trim().split('|').collect();
    assert_eq!(fields[0..5], delegation_fields[0..5]);

    // Test signing an extensionless file
    let extensionless_file_path = test_home.join("targets");
    std::fs::write(&extensionless_file_path, b"mock extensionless content").unwrap();
    let output_sign_extless = run_xsig(
        &[
            "sign",
            "--private",
            child_priv_path.to_str().unwrap(),
            "--delegation",
            child_xsig_path.to_str().unwrap(),
            "--file",
            extensionless_file_path.to_str().unwrap(),
        ],
        &[&child_password],
        test_home_str,
    );
    assert!(output_sign_extless.status.success());
    let expected_sig_path = test_home.join("targets.xsigfile");
    assert!(expected_sig_path.exists());
    let unexpected_sig_path = test_home.join("targets..xsigfile");
    assert!(!unexpected_sig_path.exists());

    // 5. Verify file using CLI
    let output_verify = run_xsig(
        &[
            "verify",
            "--master-public",
            master_pub_path.to_str().unwrap(),
            "--file",
            target_file_path.to_str().unwrap(),
            "--signature",
            sig_file_path.to_str().unwrap(),
        ],
        &[],
        test_home_str,
    );
    assert!(
        output_verify.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output_verify.stderr)
    );
    let verify_stdout = String::from_utf8_lossy(&output_verify.stdout);
    assert!(verify_stdout.contains("Signature verified successfully."));
    assert!(verify_stdout.contains("Verified child key: child_key"));

    // 6. Verify library API signing and verification
    let master_public_record = std::fs::read_to_string(&master_pub_path).unwrap();
    let file_bytes = std::fs::read(&target_file_path).unwrap();
    let encrypted_child_private_record = std::fs::read_to_string(&child_priv_path).unwrap();

    let lib_sig = xsig::sign_file_with_delegation(
        &encrypted_child_private_record,
        &child_password,
        &delegation_content,
        &file_bytes,
    )
    .unwrap();
    let lib_fields: Vec<&str> = lib_sig.trim().split('|').collect();
    assert_eq!(lib_fields.len(), 7);
    assert_eq!(lib_fields[0..5], fields[0..5]);

    let verified_res =
        xsig::verify_file_with_master_public(&master_public_record, &file_bytes, &lib_sig).unwrap();
    assert_eq!(verified_res.child_name, "child_key");

    // 7. Negative Case: File content changes
    let mut modified_file_bytes = file_bytes.clone();
    modified_file_bytes.extend_from_slice(b"tampered");
    let lib_verify_tampered_file =
        xsig::verify_file_with_master_public(&master_public_record, &modified_file_bytes, &lib_sig);
    assert!(lib_verify_tampered_file.is_err());

    let tampered_file_path = test_home.join("targets_tampered.tsv");
    std::fs::write(&tampered_file_path, &modified_file_bytes).unwrap();
    let output_verify_tampered_file = run_xsig(
        &[
            "verify",
            "--master-public",
            master_pub_path.to_str().unwrap(),
            "--file",
            tampered_file_path.to_str().unwrap(),
            "--signature",
            sig_file_path.to_str().unwrap(),
        ],
        &[],
        test_home_str,
    );
    assert!(!output_verify_tampered_file.status.success());

    // 8. Negative Case: Mutate delegation fields in .xsigfile
    let mut tampered_fields = fields.clone();
    tampered_fields[0] = "fake_child"; // Change child name
    let tampered_sig_1 = tampered_fields.join("|");
    let lib_verify_tampered_sig_1 =
        xsig::verify_file_with_master_public(&master_public_record, &file_bytes, &tampered_sig_1);
    assert!(lib_verify_tampered_sig_1.is_err());

    // 9. Negative Case: Mutate child file signatures in .xsigfile
    let mut tampered_fields = fields.clone();
    tampered_fields[5] = "AAAA"; // Corrupt child RSA signature
    let tampered_sig_2 = tampered_fields.join("|");
    let lib_verify_tampered_sig_2 =
        xsig::verify_file_with_master_public(&master_public_record, &file_bytes, &tampered_sig_2);
    assert!(lib_verify_tampered_sig_2.is_err());

    // 10. Negative Case: Wrong master public key
    let wrong_master_pub = "wrong_rsa_pub_b64|wrong_mldsa_pub_b64";
    let lib_verify_wrong_master =
        xsig::verify_file_with_master_public(wrong_master_pub, &file_bytes, &lib_sig);
    assert!(lib_verify_wrong_master.is_err());

    // 11. Negative Case: Sign with wrong child password
    let lib_sign_wrong_pass = xsig::sign_file_with_delegation(
        &encrypted_child_private_record,
        "wrong_password",
        &delegation_content,
        &file_bytes,
    );
    assert!(lib_sign_wrong_pass.is_err());

    // 12. Negative Case: Private key does not match delegation child public keys
    // Let's create child_key_2 to get its private key
    let output_child_2 = run_xsig(&["create", "child_key_2"], &["master_pass"], test_home_str);
    assert!(output_child_2.status.success());
    let child_2_priv_path = storage_root.join("child_key_2/child_key_2.private");
    let child_2_priv_content = std::fs::read_to_string(&child_2_priv_path).unwrap();

    let output_copy_2 = run_xsig(
        &["copy-passwd", "child_key_2"],
        &["master_pass"],
        test_home_str,
    );
    assert!(output_copy_2.status.success());
    let child_2_password = std::fs::read_to_string(&mock_cb_path).unwrap();

    // Attempting to sign using child_key_2's private key but child_key's delegation record must fail
    let lib_sign_mismatch = xsig::sign_file_with_delegation(
        &child_2_priv_content,
        &child_2_password,
        &delegation_content,
        &file_bytes,
    );
    assert!(lib_sign_mismatch.is_err());
}

#[test]
fn test_cli_syntax_validation() {
    let test_home = temp_dir("cli_syntax_validation");
    let test_home_str = test_home.to_str().unwrap();

    // 1. xsig create master -> fails and prints "Use: xsig create --master"
    let output_create_master = run_xsig(&["create", "master"], &[], test_home_str);
    assert!(!output_create_master.status.success());
    let stderr_create_master = String::from_utf8_lossy(&output_create_master.stderr);
    assert!(stderr_create_master.contains("Use: xsig create --master"));

    // 2. xsig passwd master -> fails and prints "Use: xsig passwd --master"
    let output_passwd_master = run_xsig(&["passwd", "master"], &[], test_home_str);
    assert!(!output_passwd_master.status.success());
    let stderr_passwd_master = String::from_utf8_lossy(&output_passwd_master.stderr);
    assert!(stderr_passwd_master.contains("Use: xsig passwd --master"));

    // 3. xsig create --master xtazy-dealer -> fails due to argument conflicts
    let output_create_conflict =
        run_xsig(&["create", "--master", "xtazy-dealer"], &[], test_home_str);
    assert!(!output_create_conflict.status.success());

    // 4. xsig passwd xtazy-dealer -> fails with child rotation error
    let output_passwd_child = run_xsig(&["passwd", "xtazy-dealer"], &[], test_home_str);
    assert!(!output_passwd_child.status.success());
    let stderr_passwd_child = String::from_utf8_lossy(&output_passwd_child.stderr);
    assert!(stderr_passwd_child.contains("Error: xsig passwd does not support child key rotation."));
}
