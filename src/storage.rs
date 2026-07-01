use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

use crate::error::XsigError;

// Get the absolute path to ~/.xsig storage root
pub fn get_storage_root() -> Result<PathBuf, XsigError> {
    let mut path = home::home_dir()
        .ok_or_else(|| XsigError::Custom("Could not resolve home directory".to_string()))?;
    path.push(".xsig");
    Ok(path)
}

// Verify and enforce 0700 permissions on the storage root directory on Unix.
// If the path is not a directory, fails.
pub fn enforce_storage_root_permissions<P: AsRef<Path>>(path: P) -> Result<(), XsigError> {
    let path = path.as_ref();
    if !path.exists() {
        return Ok(());
    }
    if !path.is_dir() {
        return Err(XsigError::Custom(format!(
            "Error: Storage root '{}' exists but is not a directory",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::metadata(path)?;
        let mut perms = metadata.permissions();
        if perms.mode() & 0o777 != 0o700 {
            perms.set_mode(0o700);
            fs::set_permissions(path, perms)?;
        }
    }
    Ok(())
}

// Recursively create directory with 0700 permissions on Unix.
// Only used for creating the storage root itself if missing.
pub fn create_dir_all_secure<P: AsRef<Path>>(path: P) -> Result<(), XsigError> {
    let path = path.as_ref();
    if path.exists() {
        return Ok(());
    }

    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);

    builder.create(path)?;
    Ok(())
}

// Atomically create a child directory with 0700 permissions (non-recursive).
// Fails if it already exists.
pub fn create_child_dir_secure<P: AsRef<Path>>(path: P) -> Result<(), XsigError> {
    let path = path.as_ref();
    let mut builder = fs::DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    builder.mode(0o700);

    builder.create(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            XsigError::Custom(format!(
                "Error: Key directory already exists: {}",
                path.display()
            ))
        } else {
            XsigError::Io(e)
        }
    })?;
    Ok(())
}

// Write a private file with 0600 permissions on Unix.
// Fails if the file already exists (using create_new(true)).
pub fn write_private_file_secure<P: AsRef<Path>>(path: P, content: &str) -> Result<(), XsigError> {
    let path = path.as_ref();
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    options.mode(0o600);

    let mut file = options.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            XsigError::Custom(format!("File already exists: {}", path.display()))
        } else {
            XsigError::Io(e)
        }
    })?;

    use std::io::Write;
    file.write_all(content.as_bytes())?;
    Ok(())
}

// Write a public file.
// Fails if the file already exists (using create_new(true)).
pub fn write_public_file_secure<P: AsRef<Path>>(path: P, content: &str) -> Result<(), XsigError> {
    let path = path.as_ref();
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    let mut file = options.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            XsigError::Custom(format!("File already exists: {}", path.display()))
        } else {
            XsigError::Io(e)
        }
    })?;

    use std::io::Write;
    file.write_all(content.as_bytes())?;
    Ok(())
}

// Atomic replacement of a private file with 0600 permissions on Unix.
// Writes to a temporary file in the same directory, then renames it.
// This prevents corruption of the original file if writing fails.
pub fn replace_private_file_secure<P: AsRef<Path>>(
    path: P,
    content: &str,
) -> Result<(), XsigError> {
    let path = path.as_ref();
    let parent = path
        .parent()
        .ok_or_else(|| XsigError::Custom("Invalid file path".to_string()))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| XsigError::Custom("Invalid file name".to_string()))?
        .to_string_lossy();

    let temp_name = format!("{}.tmp", file_name);
    let temp_path = parent.join(temp_name);

    if temp_path.exists() {
        fs::remove_file(&temp_path)?;
    }

    write_private_file_secure(&temp_path, content)?;

    if let Err(e) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(XsigError::Io(e));
    }

    Ok(())
}

// Read file contents to a String, returning custom error if not found
pub fn read_file_to_string<P: AsRef<Path>>(path: P) -> Result<String, XsigError> {
    let path = path.as_ref();
    fs::read_to_string(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            XsigError::Custom(format!("File not found: {}", path.display()))
        } else {
            XsigError::Io(e)
        }
    })
}
