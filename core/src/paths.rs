//! Platform-aware local storage paths shared by the CLI and desktop shell.
//!
//! The explicit database override wins first, then the data-directory override,
//! then the user's home directory. Windows uses `USERPROFILE` when `HOME` is not
//! present; the final relative fallback is deliberate and identical everywhere.

use std::io;
use std::path::{Path, PathBuf};

pub const DATA_DIR_ENV: &str = "EPHEMORA_DATA_DIR";
pub const DB_ENV: &str = "EPHEMORA_DB";

fn non_empty_env(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

#[cfg(unix)]
fn set_owner_only(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_owner_only(_path: &Path) -> io::Result<()> { Ok(()) }

#[cfg(unix)]
fn current_uid() -> u32 {
    extern "C" { fn geteuid() -> u32; }
    // SAFETY: `geteuid` takes no arguments and has no memory-safety requirements.
    unsafe { geteuid() }
}

#[cfg(unix)]
fn validate_owner(path: &Path, meta: &std::fs::Metadata) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if meta.uid() != current_uid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("database directory is not owned by the current user: {}", path.display()),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_owner(_path: &Path, _meta: &std::fs::Metadata) -> io::Result<()> { Ok(()) }

fn database_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Resolve only the parent after the lexical and symlink checks. The file name
/// is appended again so a pre-existing final symlink is still rejected by the
/// caller instead of being silently canonicalized.
pub(crate) fn canonical_database_path(path: &Path) -> io::Result<PathBuf> {
    validate_database_path(path)?;
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "database path has no file name")
    })?;
    let canonical_parent = std::fs::canonicalize(database_parent(path))?;
    if !canonical_parent.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("database parent is not a directory: {}", canonical_parent.display()),
        ));
    }
    Ok(canonical_parent.join(file_name))
}

/// Reject SQLite URI filenames and path traversal before any directory is created.
/// SQLite's `file:` URI handling would otherwise bypass the filesystem checks below.
pub(crate) fn validate_database_path(path: &Path) -> io::Result<()> {
    if path.as_os_str().to_string_lossy().starts_with("file:") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("SQLite URI database paths are not allowed: {}", path.display()),
        ));
    }
    if path.components().any(|component| matches!(component, std::path::Component::ParentDir)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("database path contains parent traversal: {}", path.display()),
        ));
    }
    validate_parent_components(path)
}

/// macOS exposes temporary directories through the root-controlled `/var` and
/// `/tmp` aliases. They are safe ancestors; user-created symlinks are not.
fn is_trusted_system_symlink(path: &Path) -> bool {
    path == Path::new("/var") || path == Path::new("/tmp")
}

/// Check every existing parent component without following a user-controlled
/// symbolic link. The two system aliases are followed only for ancestor checks;
/// the immediate DB parent is still required to be a real directory.
fn validate_parent_components(path: &Path) -> io::Result<()> {
    let Some(parent) = path.parent() else { return Ok(()); };
    for ancestor in parent.ancestors() {
        if ancestor.as_os_str().is_empty() { continue; }
        match std::fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    if is_trusted_system_symlink(ancestor)
                        && std::fs::metadata(ancestor).map(|target| target.is_dir()).unwrap_or(false)
                    {
                        continue;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing to use a symlink in the database parent path: {}", ancestor.display()),
                    ));
                }
                if !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("database parent is not a directory: {}", ancestor.display()),
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Validate the immediate parent of a writable database. Existing custom parent
/// modes are preserved, but group/other-writable or foreign-owned parents are
/// rejected because they permit other users to replace DB or sidecar entries.
fn validate_private_directory(path: &Path) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("database parent is not a real directory: {}", path.display()),
        ));
    }
    validate_owner(path, &meta)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("database parent is group/other-writable: {}", path.display()),
            ));
        }
    }
    Ok(())
}

/// Create a directory and any missing ancestors without changing the mode of
/// an existing ancestor. Symlinks and non-directories are always rejected.
fn ensure_directory(path: &Path, restrict_existing: bool) -> io::Result<()> {
    if path.as_os_str().is_empty() { return Ok(()); }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                if !restrict_existing
                    && is_trusted_system_symlink(path)
                    && std::fs::metadata(path).map(|target| target.is_dir()).unwrap_or(false)
                {
                    return Ok(());
                }
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("refusing to use a symlink as data directory: {}", path.display()),
                ));
            }
            if !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("refusing to use a non-directory as data directory: {}", path.display()),
                ));
            }
            if restrict_existing {
                validate_owner(path, &meta)?;
                set_owner_only(path)?;
            }
            return Ok(());
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if let Some(parent) = path.parent() {
        if parent != path { ensure_directory(parent, false)?; }
    }
    #[cfg(unix)]
    let result = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(path)
    };
    #[cfg(not(unix))]
    let result = std::fs::create_dir(path);
    match result {
        Ok(()) => set_owner_only(path),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => ensure_directory(path, restrict_existing),
        Err(e) => Err(e),
    }
}

/// Ensure parent directories for a writable DB and enforce their security.
pub(crate) fn ensure_database_parent(path: &Path) -> io::Result<()> {
    validate_database_path(path)?;
    let parent = database_parent(path);
    ensure_directory(parent, false)?;
    validate_private_directory(parent)
}

/// Ensure only missing parent directories are created for a custom DB path.
/// Kept for callers that need directory creation without the writable-DB policy.
pub(crate) fn ensure_parent_dirs(path: &Path) -> io::Result<()> {
    ensure_directory(path, false)
}

/// Create (or tighten) the dedicated application data directory. Unlike a
/// custom DB parent, this directory is explicitly owned by the application and
/// may therefore be restricted to `0700`; failures are returned to the caller.
pub fn ensure_data_dir() -> io::Result<PathBuf> {
    let dir = data_dir();
    ensure_directory(&dir, true)?;
    Ok(dir)
}

/// The scanner/cache root always lives below the dedicated data directory.
pub fn ensure_cache_dir() -> io::Result<PathBuf> {
    let dir = ensure_data_dir()?.join("cache");
    ensure_directory(&dir, true)?;
    Ok(dir)
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn data_dir_with_override(override_dir: Option<PathBuf>, home: PathBuf) -> PathBuf {
    override_dir
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| home.join(".ephemora-trace"))
}

pub fn data_dir() -> PathBuf {
    data_dir_with_override(non_empty_env(DATA_DIR_ENV), home_dir())
}

fn configured_db_path_with_overrides(db: Option<PathBuf>, data: Option<PathBuf>, home: PathBuf) -> PathBuf {
    if let Some(path) = db.filter(|path| !path.as_os_str().is_empty()) {
        return path;
    }
    data_dir_with_override(data, home).join("trace.db")
}

/// Resolve the database exactly as the CLI and desktop application should.
pub fn configured_db_path() -> PathBuf {
    configured_db_path_with_overrides(non_empty_env(DB_ENV), non_empty_env(DATA_DIR_ENV), home_dir())
}

/// Resolve an optional CLI override without reading process environment twice.
pub fn db_path(override_path: Option<&Path>) -> PathBuf {
    override_path
        .map(Path::to_path_buf)
        .unwrap_or_else(configured_db_path)
}

#[cfg(test)]
mod tests {
    use super::{configured_db_path_with_overrides, db_path};
    use std::path::{Path, PathBuf};

    #[test]
    fn explicit_override_is_never_rewritten() {
        assert_eq!(
            db_path(Some(Path::new("/tmp/custom.db"))),
            Path::new("/tmp/custom.db")
        );
    }

    #[test]
    fn database_override_priority_is_db_then_data_dir_then_home() {
        let home = PathBuf::from("/home/test");
        let data = Some(PathBuf::from("/data"));
        assert_eq!(
            configured_db_path_with_overrides(Some(PathBuf::from("/db/custom.db")), data.clone(), home.clone()),
            PathBuf::from("/db/custom.db")
        );
        assert_eq!(
            configured_db_path_with_overrides(None, data, home.clone()),
            PathBuf::from("/data/trace.db")
        );
        assert_eq!(
            configured_db_path_with_overrides(None, None, home),
            PathBuf::from("/home/test/.ephemora-trace/trace.db")
        );
    }
}
