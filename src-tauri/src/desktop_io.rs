//! Native file export and preview helpers.
//!
//! The webview remains responsible for authenticated API fetches.  These
//! commands deliberately accept bytes rather than a `blob:` URL: a blob URL is
//! meaningful only inside that webview and cannot be handed to the OS opener.

use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use tauri::AppHandle;
use tauri_plugin_dialog::DialogExt as _;
use url::Url;

const PREVIEW_DIR_PREFIX: &str = "ephemora-trace-preview-";

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct PreviewArtifact {
    base: PathBuf,
    directory: PathBuf,
    path: PathBuf,
}

impl PreviewArtifact {
    fn new(base: &Path, filename: &str) -> Result<Self, String> {
        let filename = validate_preview_name(filename)?;
        let directory = base.join(format!(
            "{PREVIEW_DIR_PREFIX}{}",
            ephemora_core::db::new_id()
        ));
        let path = directory.join(filename);
        Ok(Self {
            base: base.to_path_buf(),
            directory,
            path,
        })
    }
}

fn validate_artifact(artifact: &PreviewArtifact) -> Result<(), String> {
    let valid_name = artifact
        .directory
        .file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.starts_with(PREVIEW_DIR_PREFIX))
        .unwrap_or(false);
    if artifact.directory.parent() != Some(artifact.base.as_path())
        || artifact.path.parent() != Some(artifact.directory.as_path())
        || !valid_name
    {
        return Err("invalid preview artifact path".into());
    }
    Ok(())
}

fn remove_preview_directory(artifact: &PreviewArtifact) -> Result<(), String> {
    validate_artifact(artifact)?;
    let metadata = match std::fs::symlink_metadata(&artifact.directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "could not inspect preview directory {}: {error}",
                artifact.directory.display()
            ))
        }
    };
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(format!(
            "refusing to remove non-directory preview path {}",
            artifact.directory.display()
        ));
    }
    std::fs::remove_dir_all(&artifact.directory).map_err(|error| {
        format!(
            "could not remove preview directory {}: {error}",
            artifact.directory.display()
        )
    })
}

fn with_cleanup_error(primary: String, cleanup: Result<(), String>) -> String {
    match cleanup {
        Ok(()) => primary,
        Err(error) => format!("{primary}; preview cleanup failed: {error}"),
    }
}

fn validate_file_name(name: &str) -> Result<String, String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.chars().any(char::is_control)
    {
        return Err("invalid export file name".into());
    }
    Ok(name.to_string())
}

fn validate_preview_name(name: &str) -> Result<String, String> {
    let name = validate_file_name(name)?;
    let extension = Path::new(&name)
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !matches!(extension.as_str(), "html" | "htm" | "pdf") {
        return Err("preview is limited to HTML and PDF files".into());
    }
    Ok(name)
}

fn write_bytes(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|error| format!("could not open export destination {}: {error}", path.display()))?;
    file.write_all(data)
        .map_err(|error| format!("could not write export destination {}: {error}", path.display()))?;
    file.sync_all()
        .map_err(|error| format!("could not sync export destination {}: {error}", path.display()))?;
    Ok(())
}

fn write_preview_artifact(artifact: &PreviewArtifact, data: &[u8]) -> Result<(), String> {
    std::fs::create_dir(&artifact.directory)
        .map_err(|error| format!("could not create preview directory: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = std::fs::set_permissions(
            &artifact.directory,
            std::fs::Permissions::from_mode(0o700),
        ) {
            let cleanup = remove_preview_directory(artifact);
            return Err(with_cleanup_error(
                format!("could not protect preview directory: {error}"),
                cleanup,
            ));
        }
    }

    if let Err(error) = write_bytes(&artifact.path, data) {
        let cleanup = remove_preview_directory(artifact);
        return Err(with_cleanup_error(error, cleanup));
    }
    Ok(())
}

#[derive(Default)]
struct PreviewRegistry {
    artifacts: Mutex<BTreeSet<PreviewArtifact>>,
}

impl PreviewRegistry {
    fn register(&self, artifact: PreviewArtifact) -> Result<(), String> {
        validate_artifact(&artifact)?;
        self
            .artifacts
            .lock()
            .map_err(|_| "preview registry lock is poisoned".to_string())?
            .insert(artifact);
        Ok(())
    }

    fn cleanup_one(&self, artifact: &PreviewArtifact) -> Result<(), String> {
        let mut artifacts = self
            .artifacts
            .lock()
            .map_err(|_| "preview registry lock is poisoned".to_string())?;
        remove_preview_directory(artifact)?;
        artifacts.remove(artifact);
        Ok(())
    }

    fn cleanup(&self) -> Result<(), String> {
        let mut artifacts = self
            .artifacts
            .lock()
            .map_err(|_| "preview registry lock is poisoned".to_string())?;
        let mut errors = Vec::new();
        let mut retained = BTreeSet::new();
        for artifact in artifacts.iter() {
            if let Err(error) = remove_preview_directory(artifact) {
                errors.push(error);
                retained.insert(artifact.clone());
            }
        }
        *artifacts = retained;
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

static PREVIEW_REGISTRY: OnceLock<PreviewRegistry> = OnceLock::new();

fn preview_registry() -> &'static PreviewRegistry {
    PREVIEW_REGISTRY.get_or_init(PreviewRegistry::default)
}

/// Clean up all successfully opened previews at application exit.  Successful
/// previews stay registered meanwhile because the OS opener is detached and may
/// still be reading the file.  Failed opens are cleaned immediately instead.
pub fn cleanup_previews() -> Result<(), String> {
    preview_registry().cleanup()
}

/// Ask the user for a destination and write the supplied bytes there.  A
/// cancelled dialog is a distinct result, not a successful download and not an
/// exceptional error.  The response is returned only after write_all + sync_all.
#[tauri::command]
pub async fn shell_save_file(
    app: AppHandle,
    filename: String,
    data: Vec<u8>,
) -> Result<Value, String> {
    let suggested_name = validate_file_name(&filename)?;
    let dialog_app = app.clone();
    let selected = tauri::async_runtime::spawn_blocking(move || {
        dialog_app
            .dialog()
            .file()
            .set_title("Save export")
            .set_file_name(suggested_name)
            .blocking_save_file()
    })
    .await
    .map_err(|error| format!("save dialog task failed: {error}"))?;

    let Some(selected) = selected else {
        return Ok(json!({"cancelled": true}));
    };
    let path = selected
        .into_path()
        .map_err(|error| format!("save dialog returned an invalid path: {error}"))?;
    let byte_len = data.len();
    let write_path = path.clone();
    let write_result = tauri::async_runtime::spawn_blocking(move || write_bytes(&write_path, &data))
        .await
        .map_err(|error| format!("file write task failed: {error}"))?;
    write_result?;

    Ok(json!({
        "cancelled": false,
        "path": path.to_string_lossy().to_string(),
        "bytes": byte_len,
    }))
}

fn validate_external_url(url: &str) -> Result<String, String> {
    let lowercase = url.to_ascii_lowercase();
    if !lowercase.starts_with("http://") && !lowercase.starts_with("https://") {
        return Err("external URL must use HTTP or HTTPS".into());
    }
    let parsed = Url::parse(url).map_err(|_| "invalid external URL".to_string())?;
    if parsed.host_str().is_none() {
        return Err("external URL must include a host".into());
    }
    Ok(parsed.to_string())
}

#[tauri::command]
pub async fn shell_open_external(url: String) -> Result<(), String> {
    let url = validate_external_url(&url)?;
    tauri::async_runtime::spawn_blocking(move || {
        open::that(&url).map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| format!("external opener task failed: {error}"))?
}

/// Write authenticated HTML/PDF bytes to a private, unique temporary location
/// and open that local file with the OS default viewer.  No `blob:` URL or
/// unauthenticated remote URL is passed to the opener.
#[tauri::command]
pub async fn shell_preview_file(filename: String, data: Vec<u8>) -> Result<Value, String> {
    let artifact = PreviewArtifact::new(&std::env::temp_dir(), &filename)?;
    let byte_len = data.len();
    let write_artifact = artifact.clone();
    let write_result = tauri::async_runtime::spawn_blocking(move || {
        write_preview_artifact(&write_artifact, &data)
    })
    .await;
    match write_result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Err(error),
        Err(error) => {
            // The artifact path is known even if the blocking task panicked or
            // was aborted, so this failure cannot leak an untracked directory.
            let cleanup = remove_preview_directory(&artifact);
            return Err(with_cleanup_error(
                format!("preview write task failed: {error}"),
                cleanup,
            ));
        }
    }

    if let Err(error) = preview_registry().register(artifact.clone()) {
        let cleanup = remove_preview_directory(&artifact);
        return Err(with_cleanup_error(
            format!("could not register preview cleanup: {error}"),
            cleanup,
        ));
    }

    let open_path = artifact.path.clone();
    let open_result = tauri::async_runtime::spawn_blocking(move || {
        open::that(&open_path).map_err(|error| error.to_string())
    })
    .await;
    let open_result = match open_result {
        Ok(result) => result,
        Err(error) => {
            let cleanup = preview_registry().cleanup_one(&artifact);
            return Err(with_cleanup_error(
                format!("preview opener task failed: {error}"),
                cleanup,
            ));
        }
    };
    if let Err(error) = open_result {
        let cleanup = preview_registry().cleanup_one(&artifact);
        return Err(with_cleanup_error(
            format!("could not open preview: {error}"),
            cleanup,
        ));
    }

    Ok(json!({
        "path": artifact.path.to_string_lossy().to_string(),
        "bytes": byte_len,
        "opened": true,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_urls_are_limited_to_http_and_https() {
        for valid in ["https://example.com/advisory", "http://127.0.0.1:47820/help"] {
            assert!(validate_external_url(valid).is_ok(), "rejected {valid}");
        }
        for invalid in [
            "blob:internal-preview",
            "file:///etc/passwd",
            "ftp://example.com/file",
            "https://",
            "http:example.com",
        ] {
            assert!(validate_external_url(invalid).is_err(), "accepted {invalid}");
        }
    }

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ephemora-desktop-io-{name}-{}",
            ephemora_core::db::new_id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn file_names_cannot_escape_the_selected_destination() {
        for invalid in ["../secret", "folder/file.json", "folder\\file.json", ".", "..", "bad\0name"] {
            assert!(validate_file_name(invalid).is_err(), "accepted {invalid:?}");
        }
        assert_eq!(validate_file_name("report.html").unwrap(), "report.html");
        assert!(validate_preview_name("report.json").is_err());
        assert!(validate_preview_name("report.pdf").is_ok());
    }

    #[test]
    fn writes_exact_bytes_and_propagates_write_errors() {
        let dir = test_dir("write");
        let path = dir.join("report.bin");
        let bytes = vec![0, 1, 2, 127, 128, 255];
        write_bytes(&path, &bytes).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), bytes);

        // Opening a directory as a file must fail rather than return success.
        assert!(write_bytes(&dir, b"not a file").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn preview_is_private_and_contains_the_supplied_bytes() {
        let base = test_dir("preview");
        let artifact = PreviewArtifact::new(&base, "report.html").unwrap();
        write_preview_artifact(&artifact, b"<h1>report</h1>").unwrap();
        let path = artifact.path;
        assert_eq!(std::fs::read(&path).unwrap(), b"<h1>report</h1>");
        assert!(path.starts_with(&base));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(
                std::fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn preview_registry_cleans_only_registered_artifacts() {
        let base = test_dir("registry");
        let artifact = PreviewArtifact::new(&base, "report.pdf").unwrap();
        write_preview_artifact(&artifact, b"pdf").unwrap();
        let unrelated = base.join("keep.txt");
        std::fs::write(&unrelated, b"keep").unwrap();
        let registry = PreviewRegistry::default();
        registry.register(artifact.clone()).unwrap();

        registry.cleanup().unwrap();
        assert!(!artifact.directory.exists());
        assert_eq!(std::fs::read(unrelated).unwrap(), b"keep");
        assert!(registry.artifacts.lock().unwrap().is_empty());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn preview_cleanup_errors_are_returned_and_retained_for_retry() {
        let base = test_dir("registry-error");
        let artifact = PreviewArtifact::new(&base, "report.html").unwrap();
        write_preview_artifact(&artifact, b"html").unwrap();
        let registry = PreviewRegistry::default();
        registry.register(artifact.clone()).unwrap();
        std::fs::remove_dir_all(&artifact.directory).unwrap();
        std::fs::write(&artifact.directory, b"not a directory").unwrap();

        let error = registry.cleanup().unwrap_err();
        assert!(error.contains("non-directory"));
        assert!(registry.artifacts.lock().unwrap().contains(&artifact));
        std::fs::remove_file(&artifact.directory).unwrap();
        std::fs::remove_dir_all(base).unwrap();
    }
}
