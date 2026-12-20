//! Pure update-manifest and compatibility policy.
//!
//! This module deliberately contains no network, signature, installer, backup,
//! or database code. It validates the data needed by a later native updater:
//! the candidate must be a forward update for the installed channel, its schema
//! transition must match the installed database, and every platform artifact
//! must carry the fields needed for a later integrity check.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The release channel of an installed application or an update manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdateChannel {
    Beta,
    Stable,
}

impl UpdateChannel {
    /// Derive the channel from canonical SemVer. Prereleases are beta; build
    /// metadata does not affect the channel.
    pub fn for_version(version: &str) -> Result<Self, UpdateValidationError> {
        validate_semver(version)?;
        let without_build = version.split('+').next().unwrap_or(version);
        if without_build.contains('-') {
            Ok(Self::Beta)
        } else {
            Ok(Self::Stable)
        }
    }
}

/// One platform-specific update artifact.
///
/// `hash` and `size` are accepted as deserialize aliases for callers using the
/// shorter JSON names. Serialization always uses the explicit `sha256` and
/// `size_bytes` names. Signature verification is intentionally not part of this
/// module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformUpdate {
    pub url: String,
    #[serde(alias = "hash")]
    pub sha256: String,
    #[serde(alias = "size")]
    pub size_bytes: u64,
}

/// A signed-update payload's unsigned policy data.
///
/// The type does not claim to verify a signature. A later trusted layer must
/// authenticate the complete manifest before using these values for an install.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub version: String,
    pub channel: UpdateChannel,
    pub schema_from: u32,
    pub schema_to: u32,
    pub minimum_app_version: String,
    pub platforms: BTreeMap<String, PlatformUpdate>,
}

/// The installed state against which a manifest is evaluated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateContext {
    pub current_version: String,
    pub current_channel: UpdateChannel,
    pub current_schema: u32,
}

impl UpdateContext {
    pub fn new(
        current_version: impl Into<String>,
        current_channel: UpdateChannel,
        current_schema: u32,
    ) -> Self {
        Self {
            current_version: current_version.into(),
            current_channel,
            current_schema,
        }
    }
}

/// Fail-closed errors returned by the pure update policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UpdateValidationError {
    #[error("invalid canonical semantic version")]
    InvalidSemver,
    #[error("installed version and channel are inconsistent")]
    CurrentChannelMismatch,
    #[error("manifest channel does not match its version")]
    ChannelVersionMismatch,
    #[error("update channel is not allowed for the installed channel")]
    ChannelNotAllowed,
    #[error("update version is not newer than the installed version")]
    NotNewer,
    #[error("installed version does not meet minimum_app_version")]
    MinimumVersionNotMet,
    #[error("minimum_app_version is newer than the manifest version")]
    MinimumVersionAfterRelease,
    #[error("schema transition is incompatible with the installed schema")]
    SchemaIncompatible,
    #[error("manifest must contain at least one platform")]
    MissingPlatforms,
    #[error("invalid platform identifier")]
    InvalidPlatform,
    #[error("platform artifact URL is missing or invalid")]
    InvalidArtifactUrl,
    #[error("platform artifact SHA-256 must contain exactly 64 hexadecimal digits")]
    InvalidHash,
    #[error("platform artifact size must be greater than zero")]
    InvalidSize,
}

impl UpdateManifest {
    /// Validate a forward update against the installed application and DB state.
    ///
    /// Rules:
    /// - versions use canonical SemVer without a leading `v`;
    /// - the declared channel must agree with the prerelease version;
    /// - stable installations never accept beta candidates, while beta
    ///   installations may accept beta or a newer stable release;
    /// - the candidate must be strictly newer (build metadata alone is not an
    ///   update);
    /// - the installed version must satisfy `minimum_app_version`, which must
    ///   not be newer than the candidate;
    /// - `current_schema` must equal `schema_from`, and `schema_to` must not be
    ///   older than `schema_from`. Equal schema versions mean no DB migration;
    /// - at least one valid platform artifact with URL, SHA-256 and positive
    ///   size is required.
    pub fn validate(&self, current: &UpdateContext) -> Result<(), UpdateValidationError> {
        let installed_channel = UpdateChannel::for_version(&current.current_version)?;
        if installed_channel != current.current_channel {
            return Err(UpdateValidationError::CurrentChannelMismatch);
        }

        let candidate_channel = UpdateChannel::for_version(&self.version)?;
        if candidate_channel != self.channel {
            return Err(UpdateValidationError::ChannelVersionMismatch);
        }
        validate_semver(&self.minimum_app_version)?;

        if current.current_channel == UpdateChannel::Stable && self.channel != UpdateChannel::Stable
        {
            return Err(UpdateValidationError::ChannelNotAllowed);
        }

        if crate::version::compare(&self.version, &current.current_version) != Ordering::Greater {
            return Err(UpdateValidationError::NotNewer);
        }

        if crate::version::compare(&self.version, &self.minimum_app_version) == Ordering::Less {
            return Err(UpdateValidationError::MinimumVersionAfterRelease);
        }
        if crate::version::compare(&current.current_version, &self.minimum_app_version)
            == Ordering::Less
        {
            return Err(UpdateValidationError::MinimumVersionNotMet);
        }

        if self.schema_to < self.schema_from || current.current_schema != self.schema_from {
            return Err(UpdateValidationError::SchemaIncompatible);
        }

        self.validate_platforms()
    }

    fn validate_platforms(&self) -> Result<(), UpdateValidationError> {
        if self.platforms.is_empty() {
            return Err(UpdateValidationError::MissingPlatforms);
        }

        for (platform, artifact) in &self.platforms {
            if !valid_platform_identifier(platform) {
                return Err(UpdateValidationError::InvalidPlatform);
            }
            if !valid_artifact_url(&artifact.url) {
                return Err(UpdateValidationError::InvalidArtifactUrl);
            }
            if !valid_sha256(&artifact.sha256) {
                return Err(UpdateValidationError::InvalidHash);
            }
            if artifact.size_bytes == 0 {
                return Err(UpdateValidationError::InvalidSize);
            }
        }
        Ok(())
    }
}

/// Free-function entry point for callers that prefer not to use a method.
pub fn validate_update(
    manifest: &UpdateManifest,
    current: &UpdateContext,
) -> Result<(), UpdateValidationError> {
    manifest.validate(current)
}

fn validate_semver(value: &str) -> Result<(), UpdateValidationError> {
    // The shared helper also accepts go-style `v` prefixes for fix targets.
    // Update manifests use canonical, bare SemVer instead, so tags and manifest
    // versions cannot be confused.
    if value.starts_with('v') || !crate::version::is_semver(value) {
        return Err(UpdateValidationError::InvalidSemver);
    }
    Ok(())
}

fn valid_platform_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.chars().any(|c| c.is_ascii_alphanumeric())
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn valid_artifact_url(value: &str) -> bool {
    !value.is_empty()
        && value.trim() == value
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLATFORM: &str = "x86_64-unknown-linux-gnu";

    fn artifact() -> PlatformUpdate {
        PlatformUpdate {
            url: "https://updates.example/artifact.tar.gz".into(),
            sha256: "a".repeat(64),
            size_bytes: 1_024,
        }
    }

    fn manifest(version: &str, channel: UpdateChannel) -> UpdateManifest {
        UpdateManifest {
            version: version.into(),
            channel,
            schema_from: 4,
            schema_to: 5,
            minimum_app_version: "0.9.0".into(),
            platforms: BTreeMap::from([(PLATFORM.into(), artifact())]),
        }
    }

    fn context(version: &str, channel: UpdateChannel) -> UpdateContext {
        UpdateContext::new(version, channel, 4)
    }

    #[test]
    fn accepts_newer_stable_and_beta_forward_updates() {
        let stable = manifest("1.1.0", UpdateChannel::Stable);
        assert_eq!(
            validate_update(&stable, &context("1.0.0", UpdateChannel::Stable)),
            Ok(())
        );

        let beta = manifest("1.1.0-beta.2", UpdateChannel::Beta);
        assert_eq!(
            validate_update(&beta, &context("1.0.0-beta.1", UpdateChannel::Beta)),
            Ok(())
        );

        // A beta installation may move to the corresponding stable release.
        let stable_after_beta = manifest("1.0.0", UpdateChannel::Stable);
        assert_eq!(
            validate_update(
                &stable_after_beta,
                &context("1.0.0-beta.1", UpdateChannel::Beta)
            ),
            Ok(())
        );
    }

    #[test]
    fn rejects_equal_older_and_malformed_versions() {
        let current = context("1.1.0", UpdateChannel::Stable);
        for version in ["1.0.9", "1.1.0+build.2"] {
            let candidate = manifest(version, UpdateChannel::Stable);
            assert_eq!(
                validate_update(&candidate, &current),
                Err(UpdateValidationError::NotNewer),
                "{version}"
            );
        }

        for version in ["1.1", "latest", "v1.2.0", "1.2.3-01"] {
            let candidate = manifest(version, UpdateChannel::Stable);
            assert_eq!(
                validate_update(&candidate, &current),
                Err(UpdateValidationError::InvalidSemver),
                "{version}"
            );
        }
    }

    #[test]
    fn enforces_channel_policy_and_version_channel_consistency() {
        let stable_current = context("1.0.0", UpdateChannel::Stable);
        let beta_candidate = manifest("1.1.0-beta.1", UpdateChannel::Beta);
        assert_eq!(
            validate_update(&beta_candidate, &stable_current),
            Err(UpdateValidationError::ChannelNotAllowed)
        );

        let mislabeled = manifest("1.1.0-beta.1", UpdateChannel::Stable);
        assert_eq!(
            validate_update(&mislabeled, &stable_current),
            Err(UpdateValidationError::ChannelVersionMismatch)
        );

        let inconsistent_current = context("1.0.0-beta.1", UpdateChannel::Stable);
        let candidate = manifest("1.1.0", UpdateChannel::Stable);
        assert_eq!(
            validate_update(&candidate, &inconsistent_current),
            Err(UpdateValidationError::CurrentChannelMismatch)
        );
    }

    #[test]
    fn enforces_minimum_app_version_compatibility() {
        let current = context("1.0.0", UpdateChannel::Stable);
        let mut candidate = manifest("1.1.0", UpdateChannel::Stable);

        candidate.minimum_app_version = "1.0.1".into();
        assert_eq!(
            validate_update(&candidate, &current),
            Err(UpdateValidationError::MinimumVersionNotMet)
        );

        candidate.minimum_app_version = "1.2.0".into();
        assert_eq!(
            validate_update(&candidate, &current),
            Err(UpdateValidationError::MinimumVersionAfterRelease)
        );

        candidate.minimum_app_version = "1.0.0".into();
        assert_eq!(validate_update(&candidate, &current), Ok(()));
    }

    #[test]
    fn enforces_schema_transition_and_allows_no_migration() {
        let mut current = context("1.0.0", UpdateChannel::Stable);
        let candidate = manifest("1.1.0", UpdateChannel::Stable);

        current.current_schema = 3;
        assert_eq!(
            validate_update(&candidate, &current),
            Err(UpdateValidationError::SchemaIncompatible)
        );

        current.current_schema = 4;
        let mut backwards = candidate.clone();
        backwards.schema_to = 3;
        assert_eq!(
            validate_update(&backwards, &current),
            Err(UpdateValidationError::SchemaIncompatible)
        );

        let mut no_migration = candidate;
        no_migration.schema_to = no_migration.schema_from;
        assert_eq!(validate_update(&no_migration, &current), Ok(()));
    }

    #[test]
    fn requires_valid_platform_artifact_fields() {
        let current = context("1.0.0", UpdateChannel::Stable);

        let mut empty = manifest("1.1.0", UpdateChannel::Stable);
        empty.platforms.clear();
        assert_eq!(
            validate_update(&empty, &current),
            Err(UpdateValidationError::MissingPlatforms)
        );

        let mut bad_platform = manifest("1.1.0", UpdateChannel::Stable);
        bad_platform.platforms = BTreeMap::from([("../evil".into(), artifact())]);
        assert_eq!(
            validate_update(&bad_platform, &current),
            Err(UpdateValidationError::InvalidPlatform)
        );

        let mut bad_url = manifest("1.1.0", UpdateChannel::Stable);
        bad_url.platforms.get_mut(PLATFORM).unwrap().url = " ".into();
        assert_eq!(
            validate_update(&bad_url, &current),
            Err(UpdateValidationError::InvalidArtifactUrl)
        );

        let mut bad_hash = manifest("1.1.0", UpdateChannel::Stable);
        bad_hash.platforms.get_mut(PLATFORM).unwrap().sha256 = "abc".into();
        assert_eq!(
            validate_update(&bad_hash, &current),
            Err(UpdateValidationError::InvalidHash)
        );

        let mut zero_size = manifest("1.1.0", UpdateChannel::Stable);
        zero_size.platforms.get_mut(PLATFORM).unwrap().size_bytes = 0;
        assert_eq!(
            validate_update(&zero_size, &current),
            Err(UpdateValidationError::InvalidSize)
        );
    }

    #[test]
    fn serde_requires_platform_hash_and_size_fields() {
        let missing_platforms = r#"{
            "version":"1.1.0", "channel":"stable", "schema_from":4,
            "schema_to":5, "minimum_app_version":"1.0.0"
        }"#;
        assert!(serde_json::from_str::<UpdateManifest>(missing_platforms).is_err());

        let missing_hash = r#"{
            "version":"1.1.0", "channel":"stable", "schema_from":4,
            "schema_to":5, "minimum_app_version":"1.0.0",
            "platforms":{"x86_64-unknown-linux-gnu":{"url":"https://example.test/a","size_bytes":1}}
        }"#;
        assert!(serde_json::from_str::<UpdateManifest>(missing_hash).is_err());

        let missing_size = r#"{
            "version":"1.1.0", "channel":"stable", "schema_from":4,
            "schema_to":5, "minimum_app_version":"1.0.0",
            "platforms":{"x86_64-unknown-linux-gnu":{"url":"https://example.test/a","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}
        }"#;
        assert!(serde_json::from_str::<UpdateManifest>(missing_size).is_err());
    }

    #[test]
    fn accepts_uppercase_sha256_and_short_json_aliases() {
        let json = r#"{
            "version":"1.1.0", "channel":"stable", "schema_from":4,
            "schema_to":5, "minimum_app_version":"1.0.0",
            "platforms":{"x86_64-unknown-linux-gnu":{
                "url":"https://example.test/a",
                "hash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "size":1
            }}
        }"#;
        let parsed: UpdateManifest = serde_json::from_str(json).unwrap();
        assert_eq!(
            validate_update(&parsed, &context("1.0.0", UpdateChannel::Stable)),
            Ok(())
        );
    }
}
