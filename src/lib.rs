//! Extension and skill registry for [Atto Studio](https://github.com/atto-studio).
//!
//! * Packages are scoped to a registered publisher identity derived from an
//!   Ed25519 verifying key. Every release is signed over its content digest and
//!   metadata; archives are decoded strictly (no links, absolute paths or
//!   traversal) before any metadata is trusted.
//! * Dependencies must be scoped as `publisher/package`; unscoped dependency
//!   names are rejected so a same-named package from another publisher cannot
//!   satisfy a dependency (dependency-confusion defense).
//! * Version requirements support exact, caret, tilde, comparison and wildcard
//!   forms. Resolution selects the highest compatible, non-revoked version and
//!   backtracks over dependency constraints with bounded depth and package
//!   count.
//! * Publishers and individual releases can be revoked; revoked publishers
//!   block publishing, resolution and download.
//! * Downloads re-verify both the stored digest and the publisher signature.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod archive;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::archive::{decode_archive, encode_archive, ArchiveEntry, ArchiveError};

/// Maximum manifest size inside an archive, in bytes.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// Maximum dependencies declared by one package.
pub const MAX_DEPENDENCIES: usize = 32;
/// Maximum resolved package count.
pub const MAX_RESOLVE_PACKAGES: usize = 128;
/// Maximum resolution depth.
pub const MAX_RESOLVE_DEPTH: usize = 16;
/// Maximum constraints tracked per package.
pub const MAX_CONSTRAINTS_PER_PACKAGE: usize = 8;
/// Maximum packages stored by one registry (test/embedded bound).
pub const MAX_STORED_PACKAGES: usize = 1024;

/// Structured registry errors. No variant contains package bytes, signatures
/// or keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    /// A caller-supplied field failed validation.
    InvalidInput {
        /// Field label.
        field: &'static str,
    },
    /// A package, publisher or version does not exist.
    NotFound,
    /// The publisher id is not registered.
    UnknownPublisher,
    /// A publisher, package version or name already exists.
    Conflict,
    /// The publisher has been revoked.
    PublisherRevoked,
    /// The release has been revoked.
    Revoked,
    /// The package signature did not verify.
    SignatureInvalid,
    /// The archive failed structural, path or size validation.
    Archive(ArchiveError),
    /// The manifest inside the package is invalid.
    ManifestInvalid {
        /// Stable reason label.
        reason: &'static str,
    },
    /// No version satisfies the requirement or constraints.
    NoMatchingVersion {
        /// Package name.
        package: String,
        /// Requirement text.
        requirement: String,
    },
    /// The package's API version is not compatible with the host.
    IncompatibleApi {
        /// Package API version.
        package_api: ApiVersion,
        /// Host API version.
        host_api: ApiVersion,
    },
    /// The dependency graph contains a cycle.
    DependencyCycle,
    /// A resolution or storage bound was exceeded.
    LimitExceeded {
        /// Bound value.
        limit: usize,
    },
    /// Stored content failed an integrity re-check.
    Integrity,
}

impl RegistryError {
    /// Stable snake_case code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput { .. } => "invalid_input",
            Self::NotFound => "not_found",
            Self::UnknownPublisher => "unknown_publisher",
            Self::Conflict => "conflict",
            Self::PublisherRevoked => "publisher_revoked",
            Self::Revoked => "revoked",
            Self::SignatureInvalid => "signature_invalid",
            Self::Archive(error) => error.code(),
            Self::ManifestInvalid { .. } => "manifest_invalid",
            Self::NoMatchingVersion { .. } => "no_matching_version",
            Self::IncompatibleApi { .. } => "incompatible_api",
            Self::DependencyCycle => "dependency_cycle",
            Self::LimitExceeded { .. } => "limit_exceeded",
            Self::Integrity => "integrity",
        }
    }
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput { field } => write!(f, "invalid input: {field}"),
            Self::Archive(error) => write!(f, "{error}"),
            Self::ManifestInvalid { reason } => write!(f, "invalid package manifest: {reason}"),
            Self::NoMatchingVersion {
                package,
                requirement,
            } => write!(f, "no version of {package} satisfies {requirement}"),
            Self::IncompatibleApi {
                package_api,
                host_api,
            } => write!(
                f,
                "package API {package_api} is incompatible with host API {host_api}"
            ),
            Self::LimitExceeded { limit } => write!(f, "limit exceeded: {limit}"),
            other => f.write_str(match other {
                Self::NotFound => "not found",
                Self::UnknownPublisher => "unknown publisher",
                Self::Conflict => "conflict",
                Self::PublisherRevoked => "publisher revoked",
                Self::Revoked => "release revoked",
                Self::SignatureInvalid => "signature invalid",
                Self::DependencyCycle => "dependency cycle",
                Self::Integrity => "integrity check failed",
                Self::InvalidInput { .. }
                | Self::Archive(_)
                | Self::ManifestInvalid { .. }
                | Self::NoMatchingVersion { .. }
                | Self::IncompatibleApi { .. }
                | Self::LimitExceeded { .. } => "registry error",
            }),
        }
    }
}

impl std::error::Error for RegistryError {}

impl From<ArchiveError> for RegistryError {
    fn from(error: ArchiveError) -> Self {
        Self::Archive(error)
    }
}

/// Strict `major.minor.patch` version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    /// Major component.
    pub major: u32,
    /// Minor component.
    pub minor: u32,
    /// Patch component.
    pub patch: u32,
}

impl Version {
    /// Construct a version.
    #[must_use]
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Parse a strict `major.minor.patch` string.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::InvalidInput`] for malformed versions.
    pub fn parse(input: &str) -> Result<Self, RegistryError> {
        let mut parts = input.split('.');
        let major = parse_component(parts.next())?;
        let minor = parse_component(parts.next())?;
        let patch = parse_component(parts.next())?;
        if parts.next().is_some() {
            return Err(RegistryError::InvalidInput { field: "version" });
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }
}

fn parse_component(input: Option<&str>) -> Result<u32, RegistryError> {
    let input = input.ok_or(RegistryError::InvalidInput { field: "version" })?;
    if input.is_empty()
        || !input.bytes().all(|b| b.is_ascii_digit())
        || (input.len() > 1 && input.starts_with('0'))
    {
        return Err(RegistryError::InvalidInput { field: "version" });
    }
    input
        .parse::<u32>()
        .map_err(|_| RegistryError::InvalidInput { field: "version" })
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl FromStr for Version {
    type Err = RegistryError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for Version {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Version {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(D::Error::custom)
    }
}

/// `major.minor` API version used for compatibility checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApiVersion {
    /// Major component.
    pub major: u16,
    /// Minor component.
    pub minor: u16,
}

impl ApiVersion {
    /// Construct an API version.
    #[must_use]
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// Parse a strict `major.minor` string.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::InvalidInput`] for malformed versions.
    pub fn parse(input: &str) -> Result<Self, RegistryError> {
        let mut parts = input.split('.');
        let major = parse_component(parts.next())?;
        let minor = parse_component(parts.next())?;
        if parts.next().is_some() {
            return Err(RegistryError::InvalidInput {
                field: "api_version",
            });
        }
        let major = u16::try_from(major).map_err(|_| RegistryError::InvalidInput {
            field: "api_version",
        })?;
        let minor = u16::try_from(minor).map_err(|_| RegistryError::InvalidInput {
            field: "api_version",
        })?;
        Ok(Self { major, minor })
    }

    /// Whether `self` (package API) is compatible with `host`.
    #[must_use]
    pub const fn is_compatible_with(self, host: Self) -> bool {
        self.major == host.major && self.minor <= host.minor
    }
}

impl fmt::Display for ApiVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

impl FromStr for ApiVersion {
    type Err = RegistryError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for ApiVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ApiVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(D::Error::custom)
    }
}

/// Version requirement operators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionReq {
    /// Matches any version.
    Any,
    /// A single comparison.
    Compare {
        /// Operator.
        op: CompareOp,
        /// Version operand.
        version: Version,
    },
    /// Caret requirement (`^`).
    Caret(Version),
    /// Tilde requirement (`~`).
    Tilde(Version),
    /// Half-open wildcard range.
    Range {
        /// Inclusive lower bound.
        lower: Version,
        /// Exclusive upper bound.
        upper: Version,
    },
}

/// Comparison operator for a [`VersionReq`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareOp {
    /// Exact equality.
    Eq,
    /// Greater than.
    Gt,
    /// Greater than or equal.
    Gte,
    /// Less than.
    Lt,
    /// Less than or equal.
    Lte,
}

impl VersionReq {
    /// Parse a requirement. Supported forms: `*`, exact `1.2.3`, `=`, `>`, `>=`,
    /// `<`, `<=`, `^`, `~`, and wildcards such as `1.*` or `1.2.*`.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::InvalidInput`] for malformed requirements.
    pub fn parse(input: &str) -> Result<Self, RegistryError> {
        let input = input.trim();
        let invalid = RegistryError::InvalidInput {
            field: "version_requirement",
        };
        if input.is_empty() || input.len() > 64 {
            return Err(invalid);
        }
        if input == "*" {
            return Ok(Self::Any);
        }
        if let Some(rest) = input.strip_prefix(">=") {
            return Ok(Self::Compare {
                op: CompareOp::Gte,
                version: Version::parse(rest.trim())?,
            });
        }
        if let Some(rest) = input.strip_prefix("<=") {
            return Ok(Self::Compare {
                op: CompareOp::Lte,
                version: Version::parse(rest.trim())?,
            });
        }
        if let Some(rest) = input.strip_prefix('>') {
            return Ok(Self::Compare {
                op: CompareOp::Gt,
                version: Version::parse(rest.trim())?,
            });
        }
        if let Some(rest) = input.strip_prefix('<') {
            return Ok(Self::Compare {
                op: CompareOp::Lt,
                version: Version::parse(rest.trim())?,
            });
        }
        if let Some(rest) = input.strip_prefix('=') {
            return Ok(Self::Compare {
                op: CompareOp::Eq,
                version: Version::parse(rest.trim())?,
            });
        }
        if let Some(rest) = input.strip_prefix('^') {
            return Ok(Self::Caret(Version::parse(rest.trim())?));
        }
        if let Some(rest) = input.strip_prefix('~') {
            return Ok(Self::Tilde(Version::parse(rest.trim())?));
        }
        if input.contains('*') {
            let parts: Vec<&str> = input.split('.').collect();
            let last_is_star = parts.last() == Some(&"*");
            if !last_is_star || parts.len() < 2 || parts.len() > 3 {
                return Err(invalid);
            }
            let major: u32 = parse_wildcard_component(parts[0])?;
            if parts.len() == 2 {
                let upper_major = major.checked_add(1).ok_or(invalid)?;
                return Ok(Self::Range {
                    lower: Version::new(major, 0, 0),
                    upper: Version::new(upper_major, 0, 0),
                });
            }
            let minor: u32 = parse_wildcard_component(parts[1])?;
            let upper_minor = minor.checked_add(1).ok_or(invalid)?;
            return Ok(Self::Range {
                lower: Version::new(major, minor, 0),
                upper: Version::new(major, upper_minor, 0),
            });
        }
        Ok(Self::Compare {
            op: CompareOp::Eq,
            version: Version::parse(input)?,
        })
    }

    /// Whether `version` satisfies this requirement.
    #[must_use]
    pub fn matches(&self, version: Version) -> bool {
        match self {
            Self::Any => true,
            Self::Compare {
                op,
                version: operand,
            } => match op {
                CompareOp::Eq => version == *operand,
                CompareOp::Gt => version > *operand,
                CompareOp::Gte => version >= *operand,
                CompareOp::Lt => version < *operand,
                CompareOp::Lte => version <= *operand,
            },
            Self::Caret(operand) => {
                if version < *operand {
                    return false;
                }
                let upper = if operand.major > 0 {
                    operand
                        .major
                        .checked_add(1)
                        .map(|major| Version::new(major, 0, 0))
                } else if operand.minor > 0 {
                    operand
                        .minor
                        .checked_add(1)
                        .map(|minor| Version::new(0, minor, 0))
                } else {
                    operand
                        .patch
                        .checked_add(1)
                        .map(|patch| Version::new(0, 0, patch))
                };
                upper.map_or(true, |upper| version < upper)
            }
            Self::Tilde(operand) => {
                version >= *operand
                    && operand.minor.checked_add(1).map_or(true, |minor| {
                        version < Version::new(operand.major, minor, 0)
                    })
            }
            Self::Range { lower, upper } => version >= *lower && version < *upper,
        }
    }
}

fn parse_wildcard_component(input: &str) -> Result<u32, RegistryError> {
    if input.is_empty()
        || !input.bytes().all(|b| b.is_ascii_digit())
        || (input.len() > 1 && input.starts_with('0'))
    {
        return Err(RegistryError::InvalidInput {
            field: "version_requirement",
        });
    }
    input
        .parse::<u32>()
        .map_err(|_| RegistryError::InvalidInput {
            field: "version_requirement",
        })
}

impl fmt::Display for VersionReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => f.write_str("*"),
            Self::Compare { op, version } => {
                let op = match op {
                    CompareOp::Eq => "=",
                    CompareOp::Gt => ">",
                    CompareOp::Gte => ">=",
                    CompareOp::Lt => "<",
                    CompareOp::Lte => "<=",
                };
                write!(f, "{op}{version}")
            }
            Self::Caret(version) => write!(f, "^{version}"),
            Self::Tilde(version) => write!(f, "~{version}"),
            Self::Range { lower, upper } => write!(f, ">={lower}, <{upper}"),
        }
    }
}

/// Publisher identity derived from a verifying key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PublisherId(String);

impl PublisherId {
    /// Derive the publisher id for an Ed25519 verifying key.
    #[must_use]
    pub fn from_key(key: &[u8; 32]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"atto-registry-publisher-v1:");
        hasher.update(key);
        let digest = hasher.finalize();
        Self(hex_encode(&digest))
    }

    /// Parse a 64-character lowercase hex id.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::InvalidInput`] for malformed ids.
    pub fn parse(input: &str) -> Result<Self, RegistryError> {
        if input.len() != 64
            || !input
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(RegistryError::InvalidInput {
                field: "publisher_id",
            });
        }
        Ok(Self(input.to_owned()))
    }

    /// Borrow as hex.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PublisherId {
    type Error = RegistryError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<PublisherId> for String {
    fn from(value: PublisherId) -> Self {
        value.0
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// A registered publisher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publisher {
    /// Lowercase publisher name.
    pub name: String,
    /// Derived identity.
    pub id: PublisherId,
    /// Ed25519 verifying key.
    pub verifying_key: [u8; 32],
    /// Whether the publisher was revoked.
    pub revoked: bool,
}

/// Scoped package name `publisher/package`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PackageName {
    /// Registered publisher name.
    pub publisher: String,
    /// Package name.
    pub name: String,
}

impl PackageName {
    /// Construct a scoped package name.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::InvalidInput`] for invalid segments.
    pub fn new(
        publisher: impl Into<String>,
        name: impl Into<String>,
    ) -> Result<Self, RegistryError> {
        let publisher = publisher.into();
        let name = name.into();
        if !valid_name_segment(&publisher) {
            return Err(RegistryError::InvalidInput {
                field: "publisher_name",
            });
        }
        if !valid_name_segment(&name) {
            return Err(RegistryError::InvalidInput {
                field: "package_name",
            });
        }
        Ok(Self { publisher, name })
    }

    /// Parse `publisher/package`. Unscoped names are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::InvalidInput`] when the name is not scoped.
    pub fn parse(input: &str) -> Result<Self, RegistryError> {
        let Some((publisher, name)) = input.split_once('/') else {
            return Err(RegistryError::InvalidInput {
                field: "package_name",
            });
        };
        if name.contains('/') {
            return Err(RegistryError::InvalidInput {
                field: "package_name",
            });
        }
        Self::new(publisher, name)
    }
}

impl fmt::Display for PackageName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.publisher, self.name)
    }
}

impl TryFrom<String> for PackageName {
    type Error = RegistryError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<PackageName> for String {
    fn from(value: PackageName) -> Self {
        format!("{}/{}", value.publisher, value.name)
    }
}

fn valid_name_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A declared dependency. `package` must be scoped `publisher/package`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    /// Scoped package name.
    pub package: String,
    /// Version requirement.
    pub requirement: String,
}

/// Signed package manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageManifest {
    /// Package name (scoped by publisher identity, not part of the string).
    pub name: String,
    /// Release version.
    pub version: Version,
    /// API compatibility version.
    pub api_version: ApiVersion,
    /// Scoped dependencies.
    #[serde(default)]
    pub dependencies: Vec<Dependency>,
}

impl PackageManifest {
    /// Construct a manifest for a package.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        version: Version,
        api_version: ApiVersion,
        dependencies: Vec<Dependency>,
    ) -> Self {
        Self {
            name: name.into(),
            version,
            api_version,
            dependencies,
        }
    }

    /// Validate names, bounds and dependency requirements.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::ManifestInvalid`] or [`RegistryError::InvalidInput`].
    pub fn validate(&self) -> Result<(), RegistryError> {
        if !valid_name_segment(&self.name) {
            return Err(RegistryError::ManifestInvalid {
                reason: "invalid package name",
            });
        }
        if self.dependencies.len() > MAX_DEPENDENCIES {
            return Err(RegistryError::LimitExceeded {
                limit: MAX_DEPENDENCIES,
            });
        }
        let mut seen = BTreeSet::new();
        for dependency in &self.dependencies {
            let package = PackageName::parse(&dependency.package).map_err(|_| {
                RegistryError::ManifestInvalid {
                    reason: "dependency must be scoped publisher/package",
                }
            })?;
            VersionReq::parse(&dependency.requirement).map_err(|_| {
                RegistryError::ManifestInvalid {
                    reason: "invalid dependency requirement",
                }
            })?;
            if !seen.insert((package.publisher, package.name)) {
                return Err(RegistryError::ManifestInvalid {
                    reason: "duplicate dependency",
                });
            }
        }
        Ok(())
    }
}

/// A signed package release.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPackage {
    /// Publisher that signed the release.
    pub publisher_id: PublisherId,
    /// Archive bytes.
    pub archive: Vec<u8>,
    /// Ed25519 signature over the signing message (64 bytes).
    pub signature: Vec<u8>,
}

impl fmt::Debug for SignedPackage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedPackage")
            .field("publisher_id", &self.publisher_id)
            .field("archive_len", &self.archive.len())
            .field("signature_len", &self.signature.len())
            .finish()
    }
}

/// Publisher signing key pair.
pub struct PublisherSigner {
    name: String,
    key: SigningKey,
}

impl fmt::Debug for PublisherSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublisherSigner")
            .field("name", &self.name)
            .field("publisher_id", &self.publisher_id())
            .finish_non_exhaustive()
    }
}

impl PublisherSigner {
    /// Create a signer from a 32-byte seed.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::InvalidInput`] for invalid publisher names.
    pub fn from_seed(name: &str, seed: &[u8; 32]) -> Result<Self, RegistryError> {
        if !valid_name_segment(name) {
            return Err(RegistryError::InvalidInput {
                field: "publisher_name",
            });
        }
        Ok(Self {
            name: name.to_owned(),
            key: SigningKey::from_bytes(seed),
        })
    }

    /// Publisher name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Public verifying key bytes.
    #[must_use]
    pub fn verifying_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// Derived publisher identity.
    #[must_use]
    pub fn publisher_id(&self) -> PublisherId {
        PublisherId::from_key(&self.verifying_key())
    }

    /// Build and sign a package archive.
    ///
    /// # Errors
    ///
    /// Returns manifest, archive validation and serialization errors.
    pub fn publish(
        &self,
        manifest: &PackageManifest,
        files: &[ArchiveEntry],
    ) -> Result<SignedPackage, RegistryError> {
        manifest.validate()?;
        let manifest_bytes = serde_json::to_vec(manifest)
            .map_err(|_| RegistryError::InvalidInput { field: "manifest" })?;
        if manifest_bytes.len() > MAX_MANIFEST_BYTES {
            return Err(RegistryError::LimitExceeded {
                limit: MAX_MANIFEST_BYTES,
            });
        }
        let mut entries = Vec::with_capacity(files.len() + 1);
        entries.push(ArchiveEntry {
            path: "manifest.json".to_owned(),
            data: manifest_bytes,
        });
        entries.extend_from_slice(files);
        let archive = encode_archive(&entries)?;
        let digest = sha256(&archive);
        let publisher_id = self.publisher_id();
        let message = signing_message(&publisher_id, manifest, &digest);
        let signature = self.key.sign(&message).to_bytes().to_vec();
        Ok(SignedPackage {
            publisher_id,
            archive,
            signature,
        })
    }
}

fn signing_message(
    publisher_id: &PublisherId,
    manifest: &PackageManifest,
    digest: &[u8; 32],
) -> Vec<u8> {
    format!(
        "atto-registry-release-v1\n{}\n{}\n{}\n{}",
        publisher_id.as_str(),
        manifest.name,
        manifest.version,
        hex_encode(digest)
    )
    .into_bytes()
}

/// Result of publishing a package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedPackage {
    /// Scoped package name.
    pub package: PackageName,
    /// Release version.
    pub version: Version,
    /// SHA-256 digest of the archive bytes.
    pub digest: [u8; 32],
    /// Publisher identity.
    pub publisher_id: PublisherId,
}

/// Result of downloading a package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Download {
    /// Scoped package name.
    pub package: PackageName,
    /// Release version.
    pub version: Version,
    /// SHA-256 digest of the archive (verified on download).
    pub digest: [u8; 32],
    /// Archive bytes.
    pub archive: Vec<u8>,
}

impl Download {
    /// Lowercase hex digest.
    #[must_use]
    pub fn digest_hex(&self) -> String {
        hex_encode(&self.digest)
    }
}

/// One package selected by resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPackage {
    /// Scoped package name.
    pub package: PackageName,
    /// Selected version.
    pub version: Version,
    /// Archive digest.
    pub digest: [u8; 32],
    /// Publisher identity.
    pub publisher_id: PublisherId,
}

/// Deterministic resolution result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedGraph {
    /// Resolved packages sorted by scoped name.
    pub packages: Vec<ResolvedPackage>,
}

impl ResolvedGraph {
    /// Look up a resolved package by scoped name.
    #[must_use]
    pub fn find(&self, package: &PackageName) -> Option<&ResolvedPackage> {
        self.packages
            .iter()
            .find(|resolved| &resolved.package == package)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PackageKey {
    publisher_id: PublisherId,
    name: String,
    version: Version,
}

#[derive(Debug, Clone)]
struct StoredPackage {
    manifest: PackageManifest,
    archive: Vec<u8>,
    signature: Vec<u8>,
    digest: [u8; 32],
    revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ScopedKey {
    publisher_id: PublisherId,
    name: String,
}

#[derive(Debug, Clone, Default)]
struct SolveState {
    constraints: BTreeMap<ScopedKey, Vec<VersionReq>>,
    selected: BTreeMap<ScopedKey, Version>,
    edges: BTreeMap<ScopedKey, BTreeSet<ScopedKey>>,
}

/// In-memory registry of signed packages and publishers.
pub struct Registry {
    publishers: BTreeMap<String, Publisher>,
    publisher_names: BTreeMap<PublisherId, String>,
    packages: BTreeMap<PackageKey, StoredPackage>,
}

impl fmt::Debug for Registry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registry")
            .field("publishers", &self.publishers.len())
            .field("packages", &self.packages.len())
            .finish_non_exhaustive()
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    /// Create an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            publishers: BTreeMap::new(),
            publisher_names: BTreeMap::new(),
            packages: BTreeMap::new(),
        }
    }

    /// Register a publisher name and Ed25519 verifying key.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::InvalidInput`] for bad names/keys and
    /// [`RegistryError::Conflict`] when the name or derived id exists.
    pub fn register_publisher(
        &mut self,
        name: &str,
        verifying_key: &[u8; 32],
    ) -> Result<Publisher, RegistryError> {
        if !valid_name_segment(name) {
            return Err(RegistryError::InvalidInput {
                field: "publisher_name",
            });
        }
        if verifying_key.iter().all(|&byte| byte == 0) {
            return Err(RegistryError::InvalidInput {
                field: "verifying_key",
            });
        }
        let id = PublisherId::from_key(verifying_key);
        if self.publishers.contains_key(name) || self.publisher_names.contains_key(&id) {
            return Err(RegistryError::Conflict);
        }
        let publisher = Publisher {
            name: name.to_owned(),
            id: id.clone(),
            verifying_key: *verifying_key,
            revoked: false,
        };
        self.publishers.insert(name.to_owned(), publisher.clone());
        self.publisher_names.insert(id, name.to_owned());
        Ok(publisher)
    }

    /// Look up a registered publisher by name.
    #[must_use]
    pub fn publisher(&self, name: &str) -> Option<&Publisher> {
        self.publishers.get(name)
    }

    /// Revoke a publisher. All of its packages become unresolvable and
    /// undownloadable.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::NotFound`] for an unknown publisher.
    pub fn revoke_publisher(&mut self, publisher_name: &str) -> Result<(), RegistryError> {
        let publisher = self
            .publishers
            .get_mut(publisher_name)
            .ok_or(RegistryError::NotFound)?;
        publisher.revoked = true;
        Ok(())
    }

    /// Revoke a single release.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::NotFound`] when the publisher or release is
    /// absent.
    pub fn revoke_release(
        &mut self,
        package: &PackageName,
        version: Version,
    ) -> Result<(), RegistryError> {
        let publisher = self
            .publishers
            .get(&package.publisher)
            .ok_or(RegistryError::NotFound)?;
        let key = PackageKey {
            publisher_id: publisher.id.clone(),
            name: package.name.clone(),
            version,
        };
        let stored = self.packages.get_mut(&key).ok_or(RegistryError::NotFound)?;
        stored.revoked = true;
        Ok(())
    }

    /// Validate and publish a signed package.
    ///
    /// # Errors
    ///
    /// Returns archive, manifest, publisher, signature and conflict errors.
    pub fn publish(&mut self, signed: &SignedPackage) -> Result<PublishedPackage, RegistryError> {
        if signed.archive.len() > archive::MAX_ARCHIVE_BYTES {
            return Err(RegistryError::Archive(ArchiveError::TooLarge));
        }
        if signed.signature.len() != 64 {
            return Err(RegistryError::SignatureInvalid);
        }
        let entries = decode_archive(&signed.archive)?;
        let manifest_entry = entries
            .iter()
            .find(|entry| entry.path == "manifest.json")
            .ok_or(RegistryError::ManifestInvalid {
                reason: "archive is missing manifest.json",
            })?;
        if manifest_entry.data.len() > MAX_MANIFEST_BYTES {
            return Err(RegistryError::LimitExceeded {
                limit: MAX_MANIFEST_BYTES,
            });
        }
        let manifest: PackageManifest =
            serde_json::from_slice(&manifest_entry.data).map_err(|_| {
                RegistryError::ManifestInvalid {
                    reason: "manifest is not valid JSON",
                }
            })?;
        manifest.validate()?;
        if self.packages.len() >= MAX_STORED_PACKAGES {
            return Err(RegistryError::LimitExceeded {
                limit: MAX_STORED_PACKAGES,
            });
        }
        let publisher = self
            .publishers
            .values()
            .find(|publisher| publisher.id == signed.publisher_id)
            .ok_or(RegistryError::UnknownPublisher)?;
        if publisher.revoked {
            return Err(RegistryError::PublisherRevoked);
        }
        let digest = sha256(&signed.archive);
        verify_signature(
            &publisher.verifying_key,
            &signed.publisher_id,
            &manifest,
            &digest,
            &signed.signature,
        )?;
        let key = PackageKey {
            publisher_id: signed.publisher_id.clone(),
            name: manifest.name.clone(),
            version: manifest.version,
        };
        if self.packages.contains_key(&key) {
            return Err(RegistryError::Conflict);
        }
        let package = PackageName::new(publisher.name.clone(), manifest.name.clone())?;
        let published = PublishedPackage {
            package,
            version: manifest.version,
            digest,
            publisher_id: signed.publisher_id.clone(),
        };
        self.packages.insert(
            key,
            StoredPackage {
                manifest,
                archive: signed.archive.clone(),
                signature: signed.signature.clone(),
                digest,
                revoked: false,
            },
        );
        Ok(published)
    }

    /// Download a release after verifying revocation, digest and signature.
    ///
    /// # Errors
    ///
    /// Returns publisher revocation, not-found, release revocation, integrity
    /// and signature errors.
    pub fn download(
        &self,
        package: &PackageName,
        version: Version,
    ) -> Result<Download, RegistryError> {
        let publisher = self
            .publishers
            .get(&package.publisher)
            .ok_or(RegistryError::NotFound)?;
        if publisher.revoked {
            return Err(RegistryError::PublisherRevoked);
        }
        let key = PackageKey {
            publisher_id: publisher.id.clone(),
            name: package.name.clone(),
            version,
        };
        let stored = self.packages.get(&key).ok_or(RegistryError::NotFound)?;
        if stored.revoked {
            return Err(RegistryError::Revoked);
        }
        if sha256(&stored.archive) != stored.digest {
            return Err(RegistryError::Integrity);
        }
        verify_signature(
            &publisher.verifying_key,
            &publisher.id,
            &stored.manifest,
            &stored.digest,
            &stored.signature,
        )?;
        Ok(Download {
            package: package.clone(),
            version,
            digest: stored.digest,
            archive: stored.archive.clone(),
        })
    }

    /// Resolve a package and its dependencies for `host_api`.
    ///
    /// # Errors
    ///
    /// Returns missing publisher/package, revocation, incompatibility,
    /// unsatisfied constraints, cycles and bounds errors.
    pub fn resolve(
        &self,
        root: &PackageName,
        host_api: ApiVersion,
    ) -> Result<ResolvedGraph, RegistryError> {
        let publisher = self
            .publishers
            .get(&root.publisher)
            .ok_or(RegistryError::NotFound)?;
        if publisher.revoked {
            return Err(RegistryError::PublisherRevoked);
        }
        let root_key = ScopedKey {
            publisher_id: publisher.id.clone(),
            name: root.name.clone(),
        };
        let pending = vec![(root_key, VersionReq::Any)];
        let selected = self.search(&SolveState::default(), &pending, host_api, 0)?;
        let mut packages = Vec::new();
        for (key, version) in &selected.selected {
            let Some(stored) = self.packages.get(&PackageKey {
                publisher_id: key.publisher_id.clone(),
                name: key.name.clone(),
                version: *version,
            }) else {
                return Err(RegistryError::Integrity);
            };
            let publisher_name = self
                .publisher_names
                .get(&key.publisher_id)
                .ok_or(RegistryError::Integrity)?;
            packages.push(ResolvedPackage {
                package: PackageName::new(publisher_name.clone(), key.name.clone())?,
                version: *version,
                digest: stored.digest,
                publisher_id: key.publisher_id.clone(),
            });
        }
        packages.sort_by(|left, right| left.package.cmp(&right.package));
        Ok(ResolvedGraph { packages })
    }

    fn search(
        &self,
        state: &SolveState,
        pending: &[(ScopedKey, VersionReq)],
        host_api: ApiVersion,
        depth: usize,
    ) -> Result<SolveState, RegistryError> {
        if depth > MAX_RESOLVE_DEPTH {
            return Err(RegistryError::LimitExceeded {
                limit: MAX_RESOLVE_DEPTH,
            });
        }
        let mut state = state.clone();
        for (key, requirement) in pending {
            let constraints = state.constraints.entry(key.clone()).or_default();
            if constraints.len() >= MAX_CONSTRAINTS_PER_PACKAGE {
                return Err(RegistryError::LimitExceeded {
                    limit: MAX_CONSTRAINTS_PER_PACKAGE,
                });
            }
            constraints.push(requirement.clone());
        }
        for (key, selected_version) in &state.selected {
            if let Some(requirements) = state.constraints.get(key) {
                if !requirements
                    .iter()
                    .all(|requirement| requirement.matches(*selected_version))
                {
                    return Err(RegistryError::NoMatchingVersion {
                        package: self.display_name(key),
                        requirement: "conflicting constraints".to_owned(),
                    });
                }
            }
        }
        let Some(key) = state
            .constraints
            .keys()
            .find(|key| !state.selected.contains_key(*key))
            .cloned()
        else {
            return Ok(state);
        };
        if state.selected.len() >= MAX_RESOLVE_PACKAGES {
            return Err(RegistryError::LimitExceeded {
                limit: MAX_RESOLVE_PACKAGES,
            });
        }
        let display_name = self.display_name(&key);
        let all_versions: Vec<&StoredPackage> = self
            .packages
            .iter()
            .filter(|(package_key, _)| {
                package_key.publisher_id == key.publisher_id && package_key.name == key.name
            })
            .map(|(_, stored)| stored)
            .collect();
        if all_versions.is_empty() {
            return Err(RegistryError::NotFound);
        }
        let requirements = state.constraints.get(&key).map_or(&[][..], Vec::as_slice);
        let requirement_matched: Vec<&StoredPackage> = all_versions
            .into_iter()
            .filter(|stored| {
                requirements
                    .iter()
                    .all(|requirement| requirement.matches(stored.manifest.version))
            })
            .collect();
        if requirement_matched.is_empty() {
            return Err(RegistryError::NoMatchingVersion {
                package: display_name,
                requirement: "requested constraints".to_owned(),
            });
        }
        if requirement_matched.iter().all(|stored| stored.revoked) {
            return Err(RegistryError::Revoked);
        }
        let candidates: Vec<&StoredPackage> = requirement_matched
            .into_iter()
            .filter(|stored| !stored.revoked)
            .collect();
        if candidates.is_empty() {
            return Err(RegistryError::Revoked);
        }
        let compatible: Vec<&StoredPackage> = candidates
            .iter()
            .copied()
            .filter(|stored| stored.manifest.api_version.is_compatible_with(host_api))
            .collect();
        if compatible.is_empty() {
            let package_api = candidates
                .first()
                .map(|stored| stored.manifest.api_version)
                .unwrap_or(ApiVersion::new(0, 0));
            return Err(RegistryError::IncompatibleApi {
                package_api,
                host_api,
            });
        }
        let mut sorted = compatible;
        sorted.sort_by_key(|stored| std::cmp::Reverse(stored.manifest.version));
        let mut last_error: Option<RegistryError> = None;
        for candidate in sorted {
            if depth + 1 > MAX_RESOLVE_DEPTH {
                last_error = Some(RegistryError::LimitExceeded {
                    limit: MAX_RESOLVE_DEPTH,
                });
                continue;
            }
            let mut next = state.clone();
            next.selected
                .insert(key.clone(), candidate.manifest.version);
            let mut child_pending = Vec::new();
            let mut resolved_dependencies = Vec::new();
            let mut failed: Option<RegistryError> = None;
            for dependency in &candidate.manifest.dependencies {
                let parsed = PackageName::parse(&dependency.package).map_err(|_| {
                    RegistryError::ManifestInvalid {
                        reason: "dependency must be scoped publisher/package",
                    }
                })?;
                let Some(dep_publisher) = self.publishers.get(&parsed.publisher) else {
                    failed = Some(RegistryError::NotFound);
                    break;
                };
                if dep_publisher.revoked {
                    failed = Some(RegistryError::PublisherRevoked);
                    break;
                }
                let dep_key = ScopedKey {
                    publisher_id: dep_publisher.id.clone(),
                    name: parsed.name,
                };
                if dep_key == key || Self::reaches(&next.edges, &dep_key, &key) {
                    failed = Some(RegistryError::DependencyCycle);
                    break;
                }
                let dep_requirement = match VersionReq::parse(&dependency.requirement) {
                    Ok(requirement) => requirement,
                    Err(_) => {
                        failed = Some(RegistryError::ManifestInvalid {
                            reason: "invalid dependency requirement",
                        });
                        break;
                    }
                };
                resolved_dependencies.push(dep_key.clone());
                child_pending.push((dep_key, dep_requirement));
            }
            if let Some(error) = failed {
                last_error = Some(error);
                continue;
            }
            let outgoing = next.edges.entry(key.clone()).or_default();
            for dependency_key in resolved_dependencies {
                outgoing.insert(dependency_key);
            }
            match self.search(&next, &child_pending, host_api, depth + 1) {
                Ok(solved) => return Ok(solved),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or(RegistryError::NoMatchingVersion {
            package: display_name,
            requirement: "requested constraints".to_owned(),
        }))
    }

    fn reaches(
        edges: &BTreeMap<ScopedKey, BTreeSet<ScopedKey>>,
        from: &ScopedKey,
        target: &ScopedKey,
    ) -> bool {
        let mut stack = vec![from.clone()];
        let mut seen = BTreeSet::new();
        while let Some(node) = stack.pop() {
            if &node == target {
                return true;
            }
            if !seen.insert(node.clone()) {
                continue;
            }
            if let Some(next) = edges.get(&node) {
                for candidate in next {
                    stack.push(candidate.clone());
                }
            }
        }
        false
    }

    fn display_name(&self, key: &ScopedKey) -> String {
        match self.publisher_names.get(&key.publisher_id) {
            Some(publisher) => format!("{publisher}/{}", key.name),
            None => key.name.clone(),
        }
    }
}

fn verify_signature(
    verifying_key: &[u8; 32],
    publisher_id: &PublisherId,
    manifest: &PackageManifest,
    digest: &[u8; 32],
    signature: &[u8],
) -> Result<(), RegistryError> {
    let signature_bytes: [u8; 64] = signature
        .try_into()
        .map_err(|_| RegistryError::SignatureInvalid)?;
    let signature = Signature::from_bytes(&signature_bytes);
    let key =
        VerifyingKey::from_bytes(verifying_key).map_err(|_| RegistryError::SignatureInvalid)?;
    let message = signing_message(publisher_id, manifest, digest);
    key.verify(&message, &signature)
        .map_err(|_| RegistryError::SignatureInvalid)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
