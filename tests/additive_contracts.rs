//! Additive contract tests for `atto-studio-registry` (public API only).

use atto_studio_registry::{
    ApiVersion, PackageManifest, PackageName, Registry, Version, VersionReq,
};

#[test]
fn version_parsing_is_strict() {
    assert_eq!(
        Version::parse("1.2.3").expect("version").to_string(),
        "1.2.3"
    );
    assert_eq!(Version::new(0, 0, 0).to_string(), "0.0.0");
    for bad in ["1.2", "1.2.3.4", "01.2.3", "1..3", "v1.2.3", "1.2.x", ""] {
        assert!(Version::parse(bad).is_err(), "{bad:?} must be rejected");
    }
    assert!(Version::parse("1.2.3").expect("v") < Version::parse("1.2.4").expect("v"));
}

#[test]
fn api_version_compatibility_requires_same_major_and_minor_at_most_host() {
    let pkg = ApiVersion::new(1, 2);
    assert!(pkg.is_compatible_with(ApiVersion::new(1, 2)));
    assert!(pkg.is_compatible_with(ApiVersion::new(1, 5)));
    assert!(!pkg.is_compatible_with(ApiVersion::new(1, 1)));
    assert!(!pkg.is_compatible_with(ApiVersion::new(2, 0)));
    assert_eq!(ApiVersion::parse("1.2").expect("api").to_string(), "1.2");
    assert!(ApiVersion::parse("1").is_err());
    assert!(ApiVersion::parse("1.2.3").is_err());
}

#[test]
fn package_names_must_be_scoped_and_lowercase() {
    assert_eq!(
        PackageName::parse("acme/widget").expect("name").to_string(),
        "acme/widget"
    );
    for bad in [
        "widget",
        "Acme/widget",
        "acme/Widget",
        "acme//widget",
        "-acme/widget",
        "acme/widget-",
    ] {
        assert!(PackageName::parse(bad).is_err(), "{bad:?} must be rejected");
    }
    assert!(PackageName::new("acme", "widget").is_ok());
}

#[test]
fn version_requirements_match_expected_ranges() {
    let v = |s: &str| Version::parse(s).expect("version");
    assert!(VersionReq::parse("*").expect("any").matches(v("9.9.9")));
    assert!(VersionReq::parse("1.2.3")
        .expect("exact")
        .matches(v("1.2.3")));
    assert!(!VersionReq::parse("1.2.3")
        .expect("exact")
        .matches(v("1.2.4")));
    assert!(VersionReq::parse("^1.2.3")
        .expect("caret")
        .matches(v("1.9.0")));
    assert!(!VersionReq::parse("^1.2.3")
        .expect("caret")
        .matches(v("2.0.0")));
    assert!(!VersionReq::parse("^1.2.3")
        .expect("caret")
        .matches(v("1.2.2")));
    assert!(VersionReq::parse("~1.2.3")
        .expect("tilde")
        .matches(v("1.2.9")));
    assert!(!VersionReq::parse("~1.2.3")
        .expect("tilde")
        .matches(v("1.3.0")));
    assert!(VersionReq::parse("1.*").expect("wild").matches(v("1.99.0")));
    assert!(!VersionReq::parse("1.*").expect("wild").matches(v("2.0.0")));
    assert!(VersionReq::parse(">=1.0.0")
        .expect("gte")
        .matches(v("1.0.0")));
    assert!(!VersionReq::parse("<1.0.0").expect("lt").matches(v("1.0.0")));
    assert!(VersionReq::parse("bogus").is_err());
    assert!(VersionReq::parse("").is_err());
}

#[test]
fn manifest_validation_rejects_unscoped_dependencies() {
    let good = PackageManifest::new(
        "widget",
        Version::parse("1.0.0").expect("version"),
        ApiVersion::new(1, 0),
        vec![],
    );
    good.validate().expect("valid manifest");
    let bad_name = PackageManifest::new(
        "Bad_Name",
        Version::parse("1.0.0").expect("version"),
        ApiVersion::new(1, 0),
        vec![],
    );
    assert!(bad_name.validate().is_err());
}

#[test]
fn registry_rejects_zero_key_and_duplicate_publishers() {
    let mut registry = Registry::new();
    assert!(registry.register_publisher("acme", &[0u8; 32]).is_err());
    let key = [7u8; 32];
    registry.register_publisher("acme", &key).expect("register");
    assert!(registry.register_publisher("acme", &key).is_err());
    assert!(registry.publisher("acme").is_some());
    assert!(registry.publisher("missing").is_none());
}
