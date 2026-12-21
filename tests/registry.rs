//! Integration tests for publishers, signatures, archives, resolution and
//! revocation.

use atto_studio_registry::archive::{decode_archive, encode_archive, ArchiveEntry};
use atto_studio_registry::{
    ApiVersion, Dependency, PackageManifest, PackageName, PublisherSigner, Registry, RegistryError,
    SignedPackage, Version, VersionReq,
};
use sha2::{Digest, Sha256};

fn api(major: u16, minor: u16) -> ApiVersion {
    ApiVersion::new(major, minor)
}

fn signer(name: &str, seed: u8) -> PublisherSigner {
    PublisherSigner::from_seed(name, &[seed; 32]).expect("signer")
}

fn register(registry: &mut Registry, signer: &PublisherSigner) {
    registry
        .register_publisher(signer.name(), &signer.verifying_key())
        .expect("register");
}

fn manifest(name: &str, version: &str, dependencies: Vec<(&str, &str)>) -> PackageManifest {
    PackageManifest::new(
        name,
        Version::parse(version).expect("version"),
        api(1, 0),
        dependencies
            .into_iter()
            .map(|(package, requirement)| Dependency {
                package: package.to_owned(),
                requirement: requirement.to_owned(),
            })
            .collect(),
    )
}

fn files() -> Vec<ArchiveEntry> {
    vec![ArchiveEntry {
        path: "src/main.atto".to_owned(),
        data: b"pub fnc main(): int { return 42; }".to_vec(),
    }]
}

fn publish(
    registry: &mut Registry,
    signer: &PublisherSigner,
    manifest: &PackageManifest,
    entries: &[ArchiveEntry],
) {
    let signed = signer.publish(manifest, entries).expect("sign");
    registry.publish(&signed).expect("publish");
}

fn package(name: &str) -> PackageName {
    PackageName::parse(name).expect("package")
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn publish_and_download_fixture_package() {
    let mut registry = Registry::new();
    let publisher = signer("acme", 1);
    let registered = registry
        .register_publisher("acme", &publisher.verifying_key())
        .expect("register");
    assert_eq!(registered.id, publisher.publisher_id());
    assert_eq!(registered.name, "acme");
    assert!(!registered.revoked);

    let manifest = manifest("tool", "1.0.0", vec![]);
    let signed = publisher.publish(&manifest, &files()).expect("sign");
    assert_eq!(signed.publisher_id, publisher.publisher_id());
    assert_eq!(signed.signature.len(), 64);
    let published = registry.publish(&signed).expect("publish");
    assert_eq!(published.package, package("acme/tool"));
    assert_eq!(published.version, Version::new(1, 0, 0));
    assert_eq!(
        published.digest,
        <[u8; 32]>::from(Sha256::digest(&signed.archive))
    );

    let download = registry
        .download(&package("acme/tool"), Version::new(1, 0, 0))
        .expect("download");
    assert_eq!(download.archive, signed.archive);
    assert_eq!(download.digest_hex(), sha256_hex(&signed.archive));
    let entries = decode_archive(&download.archive).expect("archive");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].path, "manifest.json");
    let parsed: PackageManifest = serde_json::from_slice(&entries[0].data).expect("manifest");
    assert_eq!(parsed, manifest);
    assert_eq!(entries[1].path, "src/main.atto");
    assert_eq!(entries[1].data, files()[0].data);

    // Duplicate publish conflicts.
    assert_eq!(
        registry.publish(&signed).expect_err("duplicate").code(),
        "conflict"
    );
    // Duplicate publisher registration conflicts on name or key.
    assert_eq!(
        registry
            .register_publisher("acme", &publisher.verifying_key())
            .expect_err("duplicate name")
            .code(),
        "conflict"
    );
    let other = signer("other", 2);
    assert_eq!(
        registry
            .register_publisher("other", &publisher.verifying_key())
            .expect_err("duplicate key")
            .code(),
        "conflict"
    );
    let _ = other;
    assert_eq!(
        registry
            .register_publisher("BadName", &[9u8; 32])
            .expect_err("bad name")
            .code(),
        "invalid_input"
    );
    assert_eq!(
        registry
            .register_publisher("zero", &[0u8; 32])
            .expect_err("zero key")
            .code(),
        "invalid_input"
    );
    assert_eq!(
        registry
            .download(&package("acme/missing"), Version::new(1, 0, 0))
            .expect_err("missing")
            .code(),
        "not_found"
    );
    assert_eq!(
        registry
            .download(&package("ghost/tool"), Version::new(1, 0, 0))
            .expect_err("ghost")
            .code(),
        "not_found"
    );
}

#[test]
fn tampered_packages_and_signatures_are_rejected() {
    let mut registry = Registry::new();
    let publisher = signer("acme", 3);
    register(&mut registry, &publisher);
    let manifest = manifest("tool", "1.0.0", vec![]);
    let signed = publisher.publish(&manifest, &files()).expect("sign");

    // Tamper with file content bytes inside the archive.
    let mut tampered_archive = signed.clone();
    let marker = b"return 42";
    let position = tampered_archive
        .archive
        .windows(marker.len())
        .position(|window| window == marker)
        .expect("marker");
    tampered_archive.archive[position] ^= 0x01;
    assert_eq!(
        registry
            .publish(&tampered_archive)
            .expect_err("tampered content")
            .code(),
        "signature_invalid"
    );

    // Tamper with the manifest version but keep it structurally valid.
    let mut tampered_manifest = signed.clone();
    let marker = b"\"1.0.0\"";
    let position = tampered_manifest
        .archive
        .windows(marker.len())
        .position(|window| window == marker)
        .expect("version marker");
    tampered_manifest.archive[position + 1] = b'9';
    assert_eq!(
        registry
            .publish(&tampered_manifest)
            .expect_err("tampered manifest")
            .code(),
        "signature_invalid"
    );

    // Tamper with the signature bytes.
    let mut tampered_signature = signed.clone();
    tampered_signature.signature[0] ^= 0xff;
    assert_eq!(
        registry
            .publish(&tampered_signature)
            .expect_err("tampered signature")
            .code(),
        "signature_invalid"
    );
    let mut short_signature = signed.clone();
    short_signature.signature.truncate(32);
    assert_eq!(
        registry
            .publish(&short_signature)
            .expect_err("short signature")
            .code(),
        "signature_invalid"
    );

    // Re-attribute the signature to a different registered publisher.
    let second = signer("evil", 4);
    register(&mut registry, &second);
    let mut reattributed = signed.clone();
    reattributed.publisher_id = second.publisher_id();
    assert_eq!(
        registry
            .publish(&reattributed)
            .expect_err("wrong publisher")
            .code(),
        "signature_invalid"
    );

    // Unknown publisher id fails closed.
    let stranger = signer("stranger", 5);
    let mut unknown = signed.clone();
    unknown.publisher_id = stranger.publisher_id();
    assert_eq!(
        registry.publish(&unknown).expect_err("unknown").code(),
        "unknown_publisher"
    );

    // None of the rejected variants were stored.
    assert_eq!(
        registry
            .download(&package("acme/tool"), Version::new(1, 0, 0))
            .expect_err("not stored")
            .code(),
        "not_found"
    );
    // The original signed package still publishes cleanly afterwards.
    assert!(registry.publish(&signed).is_ok());
}

fn raw_ustar_entry(path: &str, data: &[u8], typeflag: u8) -> Vec<u8> {
    let mut header = [0u8; 512];
    header[..path.len()].copy_from_slice(path.as_bytes());
    let write_octal = |field: &mut [u8], value: u64| {
        let width = field.len() - 1;
        let text = format!("{value:0width$o}\0");
        field.copy_from_slice(text.as_bytes());
    };
    write_octal(&mut header[100..108], 0o644);
    write_octal(&mut header[108..116], 0);
    write_octal(&mut header[116..124], 0);
    let size = format!("{:011o}\0", data.len());
    header[124..136].copy_from_slice(size.as_bytes());
    write_octal(&mut header[136..148], 0);
    header[148..156].copy_from_slice(b"        ");
    header[156] = typeflag;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u32 = header.iter().map(|b| u32::from(*b)).sum();
    header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
    let mut output = header.to_vec();
    output.extend_from_slice(data);
    let padding = (512 - (data.len() % 512)) % 512;
    output.extend(std::iter::repeat(0u8).take(padding));
    output.extend_from_slice(&[0u8; 1024]);
    output
}

#[test]
fn archive_traversal_links_and_malformed_headers_are_rejected() {
    let mut registry = Registry::new();
    let publisher = signer("acme", 6);
    register(&mut registry, &publisher);
    let manifest = manifest("tool", "1.0.0", vec![]);
    let manifest_bytes = serde_json::to_vec(&manifest).expect("manifest");

    // Build an archive manually with a traversal entry and sign the raw bytes.
    let manifest_entry = raw_ustar_entry("manifest.json", &manifest_bytes, b'0');
    let traversal_entry = raw_ustar_entry("../escape.txt", b"evil", b'0');
    let mut archive = Vec::new();
    archive.extend_from_slice(&manifest_entry[..manifest_entry.len() - 1024]);
    archive.extend_from_slice(&traversal_entry[..traversal_entry.len() - 1024]);
    archive.extend_from_slice(&[0u8; 1024]);
    assert_eq!(
        decode_archive(&archive).expect_err("traversal").code(),
        "archive_invalid_path"
    );

    // Sign arbitrary archive bytes using the same message format the publisher
    // uses, to verify the registry itself rejects the archive.
    let digest: [u8; 32] = Sha256::digest(&archive).into();
    let publisher_id = publisher.publisher_id();
    let message = format!(
        "atto-registry-release-v1\n{}\n{}\n{}\n{}",
        publisher_id.as_str(),
        manifest.name,
        manifest.version,
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[6u8; 32]);
    let signature = ed25519_dalek::Signer::sign(&signing_key, message.as_bytes())
        .to_bytes()
        .to_vec();
    let signed = SignedPackage {
        publisher_id,
        archive,
        signature,
    };
    assert_eq!(
        registry.publish(&signed).expect_err("traversal").code(),
        "archive_invalid_path"
    );

    // A symlink entry is rejected.
    let mut linked = Vec::new();
    let manifest_entry = raw_ustar_entry("manifest.json", &manifest_bytes, b'0');
    let link_entry = raw_ustar_entry("link.txt", b"", b'2');
    linked.extend_from_slice(&manifest_entry[..manifest_entry.len() - 1024]);
    linked.extend_from_slice(&link_entry[..link_entry.len() - 1024]);
    linked.extend_from_slice(&[0u8; 1024]);
    assert_eq!(
        decode_archive(&linked).expect_err("symlink").code(),
        "archive_invalid"
    );

    // A corrupted checksum is malformed.
    let mut encoded = encode_archive(&[ArchiveEntry {
        path: "manifest.json".to_owned(),
        data: manifest_bytes,
    }])
    .expect("encode");
    encoded[150] ^= 0xff;
    assert_eq!(
        decode_archive(&encoded).expect_err("checksum").code(),
        "archive_invalid"
    );

    // Path validation in the encoder rejects traversal and duplicates.
    assert_eq!(
        encode_archive(&[ArchiveEntry {
            path: "../x".to_owned(),
            data: vec![]
        }])
        .expect_err("encode traversal")
        .code(),
        "archive_invalid_path"
    );
    assert_eq!(
        encode_archive(&[
            ArchiveEntry {
                path: "a.txt".to_owned(),
                data: vec![]
            },
            ArchiveEntry {
                path: "a.txt".to_owned(),
                data: vec![]
            }
        ])
        .expect_err("duplicate")
        .code(),
        "archive_invalid_path"
    );
    assert_eq!(
        encode_archive(&[ArchiveEntry {
            path: "/abs.txt".to_owned(),
            data: vec![]
        }])
        .expect_err("absolute")
        .code(),
        "archive_invalid_path"
    );
    assert_eq!(
        encode_archive(&[ArchiveEntry {
            path: "a\\b.txt".to_owned(),
            data: vec![]
        }])
        .expect_err("backslash")
        .code(),
        "archive_invalid_path"
    );
    // Missing manifest is rejected at publish.
    let signed = publisher
        .publish(
            &manifest,
            &[ArchiveEntry {
                path: "only.txt".to_owned(),
                data: b"no manifest".to_vec(),
            }],
        )
        .expect("publish prep");
    let mut missing_manifest = signed.clone();
    let entries = decode_archive(&signed.archive).expect("decode");
    let only = encode_archive(&[entries
        .into_iter()
        .find(|e| e.path == "only.txt")
        .expect("only")])
    .expect("re-encode");
    missing_manifest.archive = only;
    assert_eq!(
        registry
            .publish(&missing_manifest)
            .expect_err("missing manifest")
            .code(),
        "manifest_invalid"
    );
}

#[test]
fn manifest_validation_rejects_unscoped_and_malformed_dependencies() {
    let mut registry = Registry::new();
    let publisher = signer("acme", 7);
    register(&mut registry, &publisher);
    let cases: Vec<(PackageManifest, &str)> = vec![
        (
            manifest("tool", "1.0.0", vec![("helper", "^1.0.0")]),
            "manifest_invalid",
        ),
        (
            manifest("tool", "1.0.0", vec![("../evil/helper", "^1.0.0")]),
            "manifest_invalid",
        ),
        (
            manifest("tool", "1.0.0", vec![("acme/helper", "not-a-req")]),
            "manifest_invalid",
        ),
        (manifest("Bad", "1.0.0", vec![]), "manifest_invalid"),
        (
            manifest(
                "tool",
                "1.0.0",
                vec![("acme/helper", "^1.0.0"), ("acme/helper", "^2.0.0")],
            ),
            "manifest_invalid",
        ),
    ];
    for (bad_manifest, expected) in cases {
        let error = publisher
            .publish(&bad_manifest, &[])
            .expect_err("invalid manifest");
        assert_eq!(error.code(), expected);
    }
    // Too many dependencies.
    let dependencies: Vec<Dependency> = (0..=atto_studio_registry::MAX_DEPENDENCIES)
        .map(|index| Dependency {
            package: format!("acme/dep-{index}"),
            requirement: "^1.0.0".to_owned(),
        })
        .collect();
    let too_many = PackageManifest::new("tool", Version::new(1, 0, 0), api(1, 0), dependencies);
    assert_eq!(
        publisher
            .publish(&too_many, &[])
            .expect_err("too many")
            .code(),
        "limit_exceeded"
    );
    // Package name parsing requires scoping.
    assert_eq!(
        PackageName::parse("tool").expect_err("unscoped").code(),
        "invalid_input"
    );
    assert_eq!(
        PackageName::parse("acme/tool/extra")
            .expect_err("extra")
            .code(),
        "invalid_input"
    );
    assert_eq!(
        PackageName::parse("Acme/tool").expect_err("case").code(),
        "invalid_input"
    );
    assert_eq!(package("acme/tool").to_string(), "acme/tool");
}

#[test]
fn version_requirements_semantics() {
    let cases: Vec<(&str, &str, bool)> = vec![
        ("*", "9.9.9", true),
        ("1.2.3", "1.2.3", true),
        ("=1.2.3", "1.2.4", false),
        (">1.2.3", "1.2.4", true),
        (">=1.2.3", "1.2.3", true),
        ("<2.0.0", "1.9.9", true),
        ("<2.0.0", "2.0.0", false),
        ("<=1.2.3", "1.2.3", true),
        ("^1.2.3", "1.9.9", true),
        ("^1.2.3", "2.0.0", false),
        ("^1.2.3", "1.2.2", false),
        ("^0.2.3", "0.2.9", true),
        ("^0.2.3", "0.3.0", false),
        ("^0.0.3", "0.0.3", true),
        ("^0.0.3", "0.0.4", false),
        ("~1.2.3", "1.2.9", true),
        ("~1.2.3", "1.3.0", false),
        ("1.*", "1.9.0", true),
        ("1.*", "2.0.0", false),
        ("1.2.*", "1.2.9", true),
        ("1.2.*", "1.3.0", false),
    ];
    for (requirement, version, expected) in cases {
        let req = VersionReq::parse(requirement).expect("requirement");
        let version = Version::parse(version).expect("version");
        assert_eq!(req.matches(version), expected, "{requirement} vs {version}");
    }
    for bad in [
        "", "1.2", "1.2.3.4", ">=1.x", "1.*.3", "^", "1.02.3", "~01.2.3",
    ] {
        assert!(VersionReq::parse(bad).is_err(), "{bad} should be rejected");
    }
    assert!(Version::parse("1.02.3").is_err());
    assert!(Version::parse("1.2.3-beta").is_err());
}

#[test]
fn dependency_confusion_is_defended_by_explicit_publisher_scope() {
    let mut registry = Registry::new();
    let acme = signer("acme", 8);
    let evil = signer("evil", 9);
    register(&mut registry, &acme);
    register(&mut registry, &evil);
    publish(
        &mut registry,
        &acme,
        &manifest("tool", "1.0.0", vec![]),
        &files(),
    );
    publish(
        &mut registry,
        &evil,
        &manifest("tool", "9.0.0", vec![]),
        &files(),
    );
    publish(
        &mut registry,
        &acme,
        &manifest("acme-only", "1.0.0", vec![("acme/tool", "^1.0.0")]),
        &[],
    );
    publish(
        &mut registry,
        &acme,
        &manifest("wants-evil", "1.0.0", vec![("evil/tool", "^9.0.0")]),
        &[],
    );

    let host = api(1, 0);
    let resolved = registry
        .resolve(&package("acme/acme-only"), host)
        .expect("resolve acme");
    let tool = resolved.find(&package("acme/tool")).expect("acme tool");
    assert_eq!(tool.publisher_id, acme.publisher_id());
    assert_eq!(tool.version, Version::new(1, 0, 0));
    assert!(!resolved
        .packages
        .iter()
        .any(|pkg| pkg.publisher_id == evil.publisher_id()));

    let resolved = registry
        .resolve(&package("acme/wants-evil"), host)
        .expect("resolve evil");
    let tool = resolved.find(&package("evil/tool")).expect("evil tool");
    assert_eq!(tool.publisher_id, evil.publisher_id());
    assert_eq!(tool.version, Version::new(9, 0, 0));

    // A dependency on a registered publisher with no matching package never
    // falls back to another publisher's same-named package.
    let stranger = signer("stranger", 10);
    register(&mut registry, &stranger);
    publish(
        &mut registry,
        &stranger,
        &manifest("app", "1.0.0", vec![("stranger/tool", "^1.0.0")]),
        &[],
    );
    assert_eq!(
        registry
            .resolve(&package("stranger/app"), host)
            .expect_err("no fallback")
            .code(),
        "not_found"
    );
    assert_eq!(
        registry
            .resolve(&package("stranger/tool"), host)
            .expect_err("unscoped absent")
            .code(),
        "not_found"
    );
}

#[test]
fn resolution_selects_highest_compatible_and_backtracks() {
    let mut registry = Registry::new();
    let publisher = signer("acme", 11);
    register(&mut registry, &publisher);
    for version in ["1.0.0", "1.2.0", "1.2.5", "1.3.0", "2.0.0"] {
        publish(
            &mut registry,
            &publisher,
            &manifest("lib", version, vec![]),
            &[],
        );
    }
    publish(
        &mut registry,
        &publisher,
        &manifest("app-caret", "1.0.0", vec![("acme/lib", "^1.0.0")]),
        &[],
    );
    publish(
        &mut registry,
        &publisher,
        &manifest("app-tilde", "1.0.0", vec![("acme/lib", "~1.2.0")]),
        &[],
    );
    publish(
        &mut registry,
        &publisher,
        &manifest("app-exact", "1.0.0", vec![("acme/lib", "=1.0.0")]),
        &[],
    );
    let host = api(1, 0);
    fn chosen(registry: &Registry, root: &str) -> Version {
        registry
            .resolve(&package(root), api(1, 0))
            .expect("resolve")
            .find(&package("acme/lib"))
            .expect("lib")
            .version
    }
    assert_eq!(chosen(&registry, "acme/app-caret"), Version::new(1, 3, 0));
    assert_eq!(chosen(&registry, "acme/app-tilde"), Version::new(1, 2, 5));
    assert_eq!(chosen(&registry, "acme/app-exact"), Version::new(1, 0, 0));

    // Combined constraints from two dependents.
    publish(
        &mut registry,
        &publisher,
        &manifest("plugin", "1.0.0", vec![("acme/lib", "=1.2.0")]),
        &[],
    );
    publish(
        &mut registry,
        &publisher,
        &manifest(
            "app-combined",
            "1.0.0",
            vec![("acme/lib", "^1.0.0"), ("acme/plugin", "^1.0.0")],
        ),
        &[],
    );
    assert_eq!(
        chosen(&registry, "acme/app-combined"),
        Version::new(1, 2, 0)
    );

    // Conflicting constraints fail closed.
    publish(
        &mut registry,
        &publisher,
        &manifest("plugin-old", "1.0.0", vec![("acme/lib", "<1.2.0")]),
        &[],
    );
    publish(
        &mut registry,
        &publisher,
        &manifest(
            "app-conflict",
            "1.0.0",
            vec![("acme/lib", ">=1.2.0"), ("acme/plugin-old", "^1.0.0")],
        ),
        &[],
    );
    assert_eq!(
        registry
            .resolve(&package("acme/app-conflict"), host)
            .expect_err("conflict")
            .code(),
        "no_matching_version"
    );

    // Backtracking: the newest bridge fails on a missing helper, so the older
    // bridge that depends on an existing helper is chosen.
    publish(
        &mut registry,
        &publisher,
        &manifest("helper", "1.0.0", vec![]),
        &[],
    );
    publish(
        &mut registry,
        &publisher,
        &manifest("bridge", "2.0.0", vec![("acme/missing", "^1.0.0")]),
        &[],
    );
    publish(
        &mut registry,
        &publisher,
        &manifest("bridge", "1.0.0", vec![("acme/helper", "^1.0.0")]),
        &[],
    );
    publish(
        &mut registry,
        &publisher,
        &manifest("app-backtrack", "1.0.0", vec![("acme/bridge", "^1.0.0")]),
        &[],
    );
    let resolved = registry
        .resolve(&package("acme/app-backtrack"), host)
        .expect("backtrack");
    assert_eq!(
        resolved
            .find(&package("acme/bridge"))
            .expect("bridge")
            .version,
        Version::new(1, 0, 0)
    );
    assert_eq!(
        resolved
            .find(&package("acme/helper"))
            .expect("helper")
            .version,
        Version::new(1, 0, 0)
    );

    // Incompatible API versions are rejected with a distinct error.
    let old_publisher = signer("legacy", 12);
    register(&mut registry, &old_publisher);
    let mut modern = manifest("modern", "1.0.0", vec![]);
    modern.api_version = api(2, 0);
    publish(&mut registry, &old_publisher, &modern, &[]);
    let error = registry
        .resolve(&package("legacy/modern"), host)
        .expect_err("api");
    assert_eq!(error.code(), "incompatible_api");
    assert!(matches!(error, RegistryError::IncompatibleApi { .. }));
    assert!(registry
        .resolve(&package("legacy/modern"), api(2, 0))
        .is_ok());
    // A package built for an older minor than the host is compatible.
    let mut older = manifest("older", "1.0.0", vec![]);
    older.api_version = api(1, 0);
    publish(&mut registry, &old_publisher, &older, &[]);
    assert!(registry
        .resolve(&package("legacy/older"), api(1, 5))
        .is_ok());
}

#[test]
fn dependency_cycles_and_depth_are_rejected() {
    let mut registry = Registry::new();
    let publisher = signer("acme", 13);
    register(&mut registry, &publisher);
    publish(
        &mut registry,
        &publisher,
        &manifest("a", "1.0.0", vec![("acme/b", "^1.0.0")]),
        &[],
    );
    publish(
        &mut registry,
        &publisher,
        &manifest("b", "1.0.0", vec![("acme/a", "^1.0.0")]),
        &[],
    );
    assert_eq!(
        registry
            .resolve(&package("acme/a"), api(1, 0))
            .expect_err("cycle")
            .code(),
        "dependency_cycle"
    );

    // A long chain beyond the depth limit fails with a bound error.
    let depth = atto_studio_registry::MAX_RESOLVE_DEPTH;
    for index in 0..=depth + 1 {
        let deps = if index == depth + 1 {
            vec![]
        } else {
            vec![(format!("acme/chain-{}", index + 1), "^1.0.0".to_owned())]
        };
        let dependency_refs: Vec<(&str, &str)> = deps
            .iter()
            .map(|(pkg, req)| (pkg.as_str(), req.as_str()))
            .collect();
        publish(
            &mut registry,
            &publisher,
            &manifest(&format!("chain-{index}"), "1.0.0", dependency_refs),
            &[],
        );
    }
    assert_eq!(
        registry
            .resolve(&package("acme/chain-0"), api(1, 0))
            .expect_err("depth")
            .code(),
        "limit_exceeded"
    );
}

#[test]
fn revoked_releases_and_publishers_are_rejected() {
    let mut registry = Registry::new();
    let publisher = signer("acme", 14);
    register(&mut registry, &publisher);
    publish(
        &mut registry,
        &publisher,
        &manifest("lib", "1.0.0", vec![]),
        &[],
    );
    publish(
        &mut registry,
        &publisher,
        &manifest("lib", "2.0.0", vec![]),
        &[],
    );
    publish(
        &mut registry,
        &publisher,
        &manifest("app", "1.0.0", vec![("acme/lib", "*")]),
        &[],
    );
    let host = api(1, 0);
    assert_eq!(
        registry
            .resolve(&package("acme/app"), host)
            .expect("resolve")
            .find(&package("acme/lib"))
            .expect("lib")
            .version,
        Version::new(2, 0, 0)
    );

    // Revoking the newest release falls back to the older one.
    registry
        .revoke_release(&package("acme/lib"), Version::new(2, 0, 0))
        .expect("revoke release");
    assert_eq!(
        registry
            .resolve(&package("acme/app"), host)
            .expect("resolve fallback")
            .find(&package("acme/lib"))
            .expect("lib")
            .version,
        Version::new(1, 0, 0)
    );
    assert_eq!(
        registry
            .download(&package("acme/lib"), Version::new(2, 0, 0))
            .expect_err("revoked")
            .code(),
        "revoked"
    );
    assert!(registry
        .download(&package("acme/lib"), Version::new(1, 0, 0))
        .is_ok());
    // Exact dependency on the revoked version also fails.
    publish(
        &mut registry,
        &publisher,
        &manifest("pinned", "1.0.0", vec![("acme/lib", "=2.0.0")]),
        &[],
    );
    assert_eq!(
        registry
            .resolve(&package("acme/pinned"), host)
            .expect_err("revoked exact")
            .code(),
        "revoked"
    );

    // Revoking the publisher blocks publish, resolve and download.
    registry.revoke_publisher("acme").expect("revoke publisher");
    assert_eq!(
        registry
            .resolve(&package("acme/app"), host)
            .expect_err("publisher revoked")
            .code(),
        "publisher_revoked"
    );
    assert_eq!(
        registry
            .download(&package("acme/lib"), Version::new(1, 0, 0))
            .expect_err("publisher revoked")
            .code(),
        "publisher_revoked"
    );
    let signed = publisher
        .publish(&manifest("newpkg", "1.0.0", vec![]), &[])
        .expect("sign");
    assert_eq!(
        registry
            .publish(&signed)
            .expect_err("publisher revoked")
            .code(),
        "publisher_revoked"
    );
    // Unknown publisher/release operations return not found.
    assert_eq!(
        registry
            .revoke_publisher("missing")
            .expect_err("not found")
            .code(),
        "not_found"
    );
    assert_eq!(
        registry
            .revoke_release(&package("acme/missing"), Version::new(1, 0, 0))
            .expect_err("not found")
            .code(),
        "not_found"
    );
}

#[test]
fn error_display_is_safe_and_codes_are_stable() {
    let errors = [
        (RegistryError::NotFound, "not_found"),
        (RegistryError::UnknownPublisher, "unknown_publisher"),
        (RegistryError::Conflict, "conflict"),
        (RegistryError::PublisherRevoked, "publisher_revoked"),
        (RegistryError::Revoked, "revoked"),
        (RegistryError::SignatureInvalid, "signature_invalid"),
        (RegistryError::DependencyCycle, "dependency_cycle"),
        (RegistryError::Integrity, "integrity"),
    ];
    for (error, expected) in errors {
        assert_eq!(error.code(), expected);
        assert!(!error.to_string().is_empty());
        assert!(!error.to_string().contains("secret"));
    }
    let req = VersionReq::parse("^1.2.3").expect("req");
    assert_eq!(req.to_string(), "^1.2.3");
    assert_eq!(VersionReq::parse("*").expect("any").to_string(), "*");
    assert_eq!(api(1, 2).to_string(), "1.2");
    assert_eq!(
        api(1, 2).to_string().parse::<ApiVersion>().expect("parse"),
        api(1, 2)
    );
    assert_eq!(Version::new(1, 2, 3).to_string(), "1.2.3");
    // Debug for signer does not expose key material.
    let signer = signer("acme", 15);
    let debug = format!("{signer:?}");
    assert!(debug.contains("acme"));
    assert!(!debug.contains("0f0f"));
}
