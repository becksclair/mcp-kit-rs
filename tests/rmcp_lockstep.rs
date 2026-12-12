use std::{
    env,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

use serde_json::Value;

const CRATE_NAME: &str = "mcp-kit";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "mcp-kit-lockstep-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("src")).expect("create temporary downstream crate");

        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn cargo_bin() -> OsString {
    env::var_os("CARGO").unwrap_or_else(|| "cargo".into())
}

fn host_triple() -> &'static str {
    static HOST: OnceLock<String> = OnceLock::new();

    HOST.get_or_init(|| {
        let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let output = Command::new(rustc)
            .arg("-vV")
            .output()
            .expect("run rustc -vV");

        assert!(
            output.status.success(),
            "rustc -vV failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        String::from_utf8_lossy(&output.stdout)
            .lines()
            .find_map(|line| line.strip_prefix("host: "))
            .map(str::trim)
            .expect("rustc -vV must report host triple")
            .to_owned()
    })
}

fn cargo_metadata(feature_args: &[&str]) -> Value {
    let mut cmd = Command::new(cargo_bin());
    cmd.current_dir(env!("CARGO_MANIFEST_DIR")).args([
        "metadata",
        "--locked",
        "--offline",
        "--format-version",
        "1",
        "--filter-platform",
        host_triple(),
        "--no-default-features",
    ]);

    let output = cmd.args(feature_args).output().expect("run cargo metadata");

    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    serde_json::from_slice(&output.stdout).expect("parse cargo metadata JSON")
}

fn root_package(metadata: &Value) -> &Value {
    metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == metadata["resolve"]["root"])
        .expect("mcp-kit package")
}

fn parse_exact_semver_pin(req: &str) -> Option<&str> {
    let version = req.strip_prefix('=')?;
    let mut parts = version.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    let patch_and_rest = parts.next()?;

    if parts.next().is_some() {
        return None;
    }

    let patch = patch_and_rest
        .split(['-', '+'])
        .next()
        .unwrap_or(patch_and_rest);
    let all_numeric = [major, minor, patch]
        .into_iter()
        .all(|segment| !segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit()));

    all_numeric.then_some(version)
}

fn check_optional_normal_pin(
    deps: &[Value],
    name: &str,
    errors: &mut Vec<String>,
) -> Option<String> {
    let Some(dep) = deps
        .iter()
        .find(|d| d["name"].as_str() == Some(name) && d["kind"].is_null())
    else {
        errors.push(format!(
            "[dependencies].{name} must be pinned in normal dependencies"
        ));
        return None;
    };

    if dep["optional"].as_bool() != Some(true) {
        errors.push(format!("[dependencies].{name} must remain optional"));
    }

    let req = dep["req"].as_str().unwrap_or_default();

    match parse_exact_semver_pin(req) {
        Some(version) => Some(version.to_owned()),
        None => {
            errors.push(format!(
                "[dependencies].{name} must be exact-pinned as `=X.Y.Z`, found `{req}`"
            ));
            None
        }
    }
}

fn resolved_normal_deps<'a>(metadata: &'a Value, pkg_id: &str) -> Option<Vec<&'a str>> {
    let node = metadata["resolve"]["nodes"]
        .as_array()?
        .iter()
        .find(|n| n["id"].as_str() == Some(pkg_id))?;

    Some(
        node["deps"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .filter(|d| {
                d["dep_kinds"]
                    .as_array()
                    .is_some_and(|kinds| kinds.iter().any(|k| k["kind"].is_null()))
            })
            .filter_map(|d| d["name"].as_str())
            .collect(),
    )
}

fn validate_rmcp_lockstep(metadata: &Value) -> Result<String, Vec<String>> {
    let mut errors = Vec::new();
    let Some(packages) = metadata["packages"].as_array() else {
        return Err(vec!["cargo metadata is missing packages array".into()]);
    };

    let Some(pkg) = packages
        .iter()
        .find(|p| p["name"].as_str() == Some(CRATE_NAME))
    else {
        return Err(vec![format!(
            "package `{CRATE_NAME}` not found in metadata"
        )]);
    };

    let pkg_id = pkg["id"].as_str().unwrap_or_default();
    let deps = pkg["dependencies"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();

    let rmcp_version = check_optional_normal_pin(deps, "rmcp", &mut errors);
    let macros_version = check_optional_normal_pin(deps, "rmcp-macros", &mut errors);

    if !deps
        .iter()
        .any(|d| d["name"] == "rmcp" && d["kind"] == "dev")
    {
        errors.push("[dev-dependencies].rmcp must be pinned".into());
    }

    if let (Some(rmcp), Some(macros)) = (rmcp_version.as_deref(), macros_version.as_deref())
        && rmcp != macros
    {
        errors.push(format!(
            "[dependencies].rmcp-macros (`={macros}`) must match rmcp (`={rmcp}`)"
        ));
    }

    if let Some(expected) = rmcp_version.as_deref() {
        let expected_req = format!("={expected}");

        for dep in deps {
            let name = dep["name"].as_str().unwrap_or_default();

            if name != "rmcp" && name != "rmcp-macros" {
                continue;
            }

            let kind = dep["kind"].as_str().unwrap_or("normal");
            let req = dep["req"].as_str().unwrap_or_default();

            if req != expected_req {
                errors.push(format!(
                    "{kind} dependency `{name}` has req `{req}`, expected `{expected_req}`"
                ));
            }
        }
    }

    match pkg["features"]["http"].as_array() {
        Some(items) => {
            for required in ["dep:rmcp", "dep:rmcp-macros"] {
                if !items.iter().any(|v| v.as_str() == Some(required)) {
                    errors.push(format!("[features].http must enable `{required}`"));
                }
            }
        }
        None => errors.push("[features].http is missing".into()),
    }

    if let Some(expected) = rmcp_version.as_deref() {
        for target_name in ["rmcp", "rmcp-macros"] {
            let resolved: Vec<&str> = packages
                .iter()
                .filter(|p| p["name"].as_str() == Some(target_name))
                .filter_map(|p| p["version"].as_str())
                .collect();

            if resolved != [expected] {
                errors.push(format!(
                    "resolved `{target_name}` packages are {resolved:?}, expected [\"{expected}\"]"
                ));
            }
        }

        match resolved_normal_deps(metadata, pkg_id) {
            Some(normal_deps) => {
                for (crate_ident, package_name) in
                    [("rmcp", "rmcp"), ("rmcp_macros", "rmcp-macros")]
                {
                    if !normal_deps.contains(&crate_ident) {
                        errors.push(format!(
                            "resolved `{CRATE_NAME}` graph is missing normal dependency `{package_name}`"
                        ));
                    }
                }
            }
            None => errors.push(format!("resolve node for `{CRATE_NAME}` not found")),
        }
    }

    if errors.is_empty() {
        Ok(rmcp_version.expect("pinned version present when no errors"))
    } else {
        Err(errors)
    }
}

fn lockfile_versions(lockfile: &str, package_name: &str) -> Vec<String> {
    let mut versions = Vec::new();
    let mut current_name: Option<&str> = None;

    for raw_line in lockfile.lines() {
        let line = raw_line.trim();

        if line == "[[package]]" {
            current_name = None;
            continue;
        }

        if let Some(name) = line
            .strip_prefix("name = \"")
            .and_then(|rest| rest.strip_suffix('"'))
        {
            current_name = Some(name);
            continue;
        }

        if current_name == Some(package_name)
            && let Some(version) = line
                .strip_prefix("version = \"")
                .and_then(|rest| rest.strip_suffix('"'))
        {
            versions.push(version.to_owned());
        }
    }

    versions
}

fn resolve_downstream_lockfile(label: &str, mcp_kit_spec: &str, rmcp_spec: Option<&str>) -> String {
    let dir = TempDir::new(label);
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let escaped_path = manifest_dir
        .to_str()
        .expect("manifest path is valid UTF-8")
        .replace('\\', "\\\\")
        .replace('"', "\\\"");

    let mut manifest = format!(
        "[package]\nname = \"downstream-{label}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nmcp-kit = {{ path = \"{escaped_path}\"{mcp_kit_spec} }}\n"
    );

    if let Some(rmcp) = rmcp_spec {
        manifest.push_str(rmcp);
        manifest.push('\n');
    }

    fs::write(dir.path().join("Cargo.toml"), manifest).expect("write downstream Cargo.toml");
    fs::write(dir.path().join("src/lib.rs"), "pub fn marker() {}\n")
        .expect("write downstream src/lib.rs");
    fs::copy(
        manifest_dir.join("Cargo.lock"),
        dir.path().join("Cargo.lock"),
    )
    .expect("seed downstream Cargo.lock");

    let mut cmd = Command::new(cargo_bin());
    cmd.current_dir(dir.path()).args(["update", "--offline"]);

    if rmcp_spec.is_some() {
        cmd.args(["-p", "rmcp", "-p", "rmcp-macros"]);
    }

    let output = cmd.output().expect("run cargo update --offline");

    assert!(
        output.status.success(),
        "cargo update --offline failed for `{label}`:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    fs::read_to_string(dir.path().join("Cargo.lock")).expect("read downstream Cargo.lock")
}

#[test]
fn manifest_and_lockfile_pin_rmcp_and_rmcp_macros_in_lockstep() {
    let pinned = validate_rmcp_lockstep(&cargo_metadata(&["--features", "http"]))
        .unwrap_or_else(|errors| panic!("rmcp lockstep violated:\n- {}", errors.join("\n- ")));

    let lockfile = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock"))
        .expect("read Cargo.lock");

    assert_eq!(lockfile_versions(&lockfile, "rmcp"), vec![pinned.clone()]);
    assert_eq!(lockfile_versions(&lockfile, "rmcp-macros"), vec![pinned]);
}

#[test]
fn feature_dependent_targets_declare_their_requirements() {
    let metadata = cargo_metadata(&[]);
    let package = root_package(&metadata);

    for target in package["targets"].as_array().unwrap() {
        let kind = &target["kind"][0];
        if kind != "example" && kind != "test" {
            continue;
        }
        if kind == "test" && target["name"] == env!("CARGO_CRATE_NAME") {
            continue;
        }

        assert!(
            target["required-features"]
                .as_array()
                .is_some_and(|features| !features.is_empty()),
            "{} needs required-features in Cargo.toml",
            target["src_path"]
        );
    }
}

// Offline metadata can only rely on packages fetched for this build.
#[cfg(all(feature = "events", feature = "widget"))]
#[test]
fn all_features_build_without_openssl() {
    let metadata = cargo_metadata(&["--all-features"]);

    assert!(
        !metadata["packages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "openssl-sys")
    );
}

#[test]
fn no_default_features_keeps_crate_dependency_free() {
    let metadata = cargo_metadata(&[]);
    let pkg_id = root_package(&metadata)["id"].as_str().unwrap();
    let normal_deps = resolved_normal_deps(&metadata, pkg_id).expect("mcp-kit resolve node");

    assert!(
        normal_deps.is_empty(),
        "--no-default-features must have no normal dependencies, found {normal_deps:?}"
    );
}

#[test]
fn downstream_consumer_resolves_rmcp_macros_in_lockstep_without_manual_pin() {
    let repo_lock = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock"))
        .expect("read Cargo.lock");
    let rmcp_versions = lockfile_versions(&repo_lock, "rmcp");

    assert_eq!(rmcp_versions.len(), 1, "expected one rmcp in Cargo.lock");

    let pinned = &rmcp_versions[0];
    let mut version_parts = pinned.split('.');
    let minor_req = format!(
        "{}.{}",
        version_parts.next().expect("major version"),
        version_parts.next().expect("minor version")
    );
    let rmcp_spec = format!(
        "rmcp = {{ version = \"{minor_req}\", default-features = false, features = [\"server\", \"macros\", \"schemars\"] }}"
    );

    let default_lock = resolve_downstream_lockfile("default", "", Some(&rmcp_spec));
    let http_only_lock = resolve_downstream_lockfile(
        "http-only",
        ", default-features = false, features = [\"http\"]",
        Some(&rmcp_spec),
    );
    let empty_lock = resolve_downstream_lockfile("empty", ", default-features = false", None);

    assert_eq!(
        lockfile_versions(&default_lock, "rmcp"),
        vec![pinned.clone()]
    );
    assert_eq!(
        lockfile_versions(&default_lock, "rmcp-macros"),
        vec![pinned.clone()]
    );
    assert_eq!(
        lockfile_versions(&http_only_lock, "rmcp"),
        vec![pinned.clone()]
    );
    assert_eq!(
        lockfile_versions(&http_only_lock, "rmcp-macros"),
        vec![pinned.clone()]
    );
    assert!(lockfile_versions(&empty_lock, "rmcp").is_empty());
    assert!(lockfile_versions(&empty_lock, "rmcp-macros").is_empty());
}
