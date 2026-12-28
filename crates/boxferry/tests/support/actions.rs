//! Validation for immutable external GitHub Action references.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const FOCUSED_CALLEE: &str = ".github/workflows/shared-focused-validation.yml";
const FOCUSED_SLOTS: [&str; 3] = ["focused-plan-origin", "focused-check-origin", "focused-gate-origin"];

pub(crate) fn validate_repository_supply_chain(repository_root: &Path) -> Result<(), String> {
    let mut errors = Vec::new();
    validate_msrv_source(repository_root, &mut errors)?;
    validate_devcontainer_image(repository_root, &mut errors)?;
    validate_devcontainer_features(repository_root, &mut errors)?;
    validate_devcontainer_tooling(repository_root, &mut errors)?;
    finish(&errors)
}

fn validate_msrv_source(repository_root: &Path, errors: &mut Vec<String>) -> Result<(), String> {
    let manifest_path = repository_root.join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path)
        .map_err(|error| format!("failed to read {}: {error}", manifest_path.display()))?;
    let msrv = manifest
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("rust-version =")
                .map(|value| value.trim().trim_matches('"'))
        })
        .ok_or_else(|| format!("{} must declare rust-version", manifest_path.display()))?;

    let workflows = repository_root.join(".github/workflows");
    let mut files = Vec::new();
    collect_workflows(&workflows, &mut files)?;
    for path in files {
        let workflow =
            fs::read_to_string(&path).map_err(|error| format!("failed to read {}: {error}", path.display()))?;
        if workflow.contains(msrv) {
            errors.push(format!(
                "{} duplicates MSRV {msrv}; workflows must read Cargo metadata",
                path.display()
            ));
        }
    }

    Ok(())
}

fn validate_devcontainer_image(repository_root: &Path, errors: &mut Vec<String>) -> Result<(), String> {
    let dockerfile_path = repository_root.join(".devcontainer/Dockerfile");
    let dockerfile = fs::read_to_string(&dockerfile_path)
        .map_err(|error| format!("failed to read {}: {error}", dockerfile_path.display()))?;
    let images: Vec<_> = dockerfile
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("FROM ")
                .and_then(|line| line.split_ascii_whitespace().next())
        })
        .collect();
    let releases: Vec<_> = dockerfile
        .lines()
        .filter_map(|line| line.trim().strip_prefix("# release: "))
        .collect();

    if images.is_empty() || images.len() != releases.len() {
        errors.push(format!(
            "{} must record one exact release per FROM instruction",
            dockerfile_path.display()
        ));
        return Ok(());
    }

    for (release, image) in releases.into_iter().zip(images) {
        let digest = image.split_once("@sha256:").map(|(_image, digest)| digest);
        if !is_exact_version(release)
            || !digest.is_some_and(|digest| {
                digest.len() == 64
                    && digest
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            })
        {
            errors.push(format!(
                "{} base images must record exact releases and use 64-character lowercase sha256 digests",
                dockerfile_path.display()
            ));
        }
    }

    Ok(())
}

fn validate_devcontainer_features(repository_root: &Path, errors: &mut Vec<String>) -> Result<(), String> {
    let config_path = repository_root.join(".devcontainer/devcontainer.json");
    let config = fs::read_to_string(&config_path)
        .map_err(|error| format!("failed to read {}: {error}", config_path.display()))?;
    let mut configured_features = Vec::new();
    for line in config.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("\"ghcr.io/") {
            continue;
        }
        let reference = trimmed.split('"').nth(1).unwrap_or_default();
        let version = reference.rsplit_once(':').map(|(_name, version)| version);
        configured_features.push((reference.to_owned(), version.unwrap_or_default().to_owned()));
        if !version.is_some_and(is_exact_version) {
            errors.push(format!(
                "{} feature {reference} must use an exact version",
                config_path.display()
            ));
        }
    }

    let lock_path = repository_root.join(".devcontainer/devcontainer-lock.json");
    let lock =
        fs::read_to_string(&lock_path).map_err(|error| format!("failed to read {}: {error}", lock_path.display()))?;
    let integrities: Vec<_> = lock
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("\"integrity\": \"sha256:")
                .and_then(|value| value.strip_suffix('\"'))
        })
        .collect();

    if configured_features.is_empty() || integrities.len() != configured_features.len() {
        errors.push(format!(
            "{} must contain one integrity hash per configured feature",
            lock_path.display()
        ));
    }
    for digest in integrities {
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            errors.push(format!(
                "{} contains an invalid feature integrity hash",
                lock_path.display()
            ));
        }
    }

    for (reference, version) in configured_features {
        let Some(block) = json_object_for_key(&lock, &reference) else {
            errors.push(format!(
                "{} does not lock configured feature {reference}",
                lock_path.display()
            ));
            continue;
        };
        let feature_name = reference
            .rsplit_once(':')
            .map_or(reference.as_str(), |(name, _version)| name);
        let locked_version = json_string_field(block, "version");
        let resolved = json_string_field(block, "resolved");
        let integrity = json_string_field(block, "integrity");
        let resolved_digest = resolved
            .and_then(|value| value.strip_prefix(&format!("{feature_name}@")))
            .and_then(valid_sha256);
        let integrity_digest = integrity.and_then(valid_sha256);

        if locked_version != Some(version.as_str()) || resolved_digest.is_none() || resolved_digest != integrity_digest
        {
            errors.push(format!(
                "{} feature {reference} must lock the same exact version and matching sha256 integrity",
                lock_path.display()
            ));
        }
    }

    Ok(())
}

fn validate_devcontainer_tooling(repository_root: &Path, errors: &mut Vec<String>) -> Result<(), String> {
    let config_path = repository_root.join(".devcontainer/devcontainer.json");
    let config = fs::read_to_string(&config_path)
        .map_err(|error| format!("failed to read {}: {error}", config_path.display()))?;

    let build = json_object_for_key(&config, "build").unwrap_or_default();
    for (field, actual, expected) in [
        ("build.dockerfile", json_string_field(build, "dockerfile"), "Dockerfile"),
        ("build.context", json_string_field(build, "context"), ".."),
        ("remoteUser", json_string_field(&config, "remoteUser"), "vscode"),
        (
            "postCreateCommand",
            json_string_field(&config, "postCreateCommand"),
            "bash .devcontainer/verify-tools.sh",
        ),
    ] {
        if actual != Some(expected) {
            errors.push(format!("{} must set {field} to `{expected}`", config_path.display()));
        }
    }

    let dockerfile_path = repository_root.join(".devcontainer/Dockerfile");
    let dockerfile = fs::read_to_string(&dockerfile_path)
        .map_err(|error| format!("failed to read {}: {error}", dockerfile_path.display()))?;
    if let Err(error) = validate_selected_rust_tooling(&dockerfile) {
        errors.push(format!("{} {error}", dockerfile_path.display()));
    }
    let verifier_path = repository_root.join(".devcontainer/verify-tools.sh");
    let verifier = fs::read_to_string(&verifier_path)
        .map_err(|error| format!("failed to read {}: {error}", verifier_path.display()))?;
    for required in [
        "cargo-llvm-cov",
        "cargo-semver-checks",
        "llvm-tools-preview",
        "markdownlint-cli2",
    ] {
        if !verifier.contains(required) {
            errors.push(format!(
                "{} does not verify required tool `{required}`",
                verifier_path.display()
            ));
        }
    }

    Ok(())
}

fn json_object_for_key<'a>(document: &'a str, key: &str) -> Option<&'a str> {
    let marker = format!("\"{key}\": {{");
    let start = document.find(&marker)? + marker.len() - 1;
    let mut depth = 0_usize;

    for (offset, character) in document[start..].char_indices() {
        match character {
            '{' => depth += 1,
            '}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(&document[start..=start + offset]);
                }
            }
            _ => {}
        }
    }

    None
}

fn json_string_field<'a>(object: &'a str, field: &str) -> Option<&'a str> {
    let marker = format!("\"{field}\": \"");
    let start = object.find(&marker)? + marker.len();
    object[start..].split_once('"').map(|(value, _rest)| value)
}

fn valid_sha256(value: &str) -> Option<&str> {
    let digest = value.strip_prefix("sha256:")?;
    (digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()))
    .then_some(digest)
}

pub(crate) fn validate_action_pins(repository_root: &Path) -> Result<(), String> {
    let workflows = repository_root.join(".github/workflows");
    let mut files = Vec::new();
    collect_workflows(&workflows, &mut files)?;

    let mut errors = Vec::new();
    for path in files {
        let text = fs::read_to_string(&path).map_err(|error| format!("failed to read {}: {error}", path.display()))?;
        let focused_reference = if path == workflows.join("ci.yml")
            && (FOCUSED_SLOTS
                .iter()
                .any(|slot| text.lines().any(|line| line == format!("  {slot}:")))
                || text
                    .lines()
                    .filter_map(action_reference)
                    .any(|line| line.contains(FOCUSED_CALLEE)))
        {
            let manifest: serde_json::Value = serde_json::from_slice(
                &fs::read(repository_root.join(".github/automation.json")).map_err(|error| error.to_string())?,
            )
            .map_err(|error| error.to_string())?;
            let supplier = manifest["revision"]
                .as_str()
                .ok_or("missing shared automation supplier")?;
            if manifest["repository"] != "Strukturpiloten/boxferry" || !immutable_sha(supplier) {
                return Err("focused workflow requires an immutable canonical supplier".to_owned());
            }
            let reference = validate_focused_calls(&text, supplier)?;
            let git_object = |kind, object: &str| {
                Command::new("git")
                    .args(["--no-replace-objects", "cat-file", kind, object])
                    .current_dir(repository_root)
                    .env("GIT_OPTIONAL_LOCKS", "0")
                    .output()
                    .map_err(|error| format!("failed to read focused supplier object {object}: {error}"))
            };
            let kind = git_object("-t", supplier)?;
            let commit = git_object("commit", supplier)?;
            // The producer admission establishes trust. Here require the actual signed
            // object, rather than allowing a tag, a fabricated SHA or a worktree file.
            if !kind.status.success()
                || kind.stdout != b"commit\n"
                || !commit.status.success()
                || !String::from_utf8_lossy(&commit.stdout)
                    .split("\n\n")
                    .next()
                    .is_some_and(|headers| headers.lines().any(|line| line.starts_with("gpgsig ")))
            {
                return Err("focused workflow supplier must name an immutable signed commit".to_owned());
            }
            let callee = git_object("blob", &format!("{supplier}:{FOCUSED_CALLEE}"))?;
            let expected = fs::read(repository_root.join(FOCUSED_CALLEE)).map_err(|error| error.to_string())?;
            if !callee.status.success() || callee.stdout != expected {
                return Err("immutable supplier does not supply the exact focused callee".to_owned());
            }
            Some(reference)
        } else {
            None
        };

        for (index, line) in text.lines().enumerate() {
            let Some(reference) = action_reference(line) else {
                continue;
            };

            if reference.starts_with("./") || reference.starts_with("docker://") {
                continue;
            }

            if focused_reference.as_deref() != Some(reference)
                && !is_immutable_versioned_action(reference)
                && !is_reviewed_shared_bootstrap(reference)
            {
                errors.push(format!(
                    "{}:{} must use owner/action@<40-character SHA> # <exact release tag>",
                    path.display(),
                    index + 1
                ));
            }
        }
    }

    finish(&errors)
}

fn validate_focused_calls(workflow: &str, supplier: &str) -> Result<String, String> {
    if !immutable_sha(supplier) {
        return Err("focused workflow requires a full immutable supplier SHA".to_owned());
    }
    let expected = format!("Strukturpiloten/boxferry/{FOCUSED_CALLEE}@{supplier} # automation-v1 interface v1");
    let jobs = workflow.split_once("\njobs:\n").ok_or("missing workflow jobs")?.1;
    for (slot, operation) in FOCUSED_SLOTS.into_iter().zip(["plan", "check", "gate"]) {
        let header = format!("  {slot}:\n");
        let mut blocks = jobs
            .match_indices(&header)
            .filter(|(index, _)| *index == 0 || jobs.as_bytes()[index - 1] == b'\n');
        let (start, _) = blocks.next().ok_or_else(|| format!("missing focused call {slot}"))?;
        if blocks.next().is_some() {
            return Err(format!("duplicate focused call {slot}"));
        }
        let fields = jobs[start + header.len()..]
            .lines()
            .take_while(|line| line.is_empty() || line.starts_with("    "))
            .collect::<Vec<_>>();
        let uses = fields
            .iter()
            .filter_map(|line| line.strip_prefix("    uses: "))
            .collect::<Vec<_>>();
        let inputs = fields
            .iter()
            .filter_map(|line| line.strip_prefix("      automation_sha: "))
            .collect::<Vec<_>>();
        let binding = format!("      operation: {operation}");
        let with = format!("    with:\n{binding}\n      automation_sha: {supplier}");
        if uses != [expected.as_str()] || inputs != [supplier] || !fields.join("\n").contains(&with) {
            return Err(format!(
                "focused call {slot} must bind the canonical supplier and exact interface annotation"
            ));
        }
    }
    if jobs
        .lines()
        .filter_map(action_reference)
        .filter(|reference| reference.contains(FOCUSED_CALLEE))
        .count()
        != FOCUSED_SLOTS.len()
    {
        return Err("focused callee must appear only in the three reviewed jobs".to_owned());
    }
    Ok(expected)
}

fn immutable_sha(sha: &str) -> bool {
    sha.len() == 40
        && sha
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn collect_workflows(directory: &Path, files: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries =
        fs::read_dir(directory).map_err(|error| format!("failed to read {}: {error}", directory.display()))?;

    for entry in entries {
        let entry = entry.map_err(|error| format!("failed to inspect {}: {error}", directory.display()))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|error| format!("failed to inspect {}: {error}", path.display()))?;

        if file_type.is_dir() {
            collect_workflows(&path, files)?;
        } else if path
            .extension()
            .is_some_and(|extension| extension == "yml" || extension == "yaml")
        {
            files.push(path);
        }
    }

    Ok(())
}

fn action_reference(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    if trimmed.starts_with('#') {
        return None;
    }

    trimmed
        .strip_prefix("- uses:")
        .or_else(|| trimmed.strip_prefix("uses:"))
        .map(str::trim)
}

// Validate the active reviewed build instruction, not matching text in comments or an
// unrelated install. The same selected workspace channel must own every Cargo tool.
fn validate_selected_rust_tooling(dockerfile: &str) -> Result<(), String> {
    let mut instructions = Vec::new();
    let mut instruction = String::new();
    for line in dockerfile.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let continued = line.ends_with('\\');
        let segment = line.strip_suffix('\\').unwrap_or(line).trim_end();
        if !instruction.is_empty() {
            instruction.push(' ');
        }
        instruction.push_str(segment);
        if !continued {
            instructions.push(std::mem::take(&mut instruction));
        }
    }
    if !instruction.is_empty() {
        return Err("has an incomplete Dockerfile instruction".to_owned());
    }
    for pin in [
        "CARGO_DENY_VERSION",
        "CARGO_LLVM_COV_VERSION",
        "CARGO_SEMVER_CHECKS_VERSION",
        "ZIZMOR_VERSION",
    ] {
        let prefix = format!("ARG {pin}=");
        let versions = instructions
            .iter()
            .filter_map(|line| line.strip_prefix(&prefix))
            .collect::<Vec<_>>();
        if versions.len() != 1 || !is_exact_version(versions.first().copied().unwrap_or_default()) {
            return Err(format!("must contain one exact {pin} major.minor.patch pin"));
        }
    }
    let copied = instructions
        .iter()
        .filter(|line| line.as_str() == "COPY rust-toolchain.toml /opt/boxferry-toolchain/rust-toolchain.toml")
        .count();
    if copied != 1 {
        return Err("must copy the canonical workspace Rust toolchain exactly once".to_owned());
    }
    let rust_instructions = instructions
        .iter()
        .filter(|line| line.starts_with("RUN ") && (line.contains("rustup ") || line.contains("cargo ")))
        .collect::<Vec<_>>();
    let expected = concat!(
        r#"RUN --mount=type=cache,target=/usr/local/cargo/registry set -eux; "#,
        r#"rust_channel="$(python3 -c 'import pathlib, tomllib; print(tomllib.loads(pathlib.Path("/opt/boxferry-toolchain/rust-toolchain.toml").read_text())["toolchain"]["channel"])')"; "#,
        r#"rustup toolchain install "${rust_channel}" --profile minimal --component clippy --component rustfmt --component llvm-tools-preview; "#,
        r#"rustup default "${rust_channel}"; "#,
        r#"cargo "+${rust_channel}" install --locked --version "${CARGO_DENY_VERSION}" cargo-deny; "#,
        r#"cargo "+${rust_channel}" install --locked --version "${CARGO_LLVM_COV_VERSION}" cargo-llvm-cov; "#,
        r#"cargo "+${rust_channel}" install --locked --version "${CARGO_SEMVER_CHECKS_VERSION}" cargo-semver-checks; "#,
        r#"cargo "+${rust_channel}" install --locked --version "${ZIZMOR_VERSION}" zizmor"#,
    );
    if rust_instructions.len() != 1 || rust_instructions[0].as_str() != expected {
        return Err("must select workspace Rust with LLVM, Clippy and rustfmt before locked Cargo installs on that same channel, without other Rust install/default overrides".to_owned());
    }
    Ok(())
}

fn is_immutable_versioned_action(reference: &str) -> bool {
    let Some((action_and_sha, version)) = reference.split_once('#') else {
        return false;
    };
    let Some((action, sha)) = action_and_sha.trim().rsplit_once('@') else {
        return false;
    };

    !action.is_empty() && immutable_sha(sha) && is_exact_action_release(version.trim())
}

fn is_reviewed_shared_bootstrap(reference: &str) -> bool {
    let Some((identity, comment)) = reference.split_once('#') else {
        return false;
    };
    if !matches!(
        comment.trim(),
        "reviewed bootstrap; no automation release tag exists (ADR 0092)" | "automation-v1 interface v1"
    ) {
        return false;
    }
    let Some((path, revision)) = identity.trim().rsplit_once('@') else {
        return false;
    };
    let Some(workflow) = path.strip_prefix("Strukturpiloten/boxferry/.github/workflows/") else {
        return false;
    };
    matches!(
        workflow,
        "shared-dependency-eligibility.yml"
            | "shared-dependency-wait.yml"
            | "shared-rust-ci.yml"
            | "shared-rust-dependencies.yml"
            | "shared-rust-semver.yml"
            | "shared-release-prepare.yml"
            | "shared-release-inventory.yml"
            | "shared-release-validation.yml"
            | "shared-devcontainer-validation.yml"
            | "shared-devcontainer-updates.yml"
    ) && immutable_sha(revision)
}

fn is_exact_action_release(version: &str) -> bool {
    let version = version.strip_prefix('v').unwrap_or(version);
    let core = version.split_once('-').map_or(version, |(core, _prerelease)| core);
    let core = core.split_once('+').map_or(core, |(core, _build)| core);
    let components: Vec<_> = core.split('.').collect();

    matches!(components.len(), 2 | 3) && components.into_iter().all(is_ascii_number)
}

fn is_exact_version(version: &str) -> bool {
    let version = version.strip_prefix('v').unwrap_or(version);
    let core = version.split_once('-').map_or(version, |(core, _prerelease)| core);
    let core = core.split_once('+').map_or(core, |(core, _build)| core);
    let mut components = core.split('.');

    matches!(components.next(), Some(value) if is_ascii_number(value))
        && matches!(components.next(), Some(value) if is_ascii_number(value))
        && matches!(components.next(), Some(value) if is_ascii_number(value))
        && components.next().is_none()
}

fn is_ascii_number(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn finish(errors: &[String]) -> Result<(), String> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FOCUSED_CALLEE, is_immutable_versioned_action, is_reviewed_shared_bootstrap, validate_focused_calls,
        validate_selected_rust_tooling,
    };

    #[test]
    fn accepts_a_full_sha_with_an_exact_version() {
        assert!(is_immutable_versioned_action(
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
        ));
    }

    #[test]
    fn accepts_an_exact_two_component_action_release() {
        assert!(is_immutable_versioned_action(
            "owner/action@6b69fcf40e9b5fb17adeb57e4b6ecd020649a239 # v2.9"
        ));
    }

    #[test]
    fn rejects_a_mutable_tag() {
        assert!(!is_immutable_versioned_action("actions/checkout@v7.0.1"));
    }
    #[test]
    fn shared_bootstrap_exception_has_exact_identity_integrity_and_provenance() {
        let sha = "a".repeat(40);
        let suffix = " # reviewed bootstrap; no automation release tag exists (ADR 0092)";
        let canonical = format!("Strukturpiloten/boxferry/.github/workflows/shared-rust-ci.yml@{sha}{suffix}");
        assert!(is_reviewed_shared_bootstrap(&canonical));
        for changed in [
            canonical.replace("Strukturpiloten/boxferry", "outside/boxferry"),
            canonical.replace("shared-rust-ci.yml", "unreviewed.yml"),
            canonical.replace(&sha, "main"),
            canonical.replace(&sha, &"a".repeat(39)),
            canonical.replace(&sha, &"A".repeat(40)),
            canonical.replace(suffix, ""),
            canonical.replace(suffix, " # v0.1.0"),
            canonical.replace("no automation release tag exists", "released"),
        ] {
            assert!(!is_reviewed_shared_bootstrap(&changed), "accepted {changed}");
        }
    }
    #[test]
    fn shared_adoption_bootstrap_keeps_exact_origin_workflow_revision_and_provenance() {
        let sha = "a".repeat(40);
        for workflow in [
            "shared-rust-ci.yml",
            "shared-release-prepare.yml",
            "shared-release-inventory.yml",
            "shared-devcontainer-validation.yml",
            "shared-devcontainer-updates.yml",
        ] {
            for comment in [
                "reviewed bootstrap; no automation release tag exists (ADR 0092)",
                "automation-v1 interface v1",
            ] {
                let canonical = format!("Strukturpiloten/boxferry/.github/workflows/{workflow}@{sha} # {comment}");
                assert!(is_reviewed_shared_bootstrap(&canonical));
                for invalid in [
                    canonical.replace("Strukturpiloten/boxferry", "outside/boxferry"),
                    canonical.replace(workflow, "unreviewed.yml"),
                    canonical.replace(workflow, "shared-devcontainer-unreviewed.yml"),
                    canonical.replace(".github/workflows/", ".github/actions/"),
                    canonical.replace("Strukturpiloten/boxferry", "Strukturpiloten/boxferry-lookalike"),
                    canonical.replace(&sha, "main"),
                    canonical.replace(&sha, "v1.0.0"),
                    canonical.replace(&sha, &"a".repeat(39)),
                    canonical.replace(&sha, &"A".repeat(40)),
                    canonical.replace(comment, "arbitrary provenance"),
                    canonical.replace(&format!(" # {comment}"), ""),
                ] {
                    assert!(!is_reviewed_shared_bootstrap(&invalid), "accepted {invalid}");
                }
            }
        }
    }

    #[test]
    fn focused_calls_refuse_changed_identity_annotation_and_binding() -> Result<(), String> {
        let caller = include_str!("../../../../.github/workflows/ci.yml");
        if !caller.lines().any(|line| line == "  focused-plan-origin:") {
            // The installed graph has none of the paired-only reusable calls.
            assert!(!caller.contains(FOCUSED_CALLEE));
            return Ok(());
        }
        let manifest: serde_json::Value = serde_json::from_str(include_str!("../../../../.github/automation.json"))
            .map_err(|error| format!("invalid automation manifest in the paired fixture: {error}"))?;
        let supplier = manifest["revision"]
            .as_str()
            .ok_or("missing string automation revision in the paired fixture")?;
        let reference = validate_focused_calls(caller, supplier)
            .map_err(|error| format!("expected the reviewed focused calls in the paired fixture: {error}"))?;
        for invalid in [
            reference.replace("Strukturpiloten/boxferry", "outside/boxferry"),
            reference.replace(FOCUSED_CALLEE, ".github/workflows/shared-rust-ci.yml"),
            reference.replace(supplier, "main"),
            reference.replace(supplier, &supplier[..39]),
            reference.replace(supplier, &supplier.to_ascii_uppercase()),
            reference.replace(supplier, &"f".repeat(40)),
            reference.replace("automation-v1 interface v1", "v1.0.0"),
        ] {
            assert!(validate_focused_calls(&caller.replacen(&reference, &invalid, 1), supplier).is_err());
        }
        let input = format!("      operation: plan\n      automation_sha: {supplier}");
        let wrong_input = format!("      operation: plan\n      automation_sha: {}", "f".repeat(40));
        assert!(caller.contains(&input));
        assert!(validate_focused_calls(&caller.replacen(&input, &wrong_input, 1), supplier).is_err());
        Ok(())
    }

    #[test]
    fn selected_workspace_rust_tooling_accepts_the_reviewed_recipe() {
        let dockerfile = include_str!("../../../../.devcontainer/Dockerfile");
        assert_eq!(validate_selected_rust_tooling(dockerfile), Ok(()));
    }

    #[test]
    fn selected_workspace_rust_tooling_rejects_missing_unlocked_wrong_version_or_channel() {
        let dockerfile = include_str!("../../../../.devcontainer/Dockerfile");
        let mutations = [
            (
                "missing LLVM",
                dockerfile.replace(" --component llvm-tools-preview", ""),
            ),
            ("missing rustfmt", dockerfile.replace(" --component rustfmt", "")),
            (
                "unlocked install",
                dockerfile.replace(
                    r#"install --locked --version "${CARGO_LLVM_COV_VERSION}""#,
                    r#"install --version "${CARGO_LLVM_COV_VERSION}""#,
                ),
            ),
            (
                "wrong version source",
                dockerfile.replace(
                    r#"--version "${CARGO_LLVM_COV_VERSION}""#,
                    r#"--version "${CARGO_DENY_VERSION}""#,
                ),
            ),
            (
                "wrong literal version",
                dockerfile.replace(r#"--version "${CARGO_LLVM_COV_VERSION}""#, "--version 0.0.0"),
            ),
            (
                "wrong install channel",
                dockerfile.replace(r#"cargo "+${rust_channel}" install"#, r#"cargo "+stable" install"#),
            ),
            (
                "wrong component channel",
                dockerfile.replace(
                    r#"rustup toolchain install "${rust_channel}""#,
                    "rustup toolchain install stable",
                ),
            ),
            (
                "wrong default channel",
                dockerfile.replace(r#"rustup default "${rust_channel}""#, "rustup default stable"),
            ),
            (
                "wrong metadata selection",
                dockerfile.replace(r#"["toolchain"]["channel"]"#, r#"["toolchain"]["other"]"#),
            ),
            (
                "missing canonical COPY",
                dockerfile.replace(
                    "COPY rust-toolchain.toml /opt/boxferry-toolchain/rust-toolchain.toml",
                    "# COPY rust-toolchain.toml /opt/boxferry-toolchain/rust-toolchain.toml",
                ),
            ),
            (
                "malformed version pin",
                dockerfile.replace("ARG CARGO_LLVM_COV_VERSION=", "ARG CARGO_LLVM_COV_VERSION=latest-"),
            ),
            (
                "duplicate version authority",
                format!("{dockerfile}\nARG CARGO_LLVM_COV_VERSION=0.0.0\n"),
            ),
            (
                "later unlocked override",
                format!("{dockerfile}\nRUN cargo install cargo-llvm-cov\n"),
            ),
            (
                "later default override",
                format!("{dockerfile}\nRUN rustup default stable\n"),
            ),
        ];
        for (case, changed) in mutations {
            assert_ne!(changed, dockerfile, "ineffective control: {case}");
            assert!(validate_selected_rust_tooling(&changed).is_err(), "accepted {case}");
        }
    }
}
