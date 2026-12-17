//! Fetches and SHA-256-verifies the pinned upstream `core.wasm` at build time.
//!
//! `core.wasm` is not redistributed in this repository; instead it is fetched directly
//! from `1Password/onepassword-sdk-go` at the exact commit and SHA-256 recorded in
//! `UPSTREAM.toml`, or read from `ONEPASSWORD_CORE_WASM_PATH` for offline builds.
//! In both cases the verified bytes are staged into `OUT_DIR/core.wasm` via exclusive
//! temporary creation and atomic rename, so `rustc` embeds the exact byte sequence
//! whose digest was checked.

use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

const MAX_WASM_BYTES: u64 = 32 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=UPSTREAM.toml");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-env-changed=ONEPASSWORD_CORE_WASM_PATH");

    let upstream = UpstreamSpec::load(Path::new("UPSTREAM.toml"))?;
    let ureq_version = read_dep_version(Path::new("Cargo.toml"), "ureq")?;

    println!(
        "cargo:rustc-env=ONEPASSWORD_SDK_VERSION_BUILD={}",
        upstream.version_build
    );
    println!("cargo:rustc-env=ONEPASSWORD_UREQ_VERSION={ureq_version}");

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").ok_or("OUT_DIR not set by cargo")?);
    let out_wasm = out_dir.join("core.wasm");

    if let Ok(override_path) = env::var("ONEPASSWORD_CORE_WASM_PATH") {
        let path = PathBuf::from(&override_path);
        println!("cargo:rerun-if-changed={}", path.display());
        let bytes = read_bounded(&path, MAX_WASM_BYTES).map_err(|err| {
            format!(
                "failed to read ONEPASSWORD_CORE_WASM_PATH ({}): {err}",
                path.display()
            )
        })?;
        verify_sha256(
            &bytes,
            &upstream.core_wasm_sha256,
            &path.display().to_string(),
        )?;
        write_atomic_exclusive(&out_dir, &out_wasm, &bytes)?;
        return Ok(());
    }

    if let Ok(existing) = read_bounded(&out_wasm, MAX_WASM_BYTES)
        && sha256_hex(&existing) == upstream.core_wasm_sha256
    {
        return Ok(());
    }

    let url = format!(
        "https://raw.githubusercontent.com/1Password/onepassword-sdk-go/{}/internal/wasm/core.wasm",
        upstream.upstream_commit
    );
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .https_only(true)
            .timeout_global(Some(DOWNLOAD_TIMEOUT))
            .build(),
    );
    let mut response = agent.get(&url).call().map_err(|err| {
        format!(
            "failed to download core.wasm from {url} (for offline builds set ONEPASSWORD_CORE_WASM_PATH): {err}"
        )
    })?;
    let bytes = response
        .body_mut()
        .with_config()
        .limit(MAX_WASM_BYTES)
        .read_to_vec()
        .map_err(|err| format!("failed to read core.wasm body from {url}: {err}"))?;

    verify_sha256(&bytes, &upstream.core_wasm_sha256, &url)?;
    write_atomic_exclusive(&out_dir, &out_wasm, &bytes)?;
    Ok(())
}

struct UpstreamSpec {
    upstream_commit: String,
    version_build: String,
    core_wasm_sha256: String,
}

impl UpstreamSpec {
    fn load(path: &Path) -> Result<Self, Box<dyn Error>> {
        let text = fs::read_to_string(path)
            .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
        let mut upstream_commit = None;
        let mut version_build = None;
        let mut core_wasm_sha256 = None;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((key, raw_val)) = trimmed.split_once('=') {
                let value = raw_val.trim().trim_matches('"').to_owned();
                match key.trim() {
                    "upstream_commit" => upstream_commit = Some(value),
                    "version_build" => version_build = Some(value),
                    "core_wasm_sha256" => core_wasm_sha256 = Some(value),
                    _ => {}
                }
            }
        }
        let upstream_commit = upstream_commit.ok_or("UPSTREAM.toml must define upstream_commit")?;
        let version_build = version_build.ok_or("UPSTREAM.toml must define version_build")?;
        let core_wasm_sha256 =
            core_wasm_sha256.ok_or("UPSTREAM.toml must define core_wasm_sha256")?;

        if !is_lower_hex(&upstream_commit, 40) {
            return Err(format!(
                "UPSTREAM.toml upstream_commit must be 40 lowercase hex characters, got {upstream_commit:?}"
            )
            .into());
        }
        if !is_lower_hex(&core_wasm_sha256, 64) {
            return Err(format!(
                "UPSTREAM.toml core_wasm_sha256 must be 64 lowercase hex characters, got {core_wasm_sha256:?}"
            )
            .into());
        }
        if version_build.is_empty() || !version_build.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "UPSTREAM.toml version_build must be ASCII digits, got {version_build:?}"
            )
            .into());
        }

        Ok(Self {
            upstream_commit,
            version_build,
            core_wasm_sha256,
        })
    }
}

fn is_lower_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn read_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, Box<dyn Error>> {
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!(
            "{} exceeds maximum permitted size of {max_bytes} bytes",
            path.display()
        )
        .into());
    }
    Ok(bytes)
}

fn read_dep_version(cargo_toml: &Path, dep: &str) -> Result<String, Box<dyn Error>> {
    let text = fs::read_to_string(cargo_toml)
        .map_err(|err| format!("failed to read {}: {err}", cargo_toml.display()))?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((key, raw_val)) = trimmed.split_once('=')
            && key.trim() == dep
        {
            let rhs = raw_val.trim();
            if let Some(quoted) = rhs.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
                && !quoted.is_empty()
            {
                return Ok(quoted.to_owned());
            }
            if let Some(idx) = rhs.find("version") {
                let after_key = &rhs[idx + "version".len()..];
                if let Some((_, val_part)) = after_key.split_once('=')
                    && let Some(start) = val_part.find('"')
                    && let Some(end) = val_part[start + 1..].find('"')
                {
                    let version = &val_part[start + 1..start + 1 + end];
                    if !version.is_empty() {
                        return Ok(version.to_owned());
                    }
                }
            }
        }
    }
    Err(format!("Cargo.toml must declare a {dep} dependency version").into())
}

fn write_atomic_exclusive(
    out_dir: &Path,
    target: &Path,
    bytes: &[u8],
) -> Result<(), Box<dyn Error>> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());

    for attempt in 0_u32..64 {
        let tmp = out_dir.join(format!("core.wasm.tmp.{pid}.{nanos}.{attempt}"));
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(mut file) => {
                if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("failed to write {}: {err}", tmp.display()).into());
                }
                drop(file);
                if let Err(err) = fs::rename(&tmp, target) {
                    let _ = fs::remove_file(&tmp);
                    return Err(format!(
                        "failed to move {} to {}: {err}",
                        tmp.display(),
                        target.display()
                    )
                    .into());
                }
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(format!("failed to create {}: {err}", tmp.display()).into());
            }
        }
    }
    Err("failed to allocate unique temporary file in OUT_DIR".into())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn verify_sha256(bytes: &[u8], expected: &str, source: &str) -> Result<(), Box<dyn Error>> {
    let actual = sha256_hex(bytes);
    if actual != expected {
        return Err(format!(
            "core.wasm SHA-256 mismatch for {source}: expected {expected}, got {actual}"
        )
        .into());
    }
    Ok(())
}
