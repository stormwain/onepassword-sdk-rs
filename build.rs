//! Fetches and SHA-256-verifies the pinned upstream `core.wasm` at build time.
//!
//! `core.wasm` is not redistributed in this repository; instead it is fetched directly
//! from `1Password/onepassword-sdk-go` at the exact commit and SHA-256 recorded in
//! `UPSTREAM.toml`, or read from `ONEPASSWORD_CORE_WASM_PATH` for offline builds.
//! In both cases the verified bytes are copied into `OUT_DIR/core.wasm`, so `rustc`
//! embeds the exact byte sequence whose digest was checked.

use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};

const MAX_WASM_BYTES: u64 = 32 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=UPSTREAM.toml");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-env-changed=ONEPASSWORD_CORE_WASM_PATH");

    let upstream = UpstreamSpec::load(Path::new("UPSTREAM.toml"))?;
    let extism_version = read_extism_version(Path::new("Cargo.toml"))?;

    println!(
        "cargo:rustc-env=ONEPASSWORD_SDK_VERSION_BUILD={}",
        upstream.version_build
    );
    println!("cargo:rustc-env=ONEPASSWORD_EXTISM_VERSION={extism_version}");

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").ok_or("OUT_DIR not set by cargo")?);
    let out_wasm = out_dir.join("core.wasm");

    if let Ok(override_path) = env::var("ONEPASSWORD_CORE_WASM_PATH") {
        let path = PathBuf::from(&override_path);
        println!("cargo:rerun-if-changed={}", path.display());
        let bytes = fs::read(&path).map_err(|err| {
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
        write_atomic(&out_dir, &out_wasm, &bytes)?;
        return Ok(());
    }

    if let Ok(existing) = fs::read(&out_wasm)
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
    write_atomic(&out_dir, &out_wasm, &bytes)?;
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
        Ok(Self {
            upstream_commit: upstream_commit.ok_or("UPSTREAM.toml must define upstream_commit")?,
            version_build: version_build.ok_or("UPSTREAM.toml must define version_build")?,
            core_wasm_sha256: core_wasm_sha256
                .ok_or("UPSTREAM.toml must define core_wasm_sha256")?,
        })
    }
}

fn read_extism_version(cargo_toml: &Path) -> Result<String, Box<dyn Error>> {
    let text = fs::read_to_string(cargo_toml)
        .map_err(|err| format!("failed to read {}: {err}", cargo_toml.display()))?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((key, raw_val)) = trimmed.split_once('=')
            && key.trim() == "extism"
        {
            let value = raw_val.trim().trim_matches('"');
            if !value.is_empty() {
                return Ok(value.to_owned());
            }
        }
    }
    Err("Cargo.toml must declare an extism dependency version".into())
}

fn write_atomic(out_dir: &Path, target: &Path, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let tmp = out_dir.join(format!("core.wasm.tmp.{}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|err| format!("failed to write {}: {err}", tmp.display()))?;
    fs::rename(&tmp, target).map_err(|err| {
        format!(
            "failed to move {} to {}: {err}",
            tmp.display(),
            target.display()
        )
    })?;
    Ok(())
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
