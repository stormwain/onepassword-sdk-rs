//! Fetches and SHA-256-verifies the pinned upstream `core.wasm` at build time.
//!
//! `core.wasm` is not redistributed in this repository; instead it is fetched directly
//! from `1Password/onepassword-sdk-go` at the exact commit and SHA-256 recorded in
//! `UPSTREAM.toml`, or read from `ONEPASSWORD_CORE_WASM_PATH` for offline builds.

use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

const MAX_WASM_BYTES: u64 = 32 * 1024 * 1024;

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=UPSTREAM.toml");
    println!("cargo:rerun-if-env-changed=ONEPASSWORD_CORE_WASM_PATH");

    let upstream = UpstreamSpec::load(Path::new("UPSTREAM.toml"))?;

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
        println!(
            "cargo:rustc-env=ONEPASSWORD_CORE_WASM_FILE={}",
            path.display()
        );
        return Ok(());
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").ok_or("OUT_DIR not set by cargo")?);
    let cached = out_dir.join(format!("core-{}.wasm", upstream.core_wasm_sha256));

    if let Ok(existing) = fs::read(&cached)
        && sha256_hex(&existing) == upstream.core_wasm_sha256
    {
        println!(
            "cargo:rustc-env=ONEPASSWORD_CORE_WASM_FILE={}",
            cached.display()
        );
        return Ok(());
    }

    let url = format!(
        "https://raw.githubusercontent.com/1Password/onepassword-sdk-go/{}/internal/wasm/core.wasm",
        upstream.upstream_commit
    );
    let mut response = ureq::get(&url)
        .call()
        .map_err(|err| format!("failed to download core.wasm from {url}: {err}"))?;
    let bytes = response
        .body_mut()
        .with_config()
        .limit(MAX_WASM_BYTES)
        .read_to_vec()
        .map_err(|err| format!("failed to read core.wasm body from {url}: {err}"))?;

    verify_sha256(&bytes, &upstream.core_wasm_sha256, &url)?;

    let tmp = out_dir.join(format!("core-{}.wasm.tmp", upstream.core_wasm_sha256));
    fs::write(&tmp, &bytes).map_err(|err| format!("failed to write {}: {err}", tmp.display()))?;
    fs::rename(&tmp, &cached).map_err(|err| {
        format!(
            "failed to move {} to {}: {err}",
            tmp.display(),
            cached.display()
        )
    })?;
    println!(
        "cargo:rustc-env=ONEPASSWORD_CORE_WASM_FILE={}",
        cached.display()
    );
    Ok(())
}

struct UpstreamSpec {
    upstream_commit: String,
    core_wasm_sha256: String,
}

impl UpstreamSpec {
    fn load(path: &Path) -> Result<Self, Box<dyn Error>> {
        let text = fs::read_to_string(path)
            .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
        let mut upstream_commit = None;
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
                    "core_wasm_sha256" => core_wasm_sha256 = Some(value),
                    _ => {}
                }
            }
        }
        Ok(Self {
            upstream_commit: upstream_commit.ok_or("UPSTREAM.toml must define upstream_commit")?,
            core_wasm_sha256: core_wasm_sha256
                .ok_or("UPSTREAM.toml must define core_wasm_sha256")?,
        })
    }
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
