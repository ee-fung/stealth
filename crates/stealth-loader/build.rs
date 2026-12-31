#[path = "src/sha256.rs"]
mod sha256;

use std::path::{Path, PathBuf};

fn locate_payload(manifest_dir: &Path) -> PathBuf {
    if let Ok(custom) = std::env::var("PAYLOAD_SO") {
        let path = PathBuf::from(custom);
        if path.is_file() {
            return path;
        }
        panic!("PAYLOAD_SO points to a missing file: {}", path.display());
    }

    let target = std::env::var("TARGET").unwrap_or_default();
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("crate lives in crates/<name>");
    let candidates = [
        workspace_root
            .join("target")
            .join(&target)
            .join("release/libstealth_payload.so"),
        workspace_root
            .join("target")
            .join(&target)
            .join("debug/libstealth_payload.so"),
        workspace_root.join("target/release/libstealth_payload.so"),
        workspace_root.join("target/debug/libstealth_payload.so"),
    ];
    for candidate in candidates {
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!(
        "libstealth_payload.so not found for target {target}; build stealth-payload first or set PAYLOAD_SO"
    );
}

fn main() {
    println!("cargo:rerun-if-env-changed=PAYLOAD_SO");
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let payload_path = locate_payload(&manifest_dir);
    println!("cargo:rerun-if-changed={}", payload_path.display());

    let bytes = std::fs::read(&payload_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", payload_path.display()));
    let hash = sha256::sha256_hex(&bytes);
    let tag = &hash[..8];

    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR set by cargo");
    let dest = Path::new(&out_dir).join("payload_blob.rs");
    let canonical = payload_path
        .canonicalize()
        .unwrap_or_else(|_| payload_path.clone());
    let code = format!(
        "pub const PAYLOAD_TAG: &str = \"{tag}\";\n\
         pub static PAYLOAD_SO: &[u8] = include_bytes!(\"{}\");\n",
        canonical.display()
    );
    std::fs::write(&dest, code)
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", dest.display()));
}
