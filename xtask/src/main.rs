use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const TARGET: &str = "aarch64-linux-android";

#[derive(Default)]
struct Summary {
    pass: usize,
    fail: usize,
}

impl Summary {
    fn record<T>(&mut self, name: &str, result: Result<T, String>) {
        match result {
            Ok(_) => {
                self.pass += 1;
                println!("ok: {name}");
            }
            Err(detail) => {
                self.fail += 1;
                println!("FAIL: {name}\n{}", tail_lines(&detail, 25));
            }
        }
    }
}

fn tail_lines(text: &str, max: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max);
    lines[start..].join("\n")
}

fn format_failure(cmd: &Command, out: &Output) -> String {
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.stderr.is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&String::from_utf8_lossy(&out.stderr));
    }
    format!("{cmd:?} exited with {}\n{text}", out.status)
}

fn run_command(cmd: &mut Command) -> Result<String, String> {
    match cmd.output() {
        Ok(out) if out.status.success() => Ok(String::from_utf8_lossy(&out.stdout).into_owned()),
        Ok(out) => Err(format_failure(cmd, &out)),
        Err(err) => Err(format!("failed to run {cmd:?}: {err}")),
    }
}

fn is_executable(path: &Path) -> bool {
    fs::metadata(path)
        .map(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

fn run_tool(bin: &Path, args: &[&std::ffi::OsStr]) -> Result<String, String> {
    let mut cmd = Command::new(bin);
    cmd.args(args);
    run_command(&mut cmd)
}

fn needed_libs(readelf: &Path, path: &Path) -> Result<Vec<String>, String> {
    let out = run_tool(readelf, &[std::ffi::OsStr::new("-d"), path.as_os_str()])?;
    let mut vals = Vec::new();
    for line in out.lines() {
        if line.contains("(NEEDED)") {
            let start = line
                .find('[')
                .ok_or_else(|| format!("missing '[' in NEEDED line: {line}"))?;
            let rest = &line[start + 1..];
            let end = rest
                .find(']')
                .ok_or_else(|| format!("missing ']' in NEEDED line: {line}"))?;
            vals.push(rest[..end].to_string());
        }
    }
    Ok(vals)
}

fn check_elf_contract(
    ndk_bin: &Path,
    loader: &Path,
    payload: &Path,
    watchdog: &Path,
) -> Result<(), String> {
    let readelf = ndk_bin.join("llvm-readelf");
    let nm = ndk_bin.join("llvm-nm");

    let loader_needed = needed_libs(&readelf, loader)?;
    for lib in ["liblog.so", "libdl.so", "libc.so"] {
        if !loader_needed.iter().any(|d| d == lib) {
            return Err(format!("loader missing {lib} in NEEDED: {loader_needed:?}"));
        }
    }
    for path in [loader, payload] {
        let deps = needed_libs(&readelf, path)?;
        if deps
            .iter()
            .any(|d| d.contains("c++") || d.contains("stdc++"))
        {
            return Err(format!("unexpected C++ runtime dependency: {deps:?}"));
        }
    }

    let loader_syms = run_tool(
        &nm,
        &[
            std::ffi::OsStr::new("-D"),
            std::ffi::OsStr::new("--defined-only"),
            loader.as_os_str(),
        ],
    )?;
    if !loader_syms
        .lines()
        .any(|line| line.ends_with(" zygisk_module_entry"))
    {
        return Err(format!(
            "zygisk_module_entry not found in loader symbols:\n{loader_syms}"
        ));
    }
    let payload_syms = run_tool(
        &nm,
        &[
            std::ffi::OsStr::new("-D"),
            std::ffi::OsStr::new("--defined-only"),
            payload.as_os_str(),
        ],
    )?;
    if !payload_syms
        .lines()
        .any(|line| line.ends_with(" stealth_install"))
    {
        return Err(format!(
            "stealth_install not found in payload symbols:\n{payload_syms}"
        ));
    }

    let payload_bytes =
        fs::read(payload).map_err(|e| format!("read {}: {e}", payload.display()))?;
    let loader_bytes = fs::read(loader).map_err(|e| format!("read {}: {e}", loader.display()))?;
    let head_len = payload_bytes.len().min(4096);
    let payload_head = &payload_bytes[..head_len];
    let embedded = !payload_head.is_empty()
        && loader_bytes
            .windows(payload_head.len())
            .any(|window| window == payload_head);
    if !embedded {
        return Err("payload bytes are not embedded in loader".to_string());
    }

    for path in [loader, payload, watchdog] {
        let hdr = run_tool(&readelf, &[std::ffi::OsStr::new("-h"), path.as_os_str()])?;
        if !hdr.contains("AArch64") {
            return Err(format!("{} is not AArch64:\n{hdr}", path.display()));
        }
    }
    Ok(())
}

fn cargo_cmd(root: &Path, linker: &Path, ar_tool: &Path) -> Command {
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.current_dir(root)
        .env("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER", linker)
        .env("CARGO_TARGET_AARCH64_LINUX_ANDROID_AR", ar_tool);
    cmd
}

fn run_check(root: &Path) -> Summary {
    let mut summary = Summary::default();
    let ndk = env::var_os("ANDROID_NDK_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/android-sdk/ndk-bundle"));
    let ndk_bin = ndk.join("toolchains/llvm/prebuilt/linux-x86_64/bin");
    let linker = ndk_bin.join("aarch64-linux-android34-clang");
    let ar_tool = ndk_bin.join("llvm-ar");

    summary.record(
        "cargo fmt --check",
        run_command(cargo_cmd(root, &linker, &ar_tool).args(["fmt", "--all", "--", "--check"])),
    );
    summary.record(
        "host payload build",
        run_command(cargo_cmd(root, &linker, &ar_tool).args(["build", "-p", "stealth-payload"])),
    );

    let host_payload = root.join("target/debug/libstealth_payload.so");
    summary.record(
        "host unit tests",
        run_command(
            cargo_cmd(root, &linker, &ar_tool)
                .env("PAYLOAD_SO", &host_payload)
                .args(["test", "--workspace"]),
        ),
    );
    summary.record(
        "cargo clippy -D warnings",
        run_command(
            cargo_cmd(root, &linker, &ar_tool)
                .env("PAYLOAD_SO", &host_payload)
                .args([
                    "clippy",
                    "--workspace",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ]),
        ),
    );

    if !is_executable(&linker) || !is_executable(&ar_tool) {
        summary.record(
            "NDK toolchain",
            Err::<(), _>(format!("NDK toolchain missing at {}", ndk.display())),
        );
    } else {
        summary.record(
            "android cross build payload/watchdog",
            run_command(cargo_cmd(root, &linker, &ar_tool).args([
                "build",
                "--release",
                "--target",
                TARGET,
                "-p",
                "stealth-payload",
                "-p",
                "stealth-watchdog",
            ])),
        );

        let target_release = root.join("target").join(TARGET).join("release");
        let android_payload = target_release.join("libstealth_payload.so");
        let loader_so = target_release.join("libstealth_loader.so");
        let watchdog_bin = target_release.join("stealth-watchdog");

        summary.record(
            "android cross build loader",
            run_command(
                cargo_cmd(root, &linker, &ar_tool)
                    .env("PAYLOAD_SO", &android_payload)
                    .args([
                        "build",
                        "--release",
                        "--target",
                        TARGET,
                        "-p",
                        "stealth-loader",
                    ]),
            ),
        );
        summary.record(
            "elf exports and dependencies match module contract",
            check_elf_contract(&ndk_bin, &loader_so, &android_payload, &watchdog_bin),
        );
    }

    summary
}

fn main() {
    let mut args = env::args();
    let _bin = args.next();
    if args.next().as_deref() != Some("check") || args.next().is_some() {
        eprintln!("usage: cargo xtask check");
        std::process::exit(2);
    }

    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives at workspace root")
        .to_path_buf();
    let summary = run_check(&root);
    println!(
        "# summary pass={} fail={} skip=0",
        summary.pass, summary.fail
    );
    if summary.fail > 0 {
        std::process::exit(1);
    }
}
