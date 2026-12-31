//! Native replacement for the shell watchdog loop in service.sh.

#[cfg(target_os = "android")]
use libc::c_char;
#[cfg(target_os = "android")]
use std::ffi::CString;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

#[cfg(target_os = "android")]
const PROP_VALUE_MAX: usize = 92;
const KSUD_PATH: &str = "/data/adb/ksud";

/// Read an Android system property into a NUL-terminated buffer, returning its bytes without NUL.
#[cfg(target_os = "android")]
fn read_property(name: &str) -> Vec<u8> {
    let Ok(c_name) = CString::new(name) else {
        return Vec::new();
    };
    let mut buf = [0u8; PROP_VALUE_MAX];
    // SAFETY: c_name is a valid NUL-terminated string and buf has room for PROP_VALUE_MAX bytes.
    let len =
        unsafe { libc::__system_property_get(c_name.as_ptr(), buf.as_mut_ptr().cast::<c_char>()) };
    if len < 0 {
        return Vec::new();
    }
    let len = (len as usize).min(PROP_VALUE_MAX);
    buf[..len].to_vec()
}

/// Host build stub: only the pure tick logic and command construction are unit-tested here.
#[cfg(not(target_os = "android"))]
fn read_property(_name: &str) -> Vec<u8> {
    Vec::new()
}

/// Pure tick decision with short-circuit property reads matching the shell `&&` chain.
fn tick<R: Fn(&str) -> Vec<u8>>(read: R) -> bool {
    let boot_completed = read("sys.boot_completed");
    if boot_completed != b"1" {
        return false;
    }
    read("persist.sys.usb.config") != b"mtp"
}

/// Invoke `/data/adb/ksud resetprop -n persist.sys.usb.config mtp` with silent stdio.
fn reset_usb_config_to_mtp() {
    let _ = Command::new(KSUD_PATH)
        .args(["resetprop", "-n", "persist.sys.usb.config", "mtp"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn main() {
    loop {
        if tick(read_property) {
            reset_usb_config_to_mtp();
        }
        thread::sleep(Duration::from_secs(30));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn tick_condition_matches_shell_script() {
        let cases: [(&[u8], &[u8], bool); 6] = [
            (b"1", b"adb", true),
            (b"1", b"", true),
            (b"1", b"mtp,adb", true),
            (b"1", b"mtp", false),
            (b"0", b"adb", false),
            (b"", b"adb", false),
        ];
        for (boot, usb, expected) in cases {
            let props: Vec<(&str, &[u8])> = vec![
                ("sys.boot_completed", boot),
                ("persist.sys.usb.config", usb),
            ];
            assert_eq!(
                tick(|name| {
                    props
                        .iter()
                        .find(|(k, _)| *k == name)
                        .map(|(_, v)| v.to_vec())
                        .unwrap_or_default()
                }),
                expected
            );
        }
    }

    #[test]
    fn tick_skips_usb_property_read_before_boot_completed() {
        let reads = RefCell::new(Vec::new());
        let reset = tick(|name| {
            reads.borrow_mut().push(name.to_string());
            b"0".to_vec()
        });
        assert!(!reset);
        assert_eq!(&*reads.borrow(), &["sys.boot_completed"]);
    }

    #[test]
    fn read_property_stub_is_safe_on_host() {
        if !cfg!(target_os = "android") {
            assert!(read_property("stealth.nonexistent.property.for.test").is_empty());
        }
    }
}
