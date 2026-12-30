// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Trial-only process-local library handles and matched timing passes.
use super::{measure, rust, OpenSsl, Output};
use std::ffi::{CStr, CString};
use std::path::Path;

type Single = unsafe extern "C" fn(*const u8, u64, *mut u8);
type Split = unsafe extern "C" fn(*const u8, u64, *const u8, u64, *const u8, u64, *mut u8);

// LLVM's +sha3 target includes both SHA3 and SHA512 instructions.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn supported() -> bool {
    let required = libc::HWCAP_SHA3 | libc::HWCAP_SHA512;
    // Query the kernel capability set for the running process.
    let bits = unsafe { libc::getauxval(libc::AT_HWCAP) };
    bits & required == required
}

// Darwin is used only for local validation of both paths.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn supported() -> bool {
    ["hw.optional.arm.FEAT_SHA3", "hw.optional.arm.FEAT_SHA512"]
        .iter()
        .all(|key| {
            std::process::Command::new("sysctl")
                .args(["-n", key])
                .output()
                .is_ok_and(|r| r.status.success() && r.stdout == b"1\n")
        })
}

// Other targets always use the portable panel.
#[cfg(not(all(target_arch = "aarch64", any(target_os = "macos", target_os = "linux"))))]
fn supported() -> bool {
    false
}

struct Library {
    single: Single,
    split: Split,
}

impl Library {
    // Keep mappings alive until this short-lived child exits.
    fn open(name: &str, level: u8) -> Self {
        let path = format!("./{name}{level}.so");
        let file = CString::new(path.as_str()).unwrap();
        // Load only this local object and verify both entries resolve inside it.
        unsafe {
            let handle = libc::dlopen(file.as_ptr(), libc::RTLD_LOCAL | libc::RTLD_NOW);
            assert!(!handle.is_null(), "cannot load {path}");
            let entry = |symbol: &CStr| {
                let ptr = libc::dlsym(handle, symbol.as_ptr());
                assert!(!ptr.is_null());
                let mut info: libc::Dl_info = std::mem::zeroed();
                assert_ne!(libc::dladdr(ptr, &mut info), 0);
                assert!(!info.dli_fname.is_null());
                let provider = CStr::from_ptr(info.dli_fname).to_str().unwrap();
                assert_eq!(
                    Path::new(provider).canonicalize().unwrap(),
                    Path::new(&path).canonicalize().unwrap()
                );
                ptr
            };
            Self {
                single: std::mem::transmute::<*mut libc::c_void, Single>(entry(c"rx_sha512")),
                split: std::mem::transmute::<*mut libc::c_void, Split>(entry(c"rx_sha512_parts")),
            }
        }
    }

    // Use one call site for all implementations of a given input shape.
    fn hash<const N: usize>(&self, input: [&[u8]; N]) -> Output {
        let mut out = [0; 64];
        // The spans remain live throughout the call and the output is disjoint.
        unsafe {
            match input.as_slice() {
                [a] => (self.single)(a.as_ptr(), a.len() as u64, out.as_mut_ptr()),
                [a, b, c] => (self.split)(
                    a.as_ptr(),
                    a.len() as u64,
                    b.as_ptr(),
                    b.len() as u64,
                    c.as_ptr(),
                    c.len() as u64,
                    out.as_mut_ptr(),
                ),
                _ => unreachable!(),
            }
        }
        out
    }
}

pub(super) struct Panel {
    libs: Vec<Library>,
    pub(super) orders: Vec<String>,
    pub(super) reverse: bool,
}

impl Panel {
    // Probe before building the optional library and recheck before every load.
    pub(super) fn load<I: Iterator<Item = String>>(mut args: I) -> (Self, I) {
        let mode = args.next().unwrap();
        let hardware = supported();
        // The probe runs without opening any trial objects.
        if mode == "probe" {
            println!("{hardware}");
            std::process::exit(0);
        }
        let mut names = vec!["current", "portable"];
        // The caller cannot select unsupported hardware through a command flag.
        if hardware {
            names.push("arm");
        }
        let reverse = mode == "reverse";
        let level = match mode.as_str() {
            "check0" => 0,
            "check3" | "forward" | "reverse" => 3,
            _ => panic!("invalid mode"),
        };
        // Reverse mapping order without changing arm indices.
        if reverse {
            names.reverse();
        }
        let mut libs: Vec<_> = names
            .iter()
            .map(|name| Library::open(name, level))
            .collect();
        // Restore canonical indices after mapping.
        if reverse {
            libs.reverse();
        }
        let mut orders = Vec::new();
        // Check invocations omit the schedule entirely.
        if !mode.starts_with("check") {
            orders = args.next().unwrap().split(',').map(String::from).collect();
            // Require every arm exactly once per round.
            for order in &orders {
                let mut ids = order.as_bytes().to_vec();
                ids.sort();
                assert_eq!(ids, (b'0'..b'0' + libs.len() as u8 + 2).collect::<Vec<_>>());
            }
        }
        (
            Self {
                libs,
                orders,
                reverse,
            },
            args,
        )
    }

    // Verify every mapping independently before any timers start.
    pub(super) fn check<const N: usize>(&self, parts: [&[u8]; N], expected: Output) {
        // Each candidate must agree with the independent hashlib answer.
        for lib in &self.libs {
            assert_eq!(lib.hash(parts), expected);
        }
    }

    // Use the ordinary timing helper and the same two unrestricted references.
    pub(super) fn run<const N: usize>(&self, parts: [&[u8]; N], calls: usize, ssl: &mut OpenSsl) {
        let size: usize = parts.iter().map(|p| p.len()).sum();
        let offset = parts[0].as_ptr() as usize % 64;
        // Repeat the first order once as an excluded warmup.
        for (round, order) in std::iter::once(&self.orders[0])
            .chain(&self.orders)
            .enumerate()
        {
            let mut times = vec![0; order.len()];
            // Keep selection outside each timed pass.
            for arm in order.bytes() {
                let i = (arm - b'0') as usize;
                times[i] = match self.libs.get(i) {
                    Some(lib) => measure(parts, calls, |input| lib.hash(input)),
                    None if i == self.libs.len() => measure(parts, calls, rust),
                    None => measure(parts, calls, |input| ssl.hash(input)),
                };
            }
            // Only completed rounds reach the output stream.
            if round > 0 {
                let values = times
                    .iter()
                    .map(u128::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                println!("{N},{size},{offset},{round},{calls},{order},{values}");
            }
        }
    }
}
