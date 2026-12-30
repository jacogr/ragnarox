// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compare complete SHA-512 digests of one or three borrowed spans.
use sha2::{Digest, Sha512};
use std::{
    ffi::{c_char, c_void, CStr},
    hint::black_box,
    io::{self, Read},
    ptr,
    time::Instant,
};

// Only the manual experiment loads separate hash libraries.
#[cfg(feature = "trial")]
#[path = "../trial/driver.rs"]
mod trial;

type Output = [u8; 64];

extern "C" {
    #[cfg(not(feature = "trial"))]
    fn rx_sha512(data: *const u8, len: u64, out: *mut u8);
    #[cfg(not(feature = "trial"))]
    fn rx_sha512_parts(
        a: *const u8,
        al: u64,
        b: *const u8,
        bl: u64,
        c: *const u8,
        cl: u64,
        out: *mut u8,
    );
    fn OpenSSL_version(kind: i32) -> *const c_char;
    fn EVP_MD_fetch(lib: *mut c_void, name: *const c_char, props: *const c_char) -> *mut c_void;
    fn EVP_MD_free(md: *mut c_void);
    fn EVP_MD_CTX_new() -> *mut c_void;
    fn EVP_MD_CTX_free(ctx: *mut c_void);
    fn EVP_DigestInit_ex2(ctx: *mut c_void, md: *const c_void, params: *const c_void) -> i32;
    fn EVP_DigestUpdate(ctx: *mut c_void, data: *const u8, len: usize) -> i32;
    fn EVP_DigestFinal_ex(ctx: *mut c_void, out: *mut u8, len: *mut u32) -> i32;
}

struct OpenSsl {
    md: *mut c_void,
    ctx: *mut c_void,
}

impl OpenSsl {
    // Fetch the normal provider once and retain only the context allocation across calls.
    fn new() -> Self {
        // Null library and properties select OpenSSL's configured defaults.
        unsafe {
            let md = EVP_MD_fetch(ptr::null_mut(), c"SHA512".as_ptr(), ptr::null());
            let ctx = EVP_MD_CTX_new();
            // Own a partial allocation before checking either result.
            let owner = Self { md, ctx };
            assert!(!owner.md.is_null() && !owner.ctx.is_null());
            owner
        }
    }

    // Reinitialize the full digest and process the same spans as the other arms.
    fn hash<const N: usize>(&mut self, parts: [&[u8]; N]) -> Output {
        let mut out = [0; 64];
        let mut len = 0;
        // The context is exclusive and all buffers outlive their synchronous calls.
        unsafe {
            assert_eq!(EVP_DigestInit_ex2(self.ctx, self.md, ptr::null()), 1);
            // Pass one update per slice without concatenation.
            for part in parts {
                assert_eq!(EVP_DigestUpdate(self.ctx, part.as_ptr(), part.len()), 1);
            }
            assert_eq!(EVP_DigestFinal_ex(self.ctx, out.as_mut_ptr(), &mut len), 1);
        }
        assert_eq!(len, 64);
        out
    }
}

impl Drop for OpenSsl {
    // Release the provider after the context using it.
    fn drop(&mut self) {
        // Both OpenSSL free functions accept null during partial initialization.
        unsafe {
            EVP_MD_CTX_free(self.ctx);
            EVP_MD_free(self.md);
        }
    }
}

// Borrow the contiguous input and an independent 64-byte destination.
#[cfg(not(feature = "trial"))]
fn single([input]: [&[u8]; 1]) -> Output {
    let mut out = [0; 64];
    // The bridge reads only this slice and fills the entire output.
    unsafe { rx_sha512(input.as_ptr(), input.len() as u64, out.as_mut_ptr()) };
    out
}

// Keep the two 32-byte prefixes separate from the final message.
#[cfg(not(feature = "trial"))]
fn split([a, b, c]: [&[u8]; 3]) -> Output {
    let mut out = [0; 64];
    // Each pointer has its own live byte length and the output is disjoint.
    unsafe {
        rx_sha512_parts(
            a.as_ptr(),
            a.len() as u64,
            b.as_ptr(),
            b.len() as u64,
            c.as_ptr(),
            c.len() as u64,
            out.as_mut_ptr(),
        )
    };
    out
}

// Use sha2's normal runtime CPU selection and a fresh hasher per digest.
fn rust<const N: usize>(parts: [&[u8]; N]) -> Output {
    let mut hash = Sha512::new();
    // Stream every slice in its original order.
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

// Keep input preparation and arm selection outside the timed interval.
fn measure<const N: usize>(
    parts: [&[u8]; N],
    calls: usize,
    mut hash: impl FnMut([&[u8]; N]) -> Output,
) -> u128 {
    let start = Instant::now();
    // Make each complete result observable with the same barrier in every arm.
    for _ in 0..calls {
        black_box(hash(black_box(parts)));
    }
    start.elapsed().as_nanos()
}

// Use a separate monomorphization for each input shape.
#[cfg(not(feature = "trial"))]
fn run<const N: usize>(
    parts: [&[u8]; N],
    calls: usize,
    native: impl Fn([&[u8]; N]) -> Output,
    ssl: &mut OpenSsl,
) {
    let size: usize = parts.iter().map(|p| p.len()).sum();
    let offset = parts[0].as_ptr() as usize % 64;
    let orders = ["012", "120", "201", "210", "102", "021"];
    // Warm up all three implementations and then cover each permutation twice.
    for (round, order) in std::iter::once("012")
        .chain(orders)
        .chain(orders.into_iter().rev())
        .enumerate()
    {
        let mut ns = [0; 3];
        // Dispatch once before each timed pass.
        for arm in order.bytes() {
            let index = (arm - b'0') as usize;
            ns[index] = match index {
                0 => measure(parts, calls, &native),
                1 => measure(parts, calls, rust),
                _ => measure(parts, calls, |p| ssl.hash(p)),
            };
        }
        // Exclude warmup from the raw series.
        if round > 0 {
            println!(
                "{N},{size},{offset},{round},{calls},{order},{},{},{}",
                ns[0], ns[1], ns[2]
            );
        }
    }
}

// The first two slices each contain exactly one 32-byte prefix.
fn spans(bytes: &[u8]) -> [&[u8]; 3] {
    [&bytes[..32], &bytes[32..64], &bytes[64..]]
}

// Check every length, shape and alignment before the first timer starts.
fn main() {
    let args = std::env::args().skip(1);
    // Consume the mode and schedule before the ordinary case inventory.
    #[cfg(feature = "trial")]
    let (panel, args) = trial::Panel::load(args);
    let mut ssl = OpenSsl::new();
    // OpenSSL owns the static version and compile flag strings.
    unsafe {
        println!("{}", CStr::from_ptr(OpenSSL_version(0)).to_str().unwrap());
        println!("{}", CStr::from_ptr(OpenSSL_version(1)).to_str().unwrap());
    }
    let mut stream = io::stdin().lock();
    let mut cases = Vec::new();
    // Each case supplies an independent expected digest followed by its bytes.
    for arg in args {
        let (size, count) = arg.split_once(':').unwrap();
        let size: usize = size.parse().unwrap();
        let calls: usize = count.parse().unwrap();
        let mut expected = [0; 64];
        let mut bytes = vec![0; size];
        stream.read_exact(&mut expected).unwrap();
        stream.read_exact(&mut bytes).unwrap();
        // Keep the input identical while changing its address modulo 64.
        for offset in 0..=1 {
            let mut storage = vec![0; size + 65];
            let start = storage.as_ptr().align_offset(64) + offset;
            storage.truncate(start + size);
            storage[start..].copy_from_slice(&bytes);
            let input = &storage[start..];
            assert_eq!(input.as_ptr() as usize % 64, offset);
            #[cfg(feature = "trial")]
            panel.check([input], expected);
            #[cfg(not(feature = "trial"))]
            assert_eq!(single([input]), expected);
            assert_eq!(rust([input]), expected);
            assert_eq!(ssl.hash([input]), expected);
            // Only sufficiently long inputs contain both prefixes.
            if size >= 64 {
                let parts = spans(input);
                #[cfg(feature = "trial")]
                panel.check(parts, expected);
                #[cfg(not(feature = "trial"))]
                assert_eq!(split(parts), expected);
                assert_eq!(rust(parts), expected);
                assert_eq!(ssl.hash(parts), expected);
            }
            cases.push((storage, start, calls));
        }
    }
    assert!(!cases.is_empty() && stream.bytes().next().is_none());
    // Checks stop here. The second release launch reverses the complete case list.
    #[cfg(feature = "trial")]
    {
        // O0 and preflight checks never enter a timed pass.
        if panel.orders.is_empty() {
            return;
        }
        // Change workload order independently of digest contents.
        if panel.reverse {
            cases.reverse();
        }
    }
    // Each shape compares the same contiguous bytes with identical alignment.
    for (storage, start, calls) in cases {
        let input = &storage[start..];
        #[cfg(feature = "trial")]
        panel.run([input], calls, &mut ssl);
        #[cfg(not(feature = "trial"))]
        run([input], calls, single, &mut ssl);
        // Keep the message tail borrowed even when empty.
        if input.len() >= 64 {
            #[cfg(feature = "trial")]
            panel.run(spans(input), calls, &mut ssl);
            #[cfg(not(feature = "trial"))]
            run(spans(input), calls, split, &mut ssl);
        }
    }
}
