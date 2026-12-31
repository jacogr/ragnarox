// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Synchronous, single-owner transport boundary. No task or borrowed buffer
//! crosses a call. See ABI.md for the command and event tables.

use crate::pull::{CHUNK, Driver, End, Event};
use crate::{Key, Node, Peer, Result};
use rustls::{RootCertStore, pki_types::PrivatePkcs8KeyDer};
use std::net::Ipv6Addr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

#[repr(C)]
pub struct View<T> {
    data: *const T,
    len: u64,
}

impl<T> View<T> {
    /// Borrow a nonempty range for this call only.
    ///
    /// # Safety
    /// The caller supplies initialized, aligned elements for this extent.
    unsafe fn borrow(&self, max: usize) -> Option<&[T]> {
        // Only bounded, nonempty views are accepted by this interface.
        if self.data.is_null() || self.len == 0 || self.len > max as u64 {
            return None;
        }
        // SAFETY: all supported element counts are small and checked above.
        Some(unsafe { std::slice::from_raw_parts(self.data, self.len as usize) })
    }
}

#[repr(C)]
pub struct Identity {
    key: Key,
    certificate: View<u8>,
}

impl Identity {
    /// Copy the configured certificate after checking its DER extent.
    ///
    /// # Safety
    /// The identity and its nested byte view must stay live for the call.
    unsafe fn peer(&self) -> Result<Peer> {
        // SAFETY: configuration is immutable for the duration of bind.
        let cert = unsafe { self.certificate.borrow(4096) }.ok_or("invalid certificate size")?;
        Peer::new(self.key, cert.to_vec().into())
    }
}

#[repr(C)]
pub struct Config {
    port: u64,
    own: Identity,
    pkcs8: View<u8>,
    peers: View<Identity>,
    protocols: View<View<u8>>,
}

impl Config {
    /// Copy the complete local configuration before returning an endpoint.
    ///
    /// # Safety
    /// All nested configuration views must describe readable test data.
    unsafe fn bind(&self) -> Result<Driver> {
        let port = u16::try_from(self.port)?;
        // SAFETY: the foreign caller guarantees the nested input ranges.
        let own = unsafe { self.own.peer() }?;
        // SAFETY: no key bytes are retained through the foreign pointer.
        let der = unsafe { self.pkcs8.borrow(4096) }.ok_or("invalid test key")?;
        let key = PrivatePkcs8KeyDer::from(der.to_vec());
        let mut roots = RootCertStore::empty();
        let mut peers = Vec::new();
        // SAFETY: each peer descriptor is initialized and immutable.
        let pins = unsafe { self.peers.borrow(3072) }.ok_or("invalid peer count")?;
        // This profile uses the pinned self-signed test leaves as roots.
        for pin in pins {
            // SAFETY: the configuration owns each nested certificate.
            let peer = unsafe { pin.peer() }?;
            roots.add(peer.cert.clone())?;
            peers.push(peer);
        }
        let mut protocols = Vec::new();
        // SAFETY: the caller keeps the immutable protocol list live.
        let names = unsafe { self.protocols.borrow(2) }.ok_or("invalid protocol count")?;
        // Retain an immutable local copy in the caller's original order.
        for name in names {
            // SAFETY: the byte range belongs to the validated input list.
            protocols.push(
                unsafe { name.borrow(255) }
                    .ok_or("invalid protocol")?
                    .to_vec(),
            );
        }
        Driver::new(|| Node::bind(port, protocols, own, key.into(), peers, roots))
    }
}

#[repr(C)]
pub struct Command {
    op: u64,
    handle: u64,
    arg: u64,
    input: View<u8>,
    output: *mut u8,
    capacity: u64,
}

#[derive(Default)]
#[repr(C)]
pub struct Reply {
    status: u64,
    value: u64,
    initiator: u64,
    peer: Key,
}

impl Reply {
    /// Clear all irrelevant fields on each result.
    fn new(status: u64, value: u64) -> Self {
        Self {
            status,
            value,
            ..Self::default()
        }
    }

    /// Keep terminal statuses distinct from progress and backpressure.
    fn event(event: Event) -> Self {
        // Closed refers to a whole connection, FIN to a single stream direction.
        match event {
            Event::Error => Self::default(),
            Event::Pending => Self::new(1, 0),
            Event::Connected {
                peer,
                protocol,
                initiator,
            } => Self {
                status: 3,
                value: protocol as u64,
                initiator: initiator.into(),
                peer,
            },
            Event::Stream(id) => Self::new(4, id),
            Event::Data(n) => Self::new(5, n as u64),
            Event::Fin => Self::new(6, 0),
            Event::Reset(code) => Self::new(7, code),
            Event::Stopped(code) => Self::new(8, code),
            Event::Closed => Self::new(9, 0),
            Event::Acknowledged => Self::new(10, 0),
        }
    }
}

impl Command {
    /// Poll one operation. Only the pump command has a wait budget.
    ///
    /// # Safety
    /// Input and output must be disjoint, initialized caller buffers.
    unsafe fn run(&self, d: &mut Driver) -> Option<Reply> {
        let id = self.handle;
        let arg = self.arg;
        // The indices and event values are shared with the xllc caller.
        let value = match self.op {
            0 => d.address().ok()?.port().into(),
            1 => {
                d.pump(arg).ok()?;
                0
            }
            2 => d.start(None)?,
            3 => {
                let port = u16::try_from(id).ok()?;
                // SAFETY: dial reads exactly one peer key.
                let key = unsafe { self.input.borrow(32) }?.try_into().ok()?;
                d.start(Some((
                    (Ipv6Addr::LOCALHOST, port).into(),
                    key,
                    usize::try_from(arg).ok()?,
                )))?
            }
            4 => return Some(Reply::event(d.link(id))),
            5 | 6 => d.start_stream(id, self.op == 5)?,
            7 => return Some(Reply::event(d.stream(id))),
            8 => {
                // SAFETY: callers may offer a large prefix, only one chunk is borrowed.
                let view = View {
                    data: self.input.data,
                    len: self.input.len.min(CHUNK as u64),
                };
                return Some(Reply::event(d.send(id, unsafe { view.borrow(CHUNK) }?)));
            }
            9 => {
                // Never construct a mutable reference for a missing destination.
                if self.output.is_null() || self.capacity == 0 {
                    return None;
                }
                let n = self.capacity.min(CHUNK as u64) as usize;
                // SAFETY: the caller has exclusive initialized storage for this prefix.
                let data = unsafe { std::slice::from_raw_parts_mut(self.output, n) };
                return Some(Reply::event(d.receive(id, data)));
            }
            10 => return Some(Reply::event(d.sent(id))),
            11..=13 => {
                // Each operation affects only its specified direction.
                let action = match self.op {
                    11 => End::Finish,
                    12 => End::Reset(arg),
                    _ => End::Stop(arg),
                };
                d.end(id, action).ok()?;
                0
            }
            14 if d.close(id) => 0,
            _ => return None,
        };
        Some(Reply::new(2, value))
    }
}

pub struct Owner {
    driver: Driver,
    failed: bool,
}

/// Create one endpoint for public test fixtures.
///
/// # Safety
/// Supply a readable configuration and all nested ranges for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rx_net_bind(config: *const Config) -> *mut Owner {
    // Do not dereference a missing configuration.
    if config.is_null() {
        return ptr::null_mut();
    }
    catch_unwind(|| {
        // SAFETY: the caller supplies the complete foreign configuration.
        let driver = unsafe { (*config).bind() }.ok()?;
        Some(Box::into_raw(Box::new(Owner {
            driver,
            failed: false,
        })))
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

/// Execute one command without keeping any caller buffer.
///
/// # Safety
/// The owner must be live, exclusively borrowed on its creating thread.
/// Supply disjoint command, initialized byte ranges and writable reply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rx_net_call(
    owner: *mut Owner,
    command: *const Command,
    reply: *mut Reply,
) -> u8 {
    // A missing result cannot report progress.
    if reply.is_null() {
        return 0;
    }
    // SAFETY: the result slot is caller-owned and disjoint.
    unsafe { reply.write(Reply::default()) };
    // Refuse stale null handles before entering the runtime.
    if owner.is_null() || command.is_null() {
        return 0;
    }
    // SAFETY: only this thread owns the endpoint.
    let state = unsafe { &mut *owner };
    // After an unwind only explicit shutdown is allowed.
    if state.failed {
        return 0;
    }
    // No unwinding may cross the C boundary.
    match catch_unwind(AssertUnwindSafe(|| unsafe {
        (*command).run(&mut state.driver)
    })) {
        Ok(Some(event)) => {
            let ok = event.status != 0;
            // SAFETY: the caller guarantees exclusive result storage.
            unsafe { reply.write(event) };
            u8::from(ok)
        }
        Ok(None) => 0,
        Err(_) => {
            state.failed = true;
            0
        }
    }
}

/// Clear the caller's sole handle before releasing its resources.
///
/// # Safety
/// Pass the original owning slot on its creating thread exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rx_net_shutdown(slot: *mut *mut Owner) {
    // A cleared endpoint has no remaining work.
    if slot.is_null() {
        return;
    }
    // SAFETY: the slot belongs exclusively to this call.
    let owner = unsafe { slot.replace(ptr::null_mut()) };
    // Only the original bind result can be reclaimed.
    if !owner.is_null() {
        // SAFETY: exclusive ownership transfers back from the foreign caller.
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe { drop(Box::from_raw(owner)) }));
    }
}
