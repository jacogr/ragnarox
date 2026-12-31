// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A single owner polls all connections. Only pump may wait for I/O.

use super::{Key, Link, Node, Result};
use quinn::{ReadError, RecvStream, SendStream, VarInt, WriteError};
use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::runtime::{Builder, Runtime};

pub const CHUNK: usize = 16384;
const LINKS: usize = 64;
const STREAMS: usize = 256;

/// Pending consumes zero bytes. Data always describes a nonempty prefix.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Event {
    Pending,
    Connected {
        peer: Key,
        protocol: usize,
        initiator: bool,
    },
    Stream(u64),
    Data(usize),
    Fin,
    Acknowledged,
    Reset(u64),
    Stopped(u64),
    Closed,
    Error,
}

enum Slot<T> {
    Starting(Pin<Box<dyn Future<Output = Result<T>>>>),
    Live(T),
}

impl<T> Slot<T> {
    /// Retain the same operation across polls, including zero-wait polls.
    fn ready(&mut self) -> Result<Option<&mut T>> {
        // Once ready, later polls inspect the stored object directly.
        if let Self::Starting(future) = self {
            // Futures use explicit polling by the caller.
            match future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
            {
                Poll::Pending => return Ok(None),
                Poll::Ready(value) => *self = Self::Live(value?),
            }
        }
        // Conversion to Live is permanent on a successful poll.
        match self {
            Self::Live(value) => Ok(Some(value)),
            Self::Starting(_) => unreachable!(),
        }
    }
}

struct Stream {
    finished: bool,
    tx: Option<Event>,
    rx: Option<Event>,
    parent: u64,
    halves: Slot<(SendStream, RecvStream)>,
}

pub struct Driver {
    node: Rc<Node>,
    links: BTreeMap<u64, Slot<Link>>,
    streams: BTreeMap<u64, Stream>,
    next: u64,
    runtime: Runtime,
}

/// Poll a cancellation-safe operation exactly once without a retained buffer.
fn once<T>(future: impl Future<Output = T>) -> Poll<T> {
    std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop()))
}

impl Driver {
    /// Bind on the private current-thread runtime with no worker pool.
    pub fn new(bind: impl FnOnce() -> Result<Node>) -> Result<Self> {
        let runtime = Builder::new_current_thread().enable_all().build()?;
        let node = runtime.block_on(async { bind() })?;
        Ok(Self {
            node: Rc::new(node),
            links: BTreeMap::new(),
            streams: BTreeMap::new(),
            next: 0,
            runtime,
        })
    }

    /// The caller can request a kernel-assigned port at bind time.
    pub fn address(&self) -> Result<SocketAddr> {
        self.node.address()
    }

    /// One time budget per endpoint, independent of the number of handles.
    pub fn pump(&self, millis: u64) -> Result<()> {
        // Reject excessive waits instead of silently stretching a poll cycle.
        if millis > 1000 {
            return Err("wait too long".into());
        }
        self.runtime.block_on(async {
            // A yield gives background socket and timer tasks a turn without sleeping.
            if millis == 0 {
                tokio::task::yield_now().await;
            // Spend only the single budget chosen by the caller.
            } else {
                tokio::time::sleep(Duration::from_millis(millis)).await;
            }
        });
        Ok(())
    }

    /// Both namespaces use one increasing counter. Zero is reserved.
    fn allocate(&mut self) -> Option<u64> {
        self.next = self.next.checked_add(1)?;
        Some(self.next)
    }

    /// Allocate once before starting a dial or accepting one inbound connection.
    pub fn start(&mut self, dial: Option<(SocketAddr, Key, usize)>) -> Option<u64> {
        // Count pending handshakes within the limit too.
        if self.links.len() >= LINKS {
            return None;
        }
        let handle = self.allocate()?;
        let node = self.node.clone();
        let task = async move {
            // Accept and dial are both retained until completion or cancellation.
            match dial {
                Some((addr, key, protocol)) => node.dial(addr, key, protocol).await,
                None => node.accept().await,
            }
        };
        self.links.insert(handle, Slot::Starting(Box::pin(task)));
        Some(handle)
    }

    /// Return immutable peer metadata or the connection's terminal state.
    pub fn link(&mut self, handle: u64) -> Event {
        let _entered = self.runtime.enter();
        // Stale identifiers cannot access a new connection.
        let Some(slot) = self.links.get_mut(&handle) else {
            return Event::Error;
        };
        // A failed operation is removed before it could be polled again.
        match slot.ready() {
            Ok(None) => Event::Pending,
            Ok(Some(link)) if link.connection.close_reason().is_some() => Event::Closed,
            Ok(Some(link)) => Event::Connected {
                peer: link.peer(),
                protocol: link.protocol(),
                initiator: link.initiator(),
            },
            Err(_) => {
                self.links.remove(&handle);
                Event::Error
            }
        }
    }

    /// A stream request owns a single QUIC open or accept operation.
    pub fn start_stream(&mut self, parent: u64, open: bool) -> Option<u64> {
        // Bound both pending and established stream slots.
        if self.streams.len() >= STREAMS {
            return None;
        }
        // Peer authentication must have completed before any stream operation.
        let Slot::Live(link) = self.links.get(&parent)? else {
            return None;
        };
        // Do not allocate handles on a connection already known to be closed.
        if link.connection.close_reason().is_some() {
            return None;
        }
        let connection = link.connection.clone();
        let task = async move {
            // The caller chooses stream direction and protocol policy.
            if open {
                Ok(connection.open_bi().await?)
            }
            // Wait for the peer to expose a bidirectional stream.
            else {
                Ok(connection.accept_bi().await?)
            }
        };
        let handle = self.allocate()?;
        self.streams.insert(
            handle,
            Stream {
                finished: false,
                tx: None,
                rx: None,
                parent,
                halves: Slot::Starting(Box::pin(task)),
            },
        );
        Some(handle)
    }

    /// Report the full transport stream ID for application-level ordering.
    pub fn stream(&mut self, handle: u64) -> Event {
        let _entered = self.runtime.enter();
        // A closed parent removes its streams immediately.
        let Some(stream) = self.streams.get_mut(&handle) else {
            return Event::Error;
        };
        // Opening and accepting can wait independently of other streams.
        match stream.halves.ready() {
            Ok(None) => Event::Pending,
            Ok(Some((send, _))) => Event::Stream(send.id().into()),
            Err(_) => {
                self.streams.remove(&handle);
                Event::Closed
            }
        }
    }

    /// Transfer one bounded prefix. The caller retains every unconsumed byte.
    pub fn send(&mut self, handle: u64, data: &[u8]) -> Event {
        // Empty transfers have no progress semantics.
        if data.is_empty() {
            return Event::Error;
        }
        let _entered = self.runtime.enter();
        // Never initiate implicit stream opens on write.
        let Some(Stream {
            finished,
            tx,
            halves: Slot::Live((send, _)),
            ..
        }) = self.streams.get_mut(&handle)
        else {
            return Event::Error;
        };
        // Never allow writes after FIN, local reset or a terminal send event.
        if *finished || tx.is_some() {
            return Event::Error;
        }
        // Quinn write is cancellation-safe. A pending poll consumes nothing.
        let event = match once(send.write(&data[..data.len().min(CHUNK)])) {
            Poll::Pending => Event::Pending,
            Poll::Ready(Ok(0)) => Event::Error,
            Poll::Ready(Ok(n)) => Event::Data(n),
            Poll::Ready(Err(WriteError::Stopped(code))) => Event::Stopped(code.into_inner()),
            Poll::Ready(Err(WriteError::ConnectionLost(_))) => Event::Closed,
            Poll::Ready(Err(_)) => Event::Error,
        };
        // Preserve the peer's STOP code even if the driver releases the stream.
        if !matches!(event, Event::Data(_) | Event::Pending) {
            *tx = Some(event)
        }
        event
    }

    /// Only received bytes enter the caller's destination.
    pub fn receive(&mut self, handle: u64, data: &mut [u8]) -> Event {
        // A zero-size output must never be mistaken for FIN.
        if data.is_empty() {
            return Event::Error;
        }
        let _entered = self.runtime.enter();
        // Read only from a successfully polled stream.
        let Some(Stream {
            rx,
            halves: Slot::Live((_, recv)),
            ..
        }) = self.streams.get_mut(&handle)
        else {
            return Event::Error;
        };
        // Quinn can report EOF after local STOP or a consumed peer reset.
        if let Some(event) = *rx {
            return event;
        }
        let count = data.len().min(CHUNK);
        // Keep peer reset, stream EOF and connection loss distinct.
        let event = match once(recv.read(&mut data[..count])) {
            Poll::Pending => Event::Pending,
            Poll::Ready(Ok(None)) => Event::Fin,
            Poll::Ready(Ok(Some(0))) => Event::Error,
            Poll::Ready(Ok(Some(n))) => Event::Data(n),
            Poll::Ready(Err(ReadError::Reset(code))) => Event::Reset(code.into_inner()),
            Poll::Ready(Err(ReadError::ConnectionLost(_))) => Event::Closed,
            Poll::Ready(Err(_)) => Event::Error,
        };
        // Only a genuine EOF may produce a repeatable FIN.
        if !matches!(event, Event::Data(_) | Event::Pending) {
            *rx = Some(event)
        }
        event
    }

    /// Poll peer STOP even when there are no more bytes to send.
    pub fn sent(&mut self, handle: u64) -> Event {
        let _entered = self.runtime.enter();
        // Closed and pending handles have no established send side.
        let Some(Stream {
            finished,
            tx,
            halves: Slot::Live((send, _)),
            ..
        }) = self.streams.get_mut(&handle)
        else {
            return Event::Error;
        };
        // Completed, cancelled and stopped halves keep their original result.
        if let Some(event) = *tx {
            return event;
        }
        // Transport acknowledgement says nothing about application acceptance.
        let event = match once(send.stopped()) {
            Poll::Pending => Event::Pending,
            Poll::Ready(Ok(Some(code))) => Event::Stopped(code.into_inner()),
            Poll::Ready(Ok(None)) if *finished => Event::Acknowledged,
            Poll::Ready(Ok(None)) => Event::Error,
            Poll::Ready(Err(_)) => Event::Closed,
        };
        // Cache acknowledgements only after a successful local finish.
        if event != Event::Pending {
            *tx = Some(event)
        }
        event
    }

    /// Finish, reset or stop one direction without closing the other.
    pub fn end(&mut self, handle: u64, action: End) -> Result<()> {
        let _entered = self.runtime.enter();
        // Reject closed or pending handles.
        let Some(Stream {
            finished,
            tx,
            rx,
            halves: Slot::Live((send, recv)),
            ..
        }) = self.streams.get_mut(&handle)
        else {
            return Err("invalid stream".into());
        };
        // QUIC application codes must fit the transport integer.
        match action {
            End::Finish if !*finished && tx.is_none() => {
                send.finish()?;
                *finished = true;
            }
            End::Reset(code) if tx.is_none() => {
                send.reset(VarInt::from_u64(code)?)?;
                *tx = Some(Event::Error);
            }
            End::Stop(code) if rx.is_none() => {
                recv.stop(VarInt::from_u64(code)?)?;
                *rx = Some(Event::Error);
            }
            _ => return Err("closed stream direction".into()),
        }
        Ok(())
    }

    /// Release a stream or close a link and invalidate every child handle.
    pub fn close(&mut self, handle: u64) -> bool {
        let _entered = self.runtime.enter();
        // Dropping a pending request cancels it permanently.
        if let Some(slot) = self.links.remove(&handle) {
            // Established links also send an explicit transport close.
            if let Slot::Live(link) = slot {
                link.close()
            }
            self.streams.retain(|_, s| s.parent != handle);
            return true;
        }
        self.streams.remove(&handle).is_some()
    }
}

pub enum End {
    Finish,
    Reset(u64),
    Stop(u64),
}

impl Drop for Driver {
    /// Stop all I/O before dropping the endpoint and private runtime.
    fn drop(&mut self) {
        self.node.endpoint.close(0u32.into(), b"shutdown");
        self.streams.clear();
        self.links.clear();
        self.runtime.block_on(async {
            let _ =
                tokio::time::timeout(Duration::from_millis(100), self.node.endpoint.wait_idle())
                    .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{node, peer};

    /// Cancellation permanently retires a handle, including on exhaustion.
    #[test]
    fn bounded_and_monotonic() {
        let b = peer(1, 1);
        let mut driver = Driver::new(|| {
            Ok(node(
                0,
                &[b"test"],
                vec![b.clone()],
                std::slice::from_ref(&b),
            ))
        })
        .unwrap();
        assert!(driver.pump(1001).is_err());
        let first = driver.start(None).unwrap();
        assert_eq!(driver.link(first), Event::Pending);
        // Pending operations consume exactly one slot each.
        for _ in 1..LINKS {
            assert!(driver.start(None).is_some());
        }
        assert!(driver.start(None).is_none());
        assert!(driver.close(first));
        assert_eq!(driver.link(first), Event::Error);
        driver.next = u64::MAX - 1;
        assert_eq!(driver.start(None), Some(u64::MAX));
        assert!(driver.close(u64::MAX));
        assert!(driver.start(None).is_none());
    }
}
