// Copyright (c) 2026, 2027 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

// One caller thread owns each endpoint, socket and QUICHE callback chain.
// Public IPv6 loopback identities only. No caller buffer survives an ABI call.
#include "clock_local.h"
#include "engine.inc"
#include <arpa/inet.h>
#include <fcntl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <stdexcept>
#include <string_view>
#include <unistd.h>

namespace {
typedef uint64_t U;
typedef unsigned char Byte;
typedef struct {
  const void *data;
  U n;
} View;
typedef struct {
  Byte key[32];
  View cert;
} Identity;
typedef struct {
  U port;
  Identity own;
  View secret, peers, protocols;
} Config;
typedef struct {
  U op, id, arg;
  View src;
  Byte *dst;
  U capacity;
} Command;
typedef struct {
  U status, value, initiator;
  Byte key[32];
} Reply;
enum {
  ERROR,
  PENDING,
  READY,
  CONNECTED,
  OPENED,
  DATA,
  FIN,
  RESET,
  STOPPED,
  CLOSED,
  ACKNOWLEDGED
};
constexpr U RequiredDial = 15;
enum { LINKS = 64, STREAMS = 256, CHUNK = 16384 };
constexpr U HandshakeNs = U{HandshakeSeconds} * 1000000000;
static_assert(sizeof(Config) == 104 && sizeof(Command) == 56 &&
              sizeof(Reply) == 56);
typedef struct {
  Byte key[32];
  char name[54];
  X509 *leaf;
} Pin;
// Require a nonempty bounded foreign slice before touching any element.
static int valid(View v, U max) { return v.data && v.n && v.n <= max; }

// Compare an identifier and reject even explicit NULL parameters.
static int ed(const X509_ALGOR *a) {
  int type;
  const ASN1_OBJECT *oid;
  X509_ALGOR_get0(&oid, &type, NULL, a);
  return OBJ_obj2nid(oid) == NID_ED25519 && type == V_ASN1_UNDEF;
}

// Derive the sole permitted DNS name from the public key in wire order.
static void derive(Pin *p) {
  static const char digits[] = "abcdefghijklmnopqrstuvwxyz234567";
  unsigned bits = 0, n = 0, j = 1;
  p->name[0] = 'e';
  // Consume little-endian groups as soon as five bits are available.
  for (unsigned i = 0; i < 32; i++) {
    bits |= (unsigned)p->key[i] << n;
    n += 8;
    // Keep the remaining bits for the next byte.
    while (n >= 5) {
      p->name[j++] = digits[bits & 31];
      bits >>= 5;
      n -= 5;
    }
  }
  p->name[j++] = digits[bits];
  p->name[j] = 0;
}

// Compare the entire original DER to the peer leaf at admission.
static int exact(X509 *leaf, const Byte *data, size_t n) {
  Byte *der = NULL;
  int size = i2d_X509(leaf, &der);
  int ok = size > 0 && (size_t)size == n && memcmp(data, der, n) == 0;
  OPENSSL_free(der);
  return ok;
}

// Require whole bytes so padding cannot hide extra key or signature bits.
static int aligned_bytes(const ASN1_BIT_STRING *bits, size_t expected) {
  return bits && (size_t)bits->length == expected && (bits->flags & 7) == 0;
}

// Validate each public self-signed fixture before opening the UDP socket.
static int pin(Pin *p, const Identity *id) {
  // Do not decode a truncated or unbounded certificate.
  if (!valid(id->cert, 4096))
    return 0;
  const Byte *pos = static_cast<const Byte *>(id->cert.data);
  p->leaf = d2i_X509(NULL, &pos, (long)id->cert.n);
  X509 *x = p->leaf;
  // Require full input consumption and an exact encoding.
  if (!x || pos != (const Byte *)id->cert.data + id->cert.n ||
      !exact(x, static_cast<const Byte *>(id->cert.data), id->cert.n))
    return 0;
  const X509_ALGOR *sigalg = NULL;
  const ASN1_BIT_STRING *sig = NULL;
  X509_get0_signature(&sig, &sigalg, x);
  X509_ALGOR *alg = NULL;
  const ASN1_BIT_STRING *spki = X509_get0_pubkey_bitstr(x);
  EVP_PKEY *pub = X509_get0_pubkey(x);
  // Match the exact raw key and both signature algorithm fields.
  if (!X509_PUBKEY_get0_param(NULL, NULL, NULL, &alg,
                              X509_get_X509_PUBKEY(x)) ||
      !ed(alg) || !ed(sigalg) || !ed(X509_get0_tbs_sigalg(x)) || !pub ||
      !spki || !aligned_bytes(spki, 32) || !aligned_bytes(sig, 64) ||
      memcmp(ASN1_STRING_get0_data(spki), id->key, 32) ||
      X509_NAME_cmp(X509_get_issuer_name(x), X509_get_subject_name(x)) != 0 ||
      X509_cmp_current_time(X509_get0_notBefore(x)) != -1 ||
      X509_cmp_current_time(X509_get0_notAfter(x)) != 1 ||
      X509_verify(x, pub) != 1)
    return 0;
  memcpy(p->key, id->key, 32);
  derive(p);
  auto *names = static_cast<GENERAL_NAMES *>(
      X509_get_ext_d2i(x, NID_subject_alt_name, NULL, NULL));
  GENERAL_NAME *san = names && sk_GENERAL_NAME_num(names) == 1
                          ? sk_GENERAL_NAME_value(names, 0)
                          : NULL;
  int ok = san && san->type == GEN_DNS &&
           ASN1_STRING_length(san->d.dNSName) == 53 &&
           !memcmp(ASN1_STRING_get0_data(san->d.dNSName), p->name, 53);
  GENERAL_NAMES_free(names);
  return ok;
}

using Bytes = std::string;
// Take ownership of a validated slice before returning to the caller.
Bytes copy(View v) { return Bytes(static_cast<const char *>(v.data), v.n); }

// Release the temporary decoded leaf even when a later pin check fails.
bool valid_identity(const Identity &id) {
  Pin p{};
  bool ok = pin(&p, &id);
  X509_free(p.leaf);
  return ok;
}
struct Node;
// Engines borrow this stable context for the lifetime of their callbacks.
struct Context {
  Node *node;
  Bytes expected;
};
// A dial owns its engine. An accept references a shared server slot.
struct Link {
  U id = 0, protocol = 0;
  U deadline = 0;
  bool dead = false, claimed = false, published = false;
  Bytes key;
  Context ctx{};
  std::unique_ptr<rq_transport> client;
  rq_peer_ref peer{};
  uint16_t port = 0;
};
// Channels retain terminal results after the engine retires the handle.
struct Channel {
  U id = 0, sid = 0;
  Link *link = nullptr;
  Handle *handle = nullptr;
  bool local = false, started = false, published = false, finished = false,
       reset = false, stopped = false, fin = false, delivered = false;
  std::optional<U> peer_reset, peer_stop;
};
// Fixed arrays keep callback targets stable until shutdown.
struct Node {
  int fd = -1;
  uint16_t port = 0;
  U next = 0;
  bool failed = false;
  Bytes cert, key;
  std::vector<Bytes> names;
  std::map<Bytes, Bytes> pins;
  Context ctx{this, {}};
  Link links[LINKS];
  Channel channels[STREAMS];
  std::unique_ptr<rq_transport> server;
  // Tear down both roles before releasing their shared descriptor.
  ~Node() {
    // Retire callbacks while channel storage and the socket are still valid.
    for (auto &l : links)
      l.client.reset();
    server.reset();
    // A failed bind may leave the node without a socket.
    if (fd >= 0)
      close(fd);
  }
};
// The wait set borrows nodes registered by this caller thread.
thread_local std::vector<Node *> nodes;
thread_local U serial, snapshot;
// Restrict local and remote addresses to IPv6 loopback.
sockaddr_in6 address(uint16_t port) {
  sockaddr_in6 addr{};
  addr.sin6_family = AF_INET6;
  addr.sin6_addr = in6addr_loopback;
  addr.sin6_port = htons(port);
  return addr;
}

// Send synchronously while QUICHE still owns the packet bytes.
int send_packet(void *user, const Byte *bytes, size_t n, uint16_t port) {
  auto &ctx = *static_cast<Context *>(user);
  auto addr = address(port);
  auto sent = sendto(ctx.node->fd, bytes, n, 0,
                     reinterpret_cast<sockaddr *>(&addr), sizeof addr);
  // Preserve socket errors so the writer can distinguish backpressure.
  if (sent < 0)
    return errno;
  ++serial;
  return size_t(sent) == n ? 0 : EIO;
}

// Check the pinned identity and the role required by this handshake.
int verify(void *user, const Byte *der, size_t n) {
  auto &ctx = *static_cast<Context *>(user);
  auto it = ctx.node->pins.find(Bytes(reinterpret_cast<const char *>(der), n));
  // A dial must reach its selected key even if other peers are trusted.
  if (it == ctx.node->pins.end() ||
      (!ctx.expected.empty() && ctx.expected != it->second))
    return 0;
  // Validate time and TLS purpose against only the exact, prevalidated
  // self-signed leaf. Never consult ambient trust roots.
  const Byte *pos = der;
  bssl::UniquePtr<X509> leaf(d2i_X509(nullptr, &pos, n));
  bssl::UniquePtr<X509_STORE> roots(X509_STORE_new());
  bssl::UniquePtr<X509_STORE_CTX> check(X509_STORE_CTX_new());
  const int purpose =
      ctx.expected.empty() ? X509_PURPOSE_SSL_CLIENT : X509_PURPOSE_SSL_SERVER;
  return leaf && pos == der + n && roots && check &&
         X509_STORE_add_cert(roots.get(), leaf.get()) == 1 &&
         X509_STORE_CTX_init(check.get(), roots.get(), leaf.get(), nullptr) ==
             1 &&
         X509_STORE_CTX_set_purpose(check.get(), purpose) == 1 &&
         X509_verify_cert(check.get()) == 1;
}

// Assign the oldest waiting reservation once, before TLS processing. A
// replacement in the same slot receives a different monotonically allocated ID.
uint64_t claim_accept(void *user) {
  auto &node = *static_cast<Context *>(user)->node;
  Link *pick = nullptr;
  const auto now = fixture_now_ns();
  // Search across slots because reuse breaks allocation order.
  for (auto &l : node.links)
    // Consider only unclaimed accepts whose waiting period is still open.
    if (l.id && !l.port && !l.dead && !l.claimed && l.deadline > now &&
        (!pick || l.id < pick->id))
      pick = &l;
  // Refuse this handshake when no caller is waiting.
  if (!pick)
    return 0;
  pick->claimed = true;
  pick->deadline = now + HandshakeNs;
  return pick->id;
}

// Resolve a handshake reservation without reviving an old slot occupant.
Link *pending_accept(void *user, U id) {
  // Look up the reservation within the callback's node.
  for (auto &l : static_cast<Context *>(user)->node->links)
    // Only a live claim awaiting its first peer generation can settle.
    if (id && l.id == id && l.claimed && !l.dead && !l.peer.generation)
      return &l;
  return nullptr;
}

// Report failed TLS admission to the caller that reserved it.
void fail_accept(void *user, U id) {
  // Ignore late failures after cancellation or successful admission.
  if (auto *l = pending_accept(user, id))
    l->dead = true;
}

// Bind authenticated peer metadata to the original accept before publication.
int admit(void *user, U id, unsigned slot, const Byte *der, size_t n,
          const Byte *alpn, size_t len) {
  auto &node = *static_cast<Context *>(user)->node;
  auto *l = pending_accept(user, id);
  // Reject a late completion even if the next pump has yet to expire it.
  if (!l || l->deadline <= fixture_now_ns())
    return 0;
  auto it = node.pins.find(Bytes(reinterpret_cast<const char *>(der), n));
  auto proto = std::find(node.names.begin(), node.names.end(),
                         Bytes(reinterpret_cast<const char *>(alpn), len));
  // Both identity and negotiated protocol must have local mappings.
  if (it == node.pins.end() || proto == node.names.end())
    return 0;
  l->key = it->second;
  l->protocol = proto - node.names.begin();
  l->peer.slot = slot;
  return 1;
}

// Translate server slot notifications into pollable link state.
void peer_event(void *user, unsigned slot, int event, const Byte *, size_t) {
  auto &node = *static_cast<Context *>(user)->node;
  // Find the accept associated with this dispatcher slot.
  for (auto &l : node.links) {
    // Exclude dialers and accepts still awaiting identity assignment.
    if (!l.id || l.port || l.dead || l.key.empty() || l.peer.slot != slot)
      continue;
    // Capture the generation before exposing the accepted peer.
    if (event == RQ_PEER_ACCEPTED)
      l.dead = !rq_peer_at(node.server.get(), slot, &l.peer);
    // A closed slot invalidates the link before the slot can be reused.
    else
      l.dead = true;
  }
}

// Attach a free channel to a link before assigning a caller ID.
Channel *reserve(Node &node, Link *link, bool local) {
  // Search the node-wide pool shared by both roles.
  for (auto &s : node.channels) {
    // An incoming stream can occupy storage before it has an ID.
    if (s.link)
      continue;
    s.link = link;
    s.local = local;
    return &s;
  }
  return nullptr;
}
// QUICHE callbacks never retain an application buffer. Copy terminal events
// before the engine reclaims its stream, including acknowledgments after FIN.
void stream_event(void *user, void *ptr, int event) {
  auto &node = *static_cast<Context *>(user)->node;
  auto *h = static_cast<Handle *>(ptr);
  // Match a newly announced stream to a pending incoming request.
  if (event == 0) {
    Link *link = nullptr;
    // Resolve the engine's handle to its owning live link.
    for (auto &l : node.links) {
      // A retired link cannot accept a delayed stream announcement.
      if (!l.id || l.dead)
        continue;
      // Shared server slots also need a generation match to rule out reuse.
      if (l.client ? l.client.get() == h->owner
                   : (h->owner == node.server.get() &&
                      l.peer.generation == h->generation &&
                      l.peer.slot == unsigned(h->peer_slot))) {
        link = &l;
        break;
      }
    }
    Channel *pick = nullptr;
    // Queue streams only for a recognized peer.
    if (link) {
      // Serve posted requests in caller order across reused slots.
      for (auto &s : node.channels)
        // Select the oldest unfilled incoming request on this link.
        if (s.link == link && !s.started && !s.local &&
            (!pick || s.id < pick->id))
          pick = &s;
      // Hold an early stream until the caller requests it.
      if (!pick)
        pick = reserve(node, link, false);
    }
    // Refuse an orphan or overflow stream while the handle is still live.
    if (!pick) {
      h->stream->ResetWithError(QuicResetStreamError::FromIetf(uint64_t{0}));
      return;
    }
    pick->sid = h->id;
    pick->started = true;
    pick->handle = h;
    ++serial;
  }
  // Snapshot the final state before QUICHE releases the handle.
  if (event == 3) {
    // Find the channel that still borrows this handle.
    for (auto &s : node.channels)
      // Skip channels already closed or reassigned by the caller.
      if (s.handle == h) {
        s.peer_reset = h->peer_reset;
        s.peer_stop = h->peer_stop;
        s.delivered = h->delivered;
        s.fin = h->fin_received;
        s.handle = nullptr;
        break;
      }
  }
}

// Offer all listener protocols or just the one selected for this dial.
std::unique_ptr<rq_transport> engine(Node &n, Context &ctx, bool server,
                                     U protocol) {
  auto names = server ? n.names : std::vector<Bytes>{n.names[protocol]};
  auto e = make_engine(server, n.port, n.cert, n.key, names, &ctx, verify,
                       send_packet, stream_event);
  // Only the dispatcher needs a peer table sized for multiple links.
  if (e && server) {
    e->peer_capacity = LINKS;
    e->peers.resize(LINKS);
    e->generations.resize(LINKS);
    e->peer_closing.resize(LINKS);
    e->admission = admit;
    e->peer = peer_event;
  }
  return e;
}
// Enforce deadlines independently of the caller's per-pump wait budget.
void expire(Node &n) {
  const auto now = fixture_now_ns();
  // Check both waiting accepts and active TLS handshakes.
  for (auto &l : n.links) {
    // Established peers follow QUICHE's own idle timeout.
    if (!l.id || l.dead || l.peer.generation || now < l.deadline)
      continue;
    l.dead = true;
    // Defer dialer teardown until the engine can safely run callbacks.
    if (l.client && l.client->client)
      l.client->client->RequestClose();
    // Only a claimed accept can have a server session to cancel.
    if (l.claimed)
      // Search the shared dispatcher for this reservation.
      for (auto *session : n.server->sessions)
        // Close only the handshake that missed its deadline.
        if (session->reservation == l.id)
          session->RequestClose();
  }
}

// Route only locally issued connection IDs to a dialer. The dispatcher
// validates all other headers, including new Initials, on the same socket.
// Drain a bounded receive batch and advance timers for both roles.
void drive(Node &n) {
  expire(n);
  // Limit socket work so a busy sender cannot starve alarms.
  for (int i = 0; i < 128; ++i) {
    Byte buf[65536];
    sockaddr_in6 src{};
    socklen_t len = sizeof src;
    auto size = recvfrom(n.fd, buf, sizeof buf, 0,
                         reinterpret_cast<sockaddr *>(&src), &len);
    // Separate normal nonblocking conditions from fatal receive errors.
    if (size < 0) {
      // An empty receive queue ends this batch.
      if (errno == EWOULDBLOCK || errno == EAGAIN)
        break;
      // Retry an interrupted receive within the same budget.
      if (errno == EINTR)
        continue;
      throw std::runtime_error("recvfrom");
    }
    ++serial;
    // Require room for a short header and a local routing ID.
    if (size < 9 || src.sin6_family != AF_INET6 ||
        !IN6_IS_ADDR_LOOPBACK(&src.sin6_addr))
      continue;
    auto port = ntohs(src.sin6_port);
    auto *e = n.server.get();
    size_t offset = (buf[0] & 128) ? 6 : 1;
    // Check the destination ID length before reading a long header.
    if (offset == 1 || (size >= 14 && buf[5] == 8)) {
      // Narrow the routing search to dialers on this socket.
      for (auto &l : n.links) {
        // Only an active client for the sender's port can own the packet.
        if (l.dead || l.port != port || !l.client || !l.client->client)
          continue;
        auto &cid = l.client->client->connection()->client_connection_id();
        // Override dispatcher routing only on an exact client ID match.
        if (cid.length() == 8 && !memcmp(cid.data(), buf + offset, 8)) {
          e = l.client.get();
          break;
        }
      }
    }
    rq_packet_in(e, buf, size, port);
  }
  expire(n);
  n.server->Process();
  // Give dialers a turn even when no packets arrived.
  for (auto &l : n.links)
    // Accepted links already ran through the shared dispatcher.
    if (l.client) {
      auto &e = *l.client;
      e.Process();
      // Surface a failed dial on the next link poll.
      if (e.status < 0)
        l.dead = true;
      // Confirm the requested protocol before publishing a new generation.
      else if (e.status == 1 && !l.peer.generation) {
        l.dead = !rq_peer_at(&e, 0, &l.peer) ||
                 e.client->protocol != n.names[l.protocol];
      }
    }
}

// Convert the shortest engine delay to an absolute wake deadline.
U expiry(Node &n) {
  auto delay = n.server->alarms->Next();
  auto deadline = UINT64_MAX;
  // Include outstanding reservations even before they have a session.
  for (auto &l : n.links) {
    // Unused and closed slots contribute no deadlines.
    if (!l.id || l.dead)
      continue;
    // Bound waiting by the current accept or handshake deadline.
    if (!l.peer.generation)
      deadline = std::min(deadline, l.deadline);
    // Each outgoing connection owns a separate alarm queue.
    if (l.client)
      delay = std::min(delay, l.client->alarms->Next());
  }
  return std::min(deadline,
                  fixture_now_ns() + 1000 * std::max<int64_t>(0, delay));
}

// Wait once for socket activity or the earliest deadline in the set.
void pause_io(Node **list, size_t count, U ms) {
  std::vector<pollfd> reads;
  U end = fixture_now_ns() + ms * 1000000;
  // A single ready endpoint should wake the entire caller sweep.
  for (size_t i = 0; i < count; i++) {
    reads.push_back({list[i]->fd, POLLIN, 0});
    end = std::min(end, expiry(*list[i]));
  }
  U now = fixture_now_ns();
  // Skip overdue waits and round positive delays up to milliseconds.
  if (end > now)
    poll(reads.data(), count, (end - now + 999999) / 1000000);
}

// Cancel a link before returning its channel and link slots to the pool.
void drop(Node &n, Link &l) {
  auto *e = l.client ? l.client.get() : n.server.get();
  // Target an established peer by its generation.
  if (l.peer.generation)
    rq_close_peer(e, &l.peer);
  // Cancel a dial before authentication has published a peer.
  else if (l.client && e->client)
    e->client->RequestClose();
  // A pending server handshake is addressed by reservation.
  else if (l.claimed)
    // Locate the session in the shared listener.
    for (auto *s : e->sessions)
      // Leave all other accepts running.
      if (s->reservation == l.id)
        s->RequestClose();
  e->Process();
  // Invalidate child channels before releasing their parent engine.
  for (auto &s : n.channels)
    // Preserve channels belonging to other links.
    if (s.link == &l)
      s = {};
  l.client.reset();
  l = {};
}

// Fill the common reply fields and record progress for the wait hooks.
Byte result(Reply &r, U status, U value = 0) {
  r.status = status;
  r.value = value;
  // A pending poll alone should still permit an idle wait.
  if (status != PENDING)
    ++serial;
  return status != ERROR;
}

// Reserve an accept or start a dial using the same node ID sequence.
Byte start(Node &n, const Command &c, Reply &r) {
  // Never wrap a caller ID into the reserved zero value.
  if (n.next == UINT64_MAX)
    return 0;
  // Locate storage before creating an engine with a borrowed context.
  for (auto &l : n.links) {
    // Preserve outstanding reservations through publication and close.
    if (l.id)
      continue;
    // Only dialers supply a destination and start TLS immediately.
    if (c.op == 3 || c.op == RequiredDial) {
      // Validate port, protocol index and fixed-width peer key before use.
      if (!c.id || c.id > 65535 || c.arg >= n.names.size() ||
          !valid(c.src, 32) || c.src.n != 32)
        return 0;
      // RequiredDial is explicit. Never extend a builder or local evidence connection.
      if (c.op == RequiredDial) {
        constexpr std::string_view prefix = "jamnp-s/1/";
        const auto &name = n.names[c.arg];
        // Require the standard profile and exactly eight lowercase genesis nibbles.
        if (c.arg || !name.starts_with(prefix) || name.size() != prefix.size() + 8 ||
            name.find_first_not_of("0123456789abcdef", prefix.size()) != Bytes::npos)
          return 0;
      }
      auto key = copy(c.src);
      // Require the requested key to appear in the configured pin set.
      if (std::none_of(n.pins.begin(), n.pins.end(),
                       [&](auto &p) { return p.second == key; }))
        return 0;
      l.port = c.id;
      l.protocol = c.arg;
      l.key = key;
      l.ctx = {&n, key};
      l.client = engine(n, l.ctx, false, c.arg);
      // Set the policy before TLS starts. Each outgoing engine owns one dial.
      if (l.client)
        l.client->required_client = c.op == RequiredDial;
      // Roll back the provisional slot if the dial cannot start.
      if (!l.client || !rq_connect(l.client.get(), l.port)) {
        l = {};
        return 0;
      }
    }
    l.id = ++n.next;
    l.deadline = fixture_now_ns() + HandshakeNs;
    return result(r, READY, l.id);
  }
  return 0;
}

// Poll or close a link and reserve its child stream operations.
Byte connection(Node &n, Link &l, const Command &c, Reply &r) {
  // Explicit close also cancels a pending accept or dial.
  if (c.op == 14) {
    drop(n, l);
    return result(r, READY);
  }
  // Publish peer metadata only after the handshake settles.
  if (c.op == 4) {
    expire(n);
    // Report a terminal link even if it never reached publication.
    if (l.dead) {
      // Reclaim failed reservations that never became caller-owned peers.
      if (!l.published)
        drop(n, l);
      return result(r, CLOSED);
    }
    // Wait for admission to install a generation.
    if (!l.peer.generation)
      return result(r, PENDING);
    l.published = true;
    memcpy(r.key, l.key.data(), 32);
    r.initiator = l.port != 0;
    return result(r, CONNECTED, l.protocol);
  }
  // Only live published links can allocate new stream requests.
  if (l.dead || !l.published || (c.op != 5 && c.op != 6) ||
      n.next == UINT64_MAX)
    return 0;
  Channel *pick = nullptr;
  // Match an incoming request against streams already queued by QUICHE.
  if (c.op == 6) {
    // Search across early arrivals on this node.
    for (auto &s : n.channels)
      // Prefer the lowest unclaimed stream ID on this link.
      if (s.link == &l && !s.id && !s.local && s.started &&
          (!pick || s.sid < pick->sid))
        pick = &s;
  }
  // Reserve space for a future arrival or outgoing open.
  if (!pick)
    pick = reserve(n, &l, c.op == 5);
  // Reject pool exhaustion before spending a caller ID.
  if (!pick)
    return 0;
  pick->id = ++n.next;
  return result(r, READY, pick->id);
}

// Drive one stream operation using live or retained terminal state.
Byte channel(Node &n, Channel &s, const Command &c, Reply &r) {
  auto *h = s.handle;
  auto *stream = h ? h->stream : nullptr;
  // Release the caller's slot even for a pending open.
  if (c.op == 14) {
    // Cancel outstanding directions while QUICHE still owns the stream.
    if (stream) {
      auto zero = QuicResetStreamError::FromIetf(uint64_t{0});
      // Reset only a send direction that remains active.
      if (!s.finished && !s.reset && !h->peer_stop)
        stream->ResetWriteSide(zero);
      // Recheck attachment because resetting can detach the stream.
      if (h->stream && !s.fin && !s.stopped && !h->peer_reset)
        h->stream->SendStopSending(zero);
    }
    s = {};
    return result(r, READY);
  }
  // Propagate parent closure to all remaining stream operations.
  if (s.link->dead) {
    // Reclaim a failed open when the caller observes its result.
    if (!s.published && c.op == 7)
      s = {};
    return result(r, CLOSED);
  }
  // Poll readiness before permitting any data operation.
  if (c.op == 7) {
    // Defer consuming outgoing credit until the caller polls.
    if (!s.started && s.local) {
      auto &l = *s.link;
      auto *session = Peer(l.client ? l.client.get() : n.server.get(), &l.peer);
      // Discard a request whose peer generation has disappeared.
      if (!session) {
        s = {};
        return result(r, CLOSED);
      }
      // Bind the new handle only once QUICHE grants stream credit.
      if (auto *opened = session->TryOpen()) {
        s.handle = opened;
        s.sid = opened->id;
        s.started = true;
      }
    }
    // Wait for credit or a matching incoming announcement.
    if (!s.started)
      return result(r, PENDING);
    s.published = true;
    return result(r, OPENED, s.sid);
  }
  // Require the caller to observe the stream ID first.
  if (!s.published)
    return 0;
  auto stopped = h ? h->peer_stop : s.peer_stop;
  auto reset = h ? h->peer_reset : s.peer_reset;
  // Sending and delivery polling observe the same peer stop code.
  if (c.op == 8 || c.op == 10) {
    // Local reset cancels any remaining delivery expectation.
    if (s.reset)
      return 0;
    // Preserve the peer's application code across repeated polls.
    if (stopped)
      return result(r, STOPPED, *stopped);
    // Acknowledge only after QUICHE confirms delivery through FIN.
    if (c.op == 10)
      return result(r, s.finished && (h ? h->delivered : s.delivered)
                           ? ACKNOWLEDGED
                           : PENDING);
    // Require live writable storage and a nonempty source slice.
    if (!c.src.n || !c.src.data || s.finished || !stream)
      return 0;
    auto count = rq_stream_write(h, static_cast<const Byte *>(c.src.data),
                                 std::min<U>(CHUNK, c.src.n));
    // Retry backpressure without advancing the caller's offset.
    if (count == -2)
      return result(r, PENDING);
    return count > 0 && result(r, DATA, count);
  }
  // Pull a bounded chunk into caller-owned storage.
  if (c.op == 9) {
    // Reject reads after local stop or without a writable destination.
    if (s.stopped || !c.capacity || !c.dst)
      return 0;
    // A peer reset remains observable after handle retirement.
    if (reset)
      return result(r, RESET, *reset);
    // Repeated end-of-stream polls need no live sequencer.
    if (s.fin)
      return result(r, FIN);
    // A detached handle cannot supply additional data.
    if (!h)
      return 0;
    auto count = rq_stream_read(h, c.dst, std::min<U>(CHUNK, c.capacity));
    // Distinguish temporary lack of data from end of stream.
    if (count == -2)
      return result(r, PENDING);
    // Retain EOF before notifying QUICHE, which may detach the stream.
    if (!count) {
      s.fin = true;
      // Complete FIN processing only once on a live stream.
      if (h->stream && !h->fin_received)
        h->stream->OnFinRead();
      return result(r, FIN);
    }
    return count > 0 && result(r, DATA, count);
  }
  // The remaining operations mutate a live stream.
  if (!stream)
    return 0;
  // Finish the write direction once while the peer still accepts data.
  if (c.op == 11 && !s.finished && !s.reset && !stopped) {
    // Leave the channel unfinished if QUICHE declines FIN.
    if (!rq_stream_fin(h))
      return 0;
    s.finished = true;
    return result(r, READY);
  }
  // Application errors must fit the QUIC variable-length integer range.
  if (c.arg >= (U{1} << 62))
    return 0;
  // Cancel undelivered writes without disturbing the read direction.
  if (c.op == 12 && !s.reset && !stopped && !h->delivered) {
    stream->ResetWriteSide(QuicResetStreamError::FromIetf(c.arg));
    s.reset = true;
    return result(r, READY);
  }
  // Ask the peer to stop only while input remains outstanding.
  if (c.op == 13 && !s.stopped && !s.fin && !reset) {
    stream->SendStopSending(QuicResetStreamError::FromIetf(c.arg));
    s.stopped = true;
    return result(r, READY);
  }
  return 0;
}
} // namespace

extern "C" {
// Transfer ownership to the caller only after complete listener setup.
Node *rx_net_bind(const Config *c) try {
  // Bound foreign arrays and validate the local identity before copying.
  if (!c || c->port > 65535 || !valid(c->peers, 3072) ||
      !valid(c->secret, 4096) || !valid(c->protocols, 2) ||
      !valid_identity(c->own))
    return nullptr;
  auto node = std::make_unique<Node>();
  auto &n = *node;
  n.cert = copy(c->own.cert);
  n.key = copy(c->secret);
  std::set<Bytes> keys{Bytes(reinterpret_cast<const char *>(c->own.key), 32)};
  // Build an owned certificate lookup for later TLS callbacks.
  for (U i = 0; i < c->peers.n; i++) {
    auto &id = static_cast<const Identity *>(c->peers.data)[i];
    Bytes key(reinterpret_cast<const char *>(id.key), 32);
    // Reject duplicate keys including a peer equal to the local identity.
    if (!keys.insert(key).second || !valid_identity(id))
      return nullptr;
    n.pins.emplace(copy(id.cert), key);
  }
  // Preserve caller order so negotiated names map back to stable indices.
  for (U i = 0; i < c->protocols.n; i++) {
    auto name = static_cast<const View *>(c->protocols.data)[i];
    // ALPN names use a nonzero one-byte length.
    if (!valid(name, 255))
      return nullptr;
    n.names.push_back(copy(name));
    // Two offered protocols must have distinct wire names.
    if (i && n.names.front() == n.names.back())
      return nullptr;
  }
  auto addr = address(c->port);
  socklen_t size = sizeof addr;
  n.fd = socket(AF_INET6, SOCK_DGRAM, 0);
  // Keep the endpoint descriptor private across exec.
  if (n.fd < 0 || fcntl(n.fd, F_SETFD, FD_CLOEXEC) < 0)
    return nullptr;
  // A hub may receive one flight from every configured peer in a sweep.
  // Leave the system default intact when a larger request is refused.
  if (n.pins.size() > 1) {
    constexpr int desired = 4 << 20;
    (void)setsockopt(n.fd, SOL_SOCKET, SO_RCVBUF, &desired, sizeof desired);
  }
  // Require nonblocking I/O and resolve any kernel-assigned port.
  if (fcntl(n.fd, F_SETFL, O_NONBLOCK) < 0 ||
      bind(n.fd, reinterpret_cast<sockaddr *>(&addr), size) ||
      getsockname(n.fd, reinterpret_cast<sockaddr *>(&addr), &size))
    return nullptr;
  n.port = ntohs(addr.sin6_port);
  n.server = engine(n, n.ctx, true, 0);
  // Let the provisional node close the socket on listener failure.
  if (!n.server)
    return nullptr;
  nodes.push_back(&n);
  return node.release();
} catch (...) {
  // Contain setup exceptions at the C boundary after local cleanup.
  return nullptr;
}

// Execute one synchronous command without retaining its buffers.
Byte rx_net_call(Node *node, const Command *cmd, Reply *reply) try {
  // A failed node can only be shut down.
  if (!node || node->failed || !cmd || !reply)
    return 0;
  auto &n = *node;
  auto &c = *cmd;
  auto &r = *reply;
  r = {};
  // Return the actual port selected at bind time.
  if (c.op == 0)
    return result(r, READY, n.port);
  // Pump available work before considering a blocking wait.
  if (c.op == 1) {
    // Cap a single pump at one second.
    if (c.arg > 1000)
      return 0;
    drive(n);
    // A positive budget permits one wait and a second drain.
    if (c.arg) {
      pause_io(&node, 1, c.arg);
      drive(n);
    }
    r.status = READY;
    return 1;
  }
  // Accept and dial create new IDs instead of addressing existing ones.
  if (c.op == 2 || c.op == 3 || c.op == RequiredDial)
    return start(n, c, r);
  // Zero never identifies a live link or channel.
  if (!c.id)
    return 0;
  // Resolve link commands in this node's ID space.
  for (auto &l : n.links)
    // Dispatch only to the current occupant of a link slot.
    if (l.id == c.id)
      return connection(n, l, c, r);
  // Look for a stream request when no link matched.
  for (auto &s : n.channels)
    // A stale channel ID must never reach a reused slot.
    if (s.id == c.id)
      return channel(n, s, c, r);
  return 0;
} catch (...) {
  // Quarantine partial state and return a cleared reply across the ABI.
  node->failed = true;
  *reply = {};
  return 0;
}

// Unregister the borrowed wait entry before destroying the owned node.
void rx_net_shutdown(Node **slot) {
  // Repeated shutdown of a cleared slot is harmless.
  if (!slot || !*slot)
    return;
  auto *n = *slot;
  *slot = nullptr;
  std::erase(nodes, n);
  delete n;
}

// Record progress before a sweep of all endpoints on this thread.
void rx_arm() { snapshot = serial; }

// Share one optional wait across the caller's entire sweep.
void rx_idle() try {
  // Any observed progress warrants an immediate next turn.
  if (snapshot == serial)
    pause_io(nodes.data(), nodes.size(), 1);
} catch (...) {
  // A failed optional wait returns control to the caller's next sweep.
}
}
