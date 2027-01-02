// Copyright (c) 2026, 2027 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Ragnarök contributors
// Derived from Ragnarök 0298134 native/quic/transport_bridge.cc and .h.
// Caller-owned, single-threaded QUICHE transport for the IPv6 fixture ABI.
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "absl/log/globals.h"
#include "absl/log/initialize.h"
#include "openssl/pool.h"
#include "openssl/ssl.h"
#include "quiche/common/simple_buffer_allocator.h"
#include "quiche/quic/core/crypto/certificate_view.h"
#include "quiche/quic/core/crypto/client_proof_source.h"
#include "quiche/quic/core/crypto/proof_source_x509.h"
#include "quiche/quic/core/crypto/proof_verifier.h"
#include "quiche/quic/core/crypto/quic_crypto_client_config.h"
#include "quiche/quic/core/crypto/quic_crypto_server_config.h"
#include "quiche/quic/core/crypto/quic_random.h"
#include "quiche/quic/core/deterministic_connection_id_generator.h"
#include "quiche/quic/core/frames/quic_crypto_frame.h"
#include "quiche/quic/core/quic_alarm_factory.h"
#include "quiche/quic/core/quic_clock.h"
#include "quiche/quic/core/quic_crypto_client_stream.h"
#include "quiche/quic/core/quic_crypto_server_stream_base.h"
#include "quiche/quic/core/quic_dispatcher.h"
#include "quiche/quic/core/quic_packet_writer.h"
#include "quiche/quic/core/quic_session.h"
#include "quiche/quic/core/quic_stream.h"
#include "quiche/quic/core/quic_utils.h"
#include "quiche/quic/core/quic_version_manager.h"

using namespace quic;

namespace {
typedef struct rq_transport rq_transport;
typedef int (*rq_verify_cb)(void *, const uint8_t *, size_t);
typedef void (*rq_stream_cb)(void *, void *, int);
/* The synchronous UDP callback returns zero for a complete send or a positive
 * errno. */
typedef int (*rq_send_cb)(void *, const uint8_t *, size_t, uint16_t peer_port);
// Admission belongs to one outstanding Accept, even if TLS finishes out of
// order.
constexpr unsigned IncomingLimit = 32;
constexpr unsigned HandshakeSeconds = 5;
enum { RQ_PEER_ACCEPTED, RQ_PEER_CLOSED };
// Reserve an accept before the server starts TLS.
uint64_t claim_accept(void *user);
// Release a failed handshake's claim by reservation ID.
void fail_accept(void *user, uint64_t id);
typedef void (*rq_peer_cb)(void *, unsigned, int, const uint8_t *, size_t);
/* Decide authenticated server admission before retaining a free slot. DER and
 * negotiated ALPN are borrowed only for this synchronous callback. Exactly one
 * permits admission. */
typedef int (*rq_admission_cb)(void *, uint64_t, unsigned, const uint8_t *,
                               size_t, const uint8_t *, size_t);
typedef struct rq_peer_ref {
  uint64_t owner, generation;
  unsigned slot;
} rq_peer_ref;
namespace {
constexpr unsigned TurnBudget = 64;
constexpr size_t DatagramCapacity = 2048;
// RFC 9000 section 14. IPv6 minimum link MTU less the IPv6 and UDP headers.
constexpr QuicByteCount Ipv6InitialPacketCapacity = 1280 - 40 - 8;
constexpr size_t WriteChunk = 16384;
class Session;
class Stream;
class Writer;
class Dispatcher;

// Stable application handles are retired after QUICHE has detached its pointer.
struct Handle {
  rq_transport *owner;
  Session *session;
  Stream *stream = nullptr;
  uint64_t id;
  int peer_slot = -1;
  uint64_t generation = 0;
  std::optional<uint64_t> peer_reset, peer_stop;
  bool delivered = false;
  bool announced = false, closing = false, fin_received = false,
       write_done = false;
};

// Both roles use the same steady clock; wall time is reserved for TLS metadata.
class Clock final : public QuicClock {
public:
  // Offset steady microseconds to avoid QUICHE's zero sentinel.
  QuicTime Now() const override {
    const auto value = std::chrono::duration_cast<std::chrono::microseconds>(
                           std::chrono::steady_clock::now().time_since_epoch())
                           .count();
    return CreateTimeFromMicroseconds(static_cast<uint64_t>(value) + 1);
  }
  // Sample directly because the caller has no cached event-loop time.
  QuicTime ApproximateNow() const override { return Now(); }
  // Supply Unix seconds for TLS metadata.
  QuicWallTime WallNow() const override {
    return QuicWallTime::FromUNIXSeconds(static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count()));
  }
};

class Alarm;
// QUICHE may destroy a factory before its last alarm. Each alarm retains this
// scheduler state independently; the endpoint clock outlives both.
struct Schedule {
  // Borrow the endpoint clock across all alarms in this schedule.
  explicit Schedule(const Clock &value) : clock(value) {}
  const Clock &clock;
  std::multimap<int64_t, Alarm *> queue;
};
// Ordered cancellation removes retired alarms before their foreign owners die.
class Alarms final : public QuicAlarmFactory {
public:
  // Share the deadline index with alarms that can outlive the factory.
  explicit Alarms(const Clock &clock)
      : state_(std::make_shared<Schedule>(clock)) {}
  // Adopt a delegate supplied through the heap allocation API.
  QuicAlarm *CreateAlarm(QuicAlarm::Delegate *delegate) override;
  // Match alarm storage to the caller's optional arena.
  QuicArenaScopedPtr<QuicAlarm>
  CreateAlarm(QuicArenaScopedPtr<QuicAlarm::Delegate> delegate,
              QuicConnectionArena *arena) override;
  // Dispatch due delegates within a single turn.
  void Process();
  // Return microseconds until the next alarm, clamping overdue work to zero.
  int64_t Next() const {
    // Bound idle sleep even with no scheduled events.
    if (state_->queue.empty())
      return 10000;
    return std::max<int64_t>(0, state_->queue.begin()->first -
                                    state_->clock.Now().ToDebuggingValue());
  }

private:
  std::shared_ptr<Schedule> state_;
};

// QUICHE retains deadline/delegate ownership; the bridge retains only an index.
class Alarm final : public QuicAlarm {
public:
  // Transfer the delegate to QUICHE and retain the shared schedule.
  Alarm(std::shared_ptr<Schedule> owner, QuicArenaScopedPtr<Delegate> delegate)
      : QuicAlarm(std::move(delegate)), owner_(std::move(owner)) {}
  // Remove the borrowed queue pointer before reclaiming this alarm.
  ~Alarm() override { CancelImpl(); }
  // Unlink before firing because a delegate can rearm or destroy its alarm.
  void Run() {
    CancelImpl();
    Fire();
  }

protected:
  // Replace any old deadline and retain the exact removal iterator.
  void SetImpl() override {
    CancelImpl();
    entry_ = owner_->queue.emplace(deadline().ToDebuggingValue(), this);
    armed_ = true;
  }
  // Withdraw an alarm without disturbing others at the same deadline.
  void CancelImpl() override {
    // Only an armed alarm has a valid queue iterator.
    if (armed_) {
      owner_->queue.erase(entry_);
      armed_ = false;
    }
  }

private:
  std::shared_ptr<Schedule> owner_;
  std::multimap<int64_t, Alarm *>::iterator entry_;
  bool armed_ = false;
};

// Wrap the raw delegate so the heap alarm owns its lifetime.
QuicAlarm *Alarms::CreateAlarm(QuicAlarm::Delegate *delegate) {
  return new Alarm(state_, QuicArenaScopedPtr<QuicAlarm::Delegate>(delegate));
}

// Carry the delegate's ownership through either allocation path.
QuicArenaScopedPtr<QuicAlarm>
Alarms::CreateAlarm(QuicArenaScopedPtr<QuicAlarm::Delegate> delegate,
                    QuicConnectionArena *arena) {
  // Allocate alongside the connection when QUICHE supplies an arena.
  if (arena)
    return arena->New<Alarm>(state_, std::move(delegate));
  return QuicArenaScopedPtr<QuicAlarm>(new Alarm(state_, std::move(delegate)));
}

// Recheck the ordered queue after each potentially mutating callback.
void Alarms::Process() {
  // Bound work even if a delegate continuously rearms itself.
  for (unsigned count = 0; count < TurnBudget && !state_->queue.empty();
       ++count) {
    // Stop at the first future deadline because the index is sorted.
    if (state_->queue.begin()->first > state_->clock.Now().ToDebuggingValue())
      break;
    state_->queue.begin()->second->Run();
  }
}

// Buffer allocation and entropy remain QUICHE/BoringSSL primitives.
class Helper final : public QuicConnectionHelperInterface {
public:
  // Borrow the same time base used by the endpoint's alarms.
  explicit Helper(const Clock &clock) : clock_(clock) {}
  // Share that clock with each connection.
  const QuicClock *GetClock() const override { return &clock_; }
  // Use QUICHE's generator for connection randomness.
  QuicRandom *GetRandomGenerator() override {
    return QuicRandom::GetInstance();
  }
  // Let QUICHE allocate and reclaim buffered stream data.
  quiche::QuicheBufferAllocator *GetStreamSendBufferAllocator() override {
    return quiche::SimpleBufferAllocator::Get();
  }

private:
  const Clock &clock_;
};

// Legacy gQUIC CHLO is never accepted; this endpoint selects only RFCv1 TLS.
class CryptoHelper final : public QuicCryptoServerStreamBase::Helper {
  // Decline legacy handshakes outside the TLS path.
  bool CanAcceptClientHello(const CryptoHandshakeMessage &,
                            const QuicSocketAddress &,
                            const QuicSocketAddress &,
                            const QuicSocketAddress &,
                            std::string *) const override {
    return false;
  }
};

// One monotonic owner identity per endpoint, on the shared dispatcher thread.
thread_local uint64_t next_owner = 0;
std::once_flag logging;
} // namespace

// Callback storage outlives every session and stream in this owner.
struct rq_transport {
  bool required_client = false;
  bool server = false;
  Clock clock;
  QuicConfig config;
  DeterministicConnectionIdGenerator cid_generator{8};
  std::unique_ptr<QuicVersionManager> versions;
  std::unique_ptr<QuicCryptoServerConfig> server_crypto;
  std::unique_ptr<QuicCryptoClientConfig> client_crypto;
  std::unique_ptr<Helper> client_helper;
  std::unique_ptr<Alarms> client_alarms;
  std::unique_ptr<Writer> client_writer;
  std::unique_ptr<Dispatcher> dispatcher;
  std::unique_ptr<Session> client;
  Alarms *alarms = nullptr;
  Writer *writer = nullptr;
  QuicSocketAddress local;
  std::vector<std::string> alpns;
  std::vector<Session *> peers;
  std::vector<uint64_t> generations;
  std::vector<bool> peer_closing;
  std::set<Session *> sessions;
  std::list<std::unique_ptr<Handle>> handles;
  unsigned handshakes = 0;
  void *user = nullptr;
  rq_verify_cb verify = nullptr;
  rq_send_cb send = nullptr;
  rq_stream_cb stream = nullptr;
  rq_peer_cb peer = nullptr;
  rq_admission_cb admission = nullptr;
  uint64_t owner_id = 0, next_generation = 0;
  unsigned peer_capacity = 1;
  int status = 0;
  bool destroying = false, processing = false;
  // Drain callback targets before releasing engine storage.
  ~rq_transport();
  // Advance one nonblocking caller turn.
  void Process();
  // Publish deferred events after the QUICHE call stack unwinds.
  void Notify();
  // Assign a generation after server admission succeeds.
  bool Admit(Session *session);
  // Schedule final notifications without freeing callback targets.
  void Retire(Session *session);
};

namespace {
// Synchronous public verifier delegates identity policy without retaining DER
// spans.
class Verifier final : public ProofVerifier {
public:
  // Borrow the endpoint for synchronous identity checks.
  explicit Verifier(rq_transport *owner) : owner_(owner) {}
  // Reject the legacy proof path even if called directly.
  QuicAsyncStatus VerifyProof(const std::string &, uint16_t,
                              const std::string &, QuicTransportVersion,
                              absl::string_view,
                              const std::vector<std::string> &,
                              const std::string &, const std::string &,
                              const ProofVerifyContext *, std::string *,
                              std::unique_ptr<ProofVerifyDetails> *,
                              std::unique_ptr<ProofVerifierCallback>) override {
    return QUIC_FAILURE;
  }
  // Verify a borrowed TLS chain within this callback.
  QuicAsyncStatus
  VerifyCertChain(const std::string &, uint16_t,
                  const std::vector<absl::string_view> &certs,
                  const std::string &, const std::string &,
                  const ProofVerifyContext *, std::string *error,
                  std::unique_ptr<ProofVerifyDetails> *, uint8_t *alert,
                  std::unique_ptr<ProofVerifierCallback>) override {
    // Refuse malformed chains and propagate pin failures as TLS alerts.
    if (certs.size() != 1 || certs[0].empty() || certs[0].size() > 8192 ||
        !owner_->verify(owner_->user,
                        reinterpret_cast<const uint8_t *>(certs[0].data()),
                        certs[0].size())) {
      *error = "peer certificate refused";
      *alert = SSL_AD_CERTIFICATE_UNKNOWN;
      return QUIC_FAILURE;
    }
    return QUIC_SUCCESS;
  }
  // Synchronous verification needs no per-request context.
  std::unique_ptr<ProofVerifyContext> CreateDefaultContext() override {
    return nullptr;
  }

private:
  rq_transport *owner_;
};

// The native sender consumes one borrowed datagram. Blocking also bounds one
// QUICHE write turn; SetWritable permits a later fair dispatcher turn to retry.
class Writer final : public QuicPacketWriter {
public:
  // Borrow the endpoint's send callback for this writer's lifetime.
  explicit Writer(rq_transport *owner) : owner_(owner) {}
  // Attempt one datagram and report the precise retry policy to QUICHE.
  WriteResult WritePacket(const char *bytes, size_t length,
                          const QuicIpAddress &, const QuicSocketAddress &peer,
                          PerPacketOptions *,
                          const QuicPacketWriterParams &) override {
    // Enforce the bridge's datagram limit before calling the socket owner.
    if (length > DatagramCapacity)
      return WriteResult(WRITE_STATUS_MSG_TOO_BIG, EMSGSIZE);
    // Yield until the next turn once the socket or budget blocks writes.
    if (blocked_ || attempts_ >= TurnBudget) {
      blocked_ = true;
      return WriteResult(WRITE_STATUS_BLOCKED, EAGAIN);
    }
    // The callback carries only a port and always targets IPv6 loopback.
    if (peer.host() != QuicIpAddress::Loopback6())
      return WriteResult(WRITE_STATUS_ERROR, EINVAL);
    ++attempts_; // Hard errors also consume bounded work on shared and
                 // time-wait writers.
    const int error =
        owner_->send(owner_->user, reinterpret_cast<const uint8_t *>(bytes),
                     length, peer.port());
    // Defer transient socket failures without consuming the packet.
    if (error == EAGAIN || error == EWOULDBLOCK || error == EINTR) {
      blocked_ = true;
      return WriteResult(WRITE_STATUS_BLOCKED, error);
    }
    // A destination or path failure belongs to the connection attempting this
    // write.
    if (error == EMSGSIZE)
      return WriteResult(WRITE_STATUS_MSG_TOO_BIG, error);
    // Forward permanent socket errors to the sending connection.
    if (error != 0)
      return WriteResult(WRITE_STATUS_ERROR, error);
    return WriteResult(WRITE_STATUS_OK, static_cast<int>(length));
  }
  // Let QUICHE defer retries for the remainder of this turn.
  bool IsWriteBlocked() const override { return blocked_; }
  // Grant a fresh write budget when the caller resumes processing.
  void SetWritable() override {
    blocked_ = false;
    attempts_ = 0;
  }
  // Identify the native error used to detect oversized path probes.
  std::optional<int> MessageTooBigErrorCode() const override {
    return EMSGSIZE;
  }
  // Advertise the packet ceiling for path discovery.
  QuicByteCount GetMaxPacketSize(const QuicSocketAddress &) const override {
    return 1472;
  }
  // The synchronous socket callback cannot schedule future sends.
  bool SupportsReleaseTime() const override { return false; }
  // Each callback commits a single datagram.
  bool IsBatchMode() const override { return false; }
  // The port-only callback carries no ECN metadata.
  bool SupportsEcn() const override { return false; }
  // Leave packet storage with QUICHE through the synchronous send.
  QuicPacketBuffer GetNextWriteLocation(const QuicIpAddress &,
                                        const QuicSocketAddress &) override {
    return {nullptr, nullptr};
  }
  // No datagrams remain queued in this writer after a send.
  WriteResult Flush() override { return WriteResult(WRITE_STATUS_OK, 0); }

private:
  rq_transport *owner_;
  bool blocked_ = false;
  unsigned attempts_ = 0;
};

// No legacy proof or application state is used by this TLS-only client.
class ProofHandler final : public QuicCryptoClientStream::ProofHandler {
  // Legacy proof success carries no application state.
  void OnProofValid(const QuicCryptoClientConfig::CachedState &) override {}
  // Identity verification consumes its result synchronously.
  void OnProofVerifyDetailsAvailable(const ProofVerifyDetails &) override {}
  // Leave certificate selection to the configured client proof source.
  bool OnCertificateRequested(const std::vector<std::string> &) override {
    return false;
  }
};

// A session owns QUICHE state; its endpoint owns the separate native handles.
class Session final : public QuicSession {
public:
  // Adopt the connection when session construction succeeds.
  Session(rq_transport *owner, QuicConnection *connection, Visitor *visitor,
          QuicCompressedCertsCache *cache);
  // Unregister observers before releasing the connection.
  ~Session() override;
  // Expose a borrowed TLS stream for inspection.
  const QuicCryptoStream *GetCryptoStream() const override {
    return crypto_.get();
  }
  // Let QUICHE drive the session-owned TLS stream.
  QuicCryptoStream *GetMutableCryptoStream() override { return crypto_.get(); }
  // Offer the endpoint's configured protocols in caller order.
  std::vector<std::string> GetAlpnsToOffer() const override {
    return owner->alpns;
  }
  // Select a common protocol using listener preference.
  std::vector<absl::string_view>::const_iterator
  SelectAlpn(const std::vector<absl::string_view> &offered) const override {
    // Search local preferences before considering peer order.
    for (const auto &supported : owner->alpns) {
      auto match = std::find(offered.begin(), offered.end(), supported);
      // Return an iterator into the peer's original offer.
      if (match != offered.end())
        return match;
    }
    return offered.end();
  }
  // Retain the negotiated name after the handshake input expires.
  void OnAlpnSelected(absl::string_view selected) override {
    protocol.assign(selected);
  }
  // Require client identity on the server and disable early data and tickets.
  QuicSSLConfig GetSSLConfig() const override {
    QuicSSLConfig result;
    result.client_cert_mode =
        owner->server ? ClientCertMode::kRequire : ClientCertMode::kNone;
    result.early_data_enabled = false;
    result.disable_ticket_support = true;
    result.signing_algorithm_prefs = QuicSignatureAlgorithmVector{
        SSL_SIGN_ED25519, SSL_SIGN_ECDSA_SECP256R1_SHA256};
    return result;
  }
  // Apply the initial path limit before TLS can generate a response.
  void OnCryptoFrame(const QuicCryptoFrame &frame) override {
    // QUICHE raises the server's Initial packet length to match ingress.
    // Bound the TLS flight before it sends on an unmeasured IPv6 return
    // path. The packet writer can still carry larger QUICHE path probes.
    if (owner->server && frame.level == ENCRYPTION_INITIAL &&
        connection()->max_packet_length() > Ipv6InitialPacketCapacity &&
        connection()->peer_address().host().Normalized().IsIPv6()) {
      connection()->SetMaxPacketLength(Ipv6InitialPacketCapacity);
    }
    QuicSession::OnCryptoFrame(frame);
  }
  // QUICHE owns the client PING timer. Its lifetime follows this authenticated dial.
  bool ShouldKeepConnectionAlive() const override {
    return owner->required_client && authenticated && !close_pending && !retired &&
           !owner->destroying;
  }
  // Publish the role-specific authentication result.
  void OnTlsHandshakeComplete() override;
  // Let QUICHE finish close processing before retiring the peer.
  void OnConnectionClosed(const QuicConnectionCloseFrame &frame,
                          ConnectionCloseSource source) override {
    QuicSession::OnConnectionClosed(frame, source);
    owner->Retire(this);
  }
  // Start an outgoing handshake after registration is complete.
  void Start() {
    // Server handshakes advance from received packets.
    if (client_stream_)
      client_stream_->CryptoConnect();
  }
  // Allocate an outgoing stream only when credit is available.
  Handle *TryOpen();
  // Settle the server reservation exactly once.
  void SettleHandshake();
  // Defer destruction until the current callback returns.
  void RequestClose() { close_pending = true; }
  // Copy the peer leaf while TLS owns the certificate chain.
  std::string PeerDer() const;
  rq_transport *owner;
  std::string protocol;
  bool authenticated = false, close_pending = false, retired = false;
  int peer_slot = -1;
  uint64_t reservation = 0;
  bool handshake_pending = false;

protected:
  // Register an endpoint handle before handing the stream to QUICHE.
  QuicStream *CreateIncomingStream(QuicStreamId id) override;

private:
  std::unique_ptr<QuicCryptoStream> crypto_;
  QuicCryptoClientStream *client_stream_ = nullptr;
  ProofHandler proof_handler_;
  CryptoHelper crypto_helper_;
};

// Stream virtual hooks record readiness only. No caller callback can
// recursively destroy a QUICHE object on its own call stack.
class Stream final : public QuicStream {
public:
  // Link a session-owned stream to its independently owned handle.
  Stream(QuicStreamId id, Session *session, Handle *handle)
      : QuicStream(id, session, false, BIDIRECTIONAL), handle_(handle) {
    handle_->stream = this;
    sequencer()->set_level_triggered(true);
  }
  // Break the handle's back reference before storage is reclaimed.
  ~Stream() override { Detach(); }
  // Borrow the sequencer for one synchronous read.
  QuicStreamSequencer *Reader() { return sequencer(); }
  // The caller pulls available bytes on its next read.
  void OnDataAvailable() override {}
  // The next send poll checks credit directly.
  void OnCanWriteNewData() override {}
  // Record EOF before the base hook can close the stream.
  void OnFinRead() override {
    // Preserve EOF for polls after stream destruction.
    if (handle_)
      handle_->fin_received = true;
    QuicStream::OnFinRead();
  }
  // Capture the reset code before forwarding the frame to QUICHE.
  void OnStreamReset(const QuicRstStreamFrame &frame) override {
    // Update only a handle still attached to this stream.
    if (handle_) {
      handle_->peer_reset = frame.ietf_error_code;
    }
    QuicStream::OnStreamReset(frame);
  }
  // Preserve the peer's reason for cancelling our writes.
  bool OnStopSending(QuicResetStreamError error) override {
    // Retain the application code while a poll can still observe it.
    if (handle_) {
      handle_->peer_stop = error.ietf_application_code();
    }
    return QuicStream::OnStopSending(error);
  }
  // Keep the handle attached to zombies until the last outstanding ACK.
  void OnWriteSideInDataRecvdState() override {
    // Delivery requires acknowledgment through the final write.
    if (handle_ && fin_sent())
      handle_->delivered = true;
  }

private:
  // Defer the terminal notification until the next safe engine turn.
  void Detach() {
    // Sever both references exactly once.
    if (handle_) {
      handle_->stream = nullptr;
      handle_->closing = true;
      handle_ = nullptr;
    }
  }
  Handle *handle_;
};

// Construct TLS and transport state before publishing a live session to the
// endpoint.
Session::Session(rq_transport *transport, QuicConnection *connection,
                 Visitor *visitor, QuicCompressedCertsCache *cache)
    : QuicSession(connection, visitor, transport->config,
                  {ParsedQuicVersion::RFCv1()}, 0),
      owner(transport) {
  // Charge an incoming handshake against a specific accept reservation.
  if (owner->server) {
    crypto_ = CreateCryptoServerStream(owner->server_crypto.get(), cache, this,
                                       &crypto_helper_);
    reservation = claim_accept(owner->user);
    handshake_pending = true;
    ++owner->handshakes;
    // Defer refusal until construction and registration are complete.
    if (!reservation)
      close_pending = true;
  } else {
    // Keep a borrowed client pointer for starting the owned TLS stream.
    auto stream = std::make_unique<QuicCryptoClientStream>(
        QuicServerId("", connection->peer_address().port()), this, nullptr,
        owner->client_crypto.get(), &proof_handler_, false);
    client_stream_ = stream.get();
    crypto_ = std::move(stream);
  }
  Initialize();
  owner->sessions.insert(this);
}

// Retire observer slots and detach native handles before destroying TLS and the
// connection.
Session::~Session() {
  // Destruction can precede the normal close callback.
  if (!retired)
    owner->Retire(this);
  // Handles live in the endpoint and can outlast this session.
  for (auto &handle : owner->handles) {
    // Invalidate only references into the session being destroyed.
    if (handle->session == this) {
      handle->session = nullptr;
      handle->stream = nullptr;
      handle->closing = true;
    }
  }
  owner->sessions.erase(this);
  crypto_.reset();
  DeleteConnection();
}

// Copy the authenticated leaf from this exact public TLS stream; never
// correlate by address.
std::string Session::PeerDer() const {
  const SSL *ssl = crypto_->GetSsl();
  const auto *chain = ssl ? SSL_get0_peer_certificates(ssl) : nullptr;
  // Pinning requires a single peer leaf.
  if (!chain || sk_CRYPTO_BUFFER_num(chain) != 1)
    return {};
  const auto *leaf = sk_CRYPTO_BUFFER_value(chain, 0);
  const size_t size = CRYPTO_BUFFER_len(leaf);
  // Bound the copy before leaving TLS-owned storage.
  if (!size || size > 8192)
    return {};
  return std::string(reinterpret_cast<const char *>(CRYPTO_BUFFER_data(leaf)),
                     size);
}

// Only the reservation that started this handshake may receive its result.
void Session::SettleHandshake() {
  // A completed or client handshake owes no server accounting.
  if (!handshake_pending)
    return;
  handshake_pending = false;
  --owner->handshakes;
  // Return failure to the original accept even on early disconnect.
  if (!authenticated && reservation)
    fail_accept(owner->user, reservation);
}

// Finish QUICHE TLS bookkeeping before admission; refusals close on a later
// safe turn.
void Session::OnTlsHandshakeComplete() {
  QuicSession::OnTlsHandshakeComplete();
  // Bind admission to the reservation made at session construction.
  if (owner->server) {
    const bool accepted =
        !retired && !close_pending && reservation && owner->Admit(this);
    SettleHandshake();
    // Schedule refusal outside the TLS callback stack.
    if (!accepted) {
      close_pending = true;
      return;
    }
  } else {
    // Make the authenticated dial visible to the next link poll.
    authenticated = true;
    owner->status = 1;
  }
}

// Allocate a stable ABI handle before activating the stream; application
// notification is deferred.
QuicStream *Session::CreateIncomingStream(QuicStreamId id) {
  auto handle = std::make_unique<Handle>();
  handle->owner = owner;
  handle->session = this;
  handle->id = id;
  auto stream = std::make_unique<Stream>(id, this, handle.get());
  auto *result = stream.get();
  owner->handles.push_back(std::move(handle));
  ActivateStream(std::move(stream));
  return result;
}

// A pending Open is entirely caller-owned. Allocate an ID only on a
// successful Stream poll so cancellation cannot consume future credit.
Handle *Session::TryOpen() {
  // Preserve stream IDs during shutdown or credit exhaustion.
  if (close_pending || !CanOpenNextOutgoingBidirectionalStream())
    return nullptr;
  CreateIncomingStream(GetNextOutgoingBidirectionalStreamId());
  auto *handle = owner->handles.back().get();
  handle->announced = true;
  handle->peer_slot = peer_slot;
  handle->generation = owner->generations[peer_slot];
  return handle;
}

// Dispatcher ALPN parsing remains transport configuration, not JAM policy.
class Versions final : public QuicVersionManager {
public:
  // Initialize the dispatcher with RFCv1 and the endpoint's protocols.
  explicit Versions(rq_transport *owner)
      : QuicVersionManager({ParsedQuicVersion::RFCv1()}), owner_(owner) {
    RefilterSupportedVersions();
  }

protected:
  // Restore custom protocols after QUICHE refreshes version support.
  void RefilterSupportedVersions() override {
    QuicVersionManager::RefilterSupportedVersions();
    // Register each listener name for ClientHello parsing.
    for (const auto &alpn : owner_->alpns)
      AddCustomAlpn(alpn);
  }

private:
  rq_transport *owner_;
};

// QUICHE owns CID routing, buffering and time-wait. Admission is separately
// bounded after authentication; a listener failure never selects another peer.
class Dispatcher final : public QuicDispatcher {
public:
  // Transfer helper and alarm ownership to the shared dispatcher.
  Dispatcher(rq_transport *owner, std::unique_ptr<Helper> helper,
             std::unique_ptr<Alarms> alarms)
      : QuicDispatcher(&owner->config, owner->server_crypto.get(),
                       owner->versions.get(), std::move(helper),
                       std::make_unique<CryptoHelper>(), std::move(alarms), 8,
                       owner->cid_generator),
        owner_(owner) {}

protected:
  // Bound half-open and total sessions before allocating a connection.
  QuicPacketFate
  ValidityChecksOnFullChlo(const ReceivedPacketInfo &,
                           const ParsedClientHello &) const override {
    return owner_->handshakes >= IncomingLimit ||
                   owner_->sessions.size() >=
                       owner_->peer_capacity + IncomingLimit
               ? kFateDrop
               : kFateProcess;
  }
  // Transfer connection ownership only after the session is constructed.
  std::unique_ptr<QuicSession>
  CreateQuicSession(QuicConnectionId id, const QuicSocketAddress &local,
                    const QuicSocketAddress &peer, absl::string_view,
                    const ParsedQuicVersion &version, const ParsedClientHello &,
                    ConnectionIdGeneratorInterface &generator) override {
    auto connection = std::make_unique<QuicConnection>(
        id, local, peer, helper(), alarm_factory(), writer(), false,
        Perspective::IS_SERVER, ParsedQuicVersionVector{version}, generator);
    auto session = std::make_unique<Session>(owner_, connection.get(), this,
                                             compressed_certs_cache());
    connection.release();
    return session;
  }

private:
  rq_transport *owner_;
};

// Trust only a currently retained authenticated admission in the queried owner.
Session *Peer(rq_transport *owner, const rq_peer_ref *peer) {
  // Reject stale or foreign references before indexing session storage.
  if (!owner || owner->destroying || !peer || peer->owner != owner->owner_id ||
      !peer->generation || peer->slot >= owner->peer_capacity ||
      peer->generation != owner->generations[peer->slot] ||
      owner->peer_closing[peer->slot])
    return nullptr;
  auto *session = owner->peers[peer->slot];
  return session && session->authenticated && session->connection()->connected()
             ? session
             : nullptr;
}
} // namespace

// Apply caller admission before retaining a peer slot or exposing any
// application stream.
bool rq_transport::Admit(Session *session) {
  unsigned slot = 0;
  // Closing peers retain their slots until final notifications drain.
  while (slot < peer_capacity && peers[slot])
    ++slot;
  const std::string der = session->PeerDer();
  bool allowed = slot < peer_capacity && next_generation != UINT64_MAX;
  // Consult the caller while the authenticated identity is available.
  if (allowed && admission)
    allowed =
        !der.empty() && !session->protocol.empty() &&
        admission(user, session->reservation, slot,
                  reinterpret_cast<const uint8_t *>(der.data()), der.size(),
                  reinterpret_cast<const uint8_t *>(session->protocol.data()),
                  session->protocol.size()) == 1;
  // A refusal spends neither a slot nor a generation.
  if (!allowed)
    return false;
  session->authenticated = true;
  session->peer_slot = static_cast<int>(slot);
  peers[slot] = session;
  generations[slot] = ++next_generation;
  status = 1;
  // Notify only after the callback can resolve the new peer.
  if (peer)
    peer(user, slot, RQ_PEER_ACCEPTED,
         reinterpret_cast<const uint8_t *>(der.data()), der.size());
  return true;
}

// Mark a generation closing; its final peer notification waits for
// stream-handle retirement.
void rq_transport::Retire(Session *session) {
  // Close callbacks and destruction can both request retirement.
  if (session->retired)
    return;
  session->retired = true;
  session->SettleHandshake();
  // Only admitted or provisionally assigned peers occupy slots.
  if (session->peer_slot >= 0)
    peer_closing[session->peer_slot] = true;
  // Client retirement terminates the dialer's sole connection.
  if (!server)
    status = -1;
}

// Rotate ready streams; reserve a separate budget so busy readers cannot starve
// peer retirement.
void rq_transport::Notify() {
  unsigned budget = TurnBudget;
  size_t remaining = handles.size();
  // Visit each original handle at most once per turn.
  while (remaining-- && budget && !handles.empty()) {
    // Rotate stable heap handles so one permanently ready peer cannot
    // consume every callback turn ahead of later peers.
    auto current = handles.begin();
    Handle *handle = current->get();
    // Expose incoming streams only after peer authentication.
    if (!handle->announced && handle->stream && handle->session &&
        handle->session->authenticated) {
      handle->peer_slot = handle->session->peer_slot;
      handle->generation = generations[handle->peer_slot];
      handle->announced = true;
      --budget;
      stream(user, handle, 0);
    }
    // Retire unseen handles silently and reserve budget for visible ones.
    if (handle->closing && (!handle->announced || budget)) {
      // Give the adapter a final chance to copy terminal state.
      if (handle->announced) {
        --budget;
        stream(user, handle, 3);
      }
      handles.erase(current);
    } else {
      // Keep live or budget-deferred handles for a later pass.
      handles.splice(handles.end(), handles, current);
    }
  }
  unsigned retire_budget = TurnBudget;
  // Check closing peers independently of the stream callback budget.
  for (unsigned slot = 0; slot < peer_capacity; ++slot) {
    // Keep active peers available for normal lookups.
    if (peer_closing[slot]) {
      // Defer remaining retirements to the next processing turn.
      if (!retire_budget)
        break;
      bool pending = false;
      // Look for outstanding application references to this generation.
      for (const auto &handle : handles) {
        // Even one announced handle requires a final callback before reuse.
        if (handle->peer_slot == static_cast<int>(slot) &&
            handle->generation == generations[slot] && handle->announced) {
          pending = true;
          break;
        }
      }
      // Preserve the slot until the last visible stream has retired.
      if (pending)
        continue;
      --retire_budget;
      // Report listener closures only while the adapter still accepts events.
      if (server && peer && !destroying) {
        peer(user, slot, RQ_PEER_CLOSED, nullptr, 0);
      }
      peers[slot] = nullptr;
      peer_closing[slot] = false;
    }
  }
}

// Retry UDP writes, run due alarms and drain deferred lifecycle work without a
// blocking wait.
void rq_transport::Process() {
  // Prevent recursive pumps and new work during teardown.
  if (processing || destroying)
    return;
  struct ProcessingGuard {
    bool &flag;
    // Restore pump eligibility even when a callback throws.
    ~ProcessingGuard() { flag = false; }
  } guard{processing};
  processing = true;
  writer->SetWritable();
  // Resume buffered handshakes and blocked listener writes.
  if (dispatcher) {
    dispatcher->ProcessBufferedChlos(8);
    dispatcher->OnCanWrite();
  }
  // Retry client writes only while the connection can still send.
  if (client && client->connection()->connected() && !writer->IsWriteBlocked())
    client->connection()->OnCanWrite();
  alarms->Process();
  // Advance before closing since retirement may remove the current session.
  for (auto it = sessions.begin(); it != sessions.end();) {
    auto *session = *it++;
    // Issue deferred closes once outside the requesting callback.
    if (session->close_pending && session->connection()->connected())
      session->connection()->CloseConnection(
          QUIC_NO_ERROR, "local close",
          ConnectionCloseBehavior::SEND_CONNECTION_CLOSE_PACKET);
  }
  Notify();
  // Release the retired client after its peer slot has drained.
  if (client && client->retired && client->peer_slot >= 0 &&
      !peers[client->peer_slot])
    client.reset();
}

// Send a best-effort close before the owning socket goes away. Keep all
// callback storage alive until QUICHE has finished destroying its streams.
rq_transport::~rq_transport() {
  destroying = true;
  // Partial initialization can leave the endpoint without a writer.
  if (writer)
    writer->SetWritable();
  // Advance the iterator before close callbacks can unregister sessions.
  for (auto it = sessions.begin(); it != sessions.end();) {
    auto *session = *it++;
    // Avoid sending another close on an already disconnected session.
    if (session->connection()->connected())
      session->connection()->CloseConnection(
          QUIC_NO_ERROR, "endpoint shutdown",
          ConnectionCloseBehavior::SEND_CONNECTION_CLOSE_PACKET);
  }
  dispatcher.reset();
  client.reset();
  // Native final callbacks have no per-turn budget during explicit teardown.
  for (auto &handle : handles) {
    // Only announced handles can still be borrowed by the adapter.
    if (handle->announced)
      stream(user, handle.get(), 3);
  }
  handles.clear();
}

// Assemble one role's dependencies before publishing the engine.
std::unique_ptr<rq_transport>
make_engine(bool server, uint16_t port, const std::string &cert,
            const std::string &key, const std::vector<std::string> &names,
            void *user, rq_verify_cb verify, rq_send_cb send,
            rq_stream_cb stream) {
  // Never recycle an owner ID that a stale peer reference could contain.
  if (next_owner == UINT64_MAX)
    return {};
  // Initialize process-wide logging once across all caller threads.
  std::call_once(logging, [] {
    absl::InitializeLog();
    absl::SetMinLogLevel(absl::LogSeverityAtLeast::kWarning);
  });
  auto owner = std::make_unique<rq_transport>();
  owner->server = server;
  owner->user = user;
  owner->verify = verify;
  owner->send = send;
  owner->stream = stream;
  owner->owner_id = ++next_owner;
  owner->peers.resize(owner->peer_capacity, nullptr);
  owner->generations.resize(owner->peer_capacity, 0);
  owner->peer_closing.resize(owner->peer_capacity, false);
  owner->alpns = names;
  owner->local = QuicSocketAddress(QuicIpAddress::Loopback6(), port);
  constexpr unsigned window = 262144, connection_window = 8 * window;
  owner->config.SetInitialStreamFlowControlWindowToSend(window);
  owner->config.SetInitialMaxStreamDataBytesIncomingBidirectionalToSend(window);
  owner->config.SetInitialMaxStreamDataBytesOutgoingBidirectionalToSend(window);
  owner->config.SetInitialMaxStreamDataBytesUnidirectionalToSend(window);
  owner->config.SetInitialSessionFlowControlWindowToSend(connection_window);
  owner->config.SetMaxBidirectionalStreamsToSend(32);
  owner->config.SetMaxUnidirectionalStreamsToSend(0);
  constexpr unsigned idle = 30;
  const auto idle_timeout = QuicTime::Delta::FromSeconds(idle);
  owner->config.SetIdleNetworkTimeout(idle_timeout);
  const auto timeout = QuicTime::Delta::FromSeconds(HandshakeSeconds);
  owner->config.set_max_idle_time_before_crypto_handshake(timeout);
  owner->config.set_max_time_before_crypto_handshake(timeout);
  owner->config.SetDisableConnectionMigration();
  std::vector<std::string> chain{cert};
  auto private_key = CertificatePrivateKey::LoadFromDer(key);
  // Require a usable signing key before constructing either TLS role.
  if (!private_key)
    return {};
  // The dispatcher owns the server helpers, alarms and packet writer.
  if (server) {
    auto proof = ProofSourceX509::Create(
        quiche::QuicheReferenceCountedPointer<ProofSource::Chain>(
            new ProofSource::Chain(chain)),
        std::move(*private_key));
    // Stop setup if the server cannot present its configured identity.
    if (!proof)
      return nullptr;
    uint8_t secret[32];
    QuicRandom::GetInstance()->RandBytes(secret, sizeof(secret));
    owner->server_crypto = std::make_unique<QuicCryptoServerConfig>(
        absl::string_view(reinterpret_cast<const char *>(secret),
                          sizeof(secret)),
        QuicRandom::GetInstance(), std::move(proof),
        KeyExchangeSource::Default(), std::make_unique<Verifier>(owner.get()));
    // Require the configured signature preferences to take effect.
    if (!SSL_CTX_set1_sigalgs_list(owner->server_crypto->ssl_ctx(),
                                   "ed25519:ecdsa_secp256r1_sha256"))
      return nullptr;
    owner->versions = std::make_unique<Versions>(owner.get());
    auto alarms = std::make_unique<Alarms>(owner->clock);
    owner->alarms = alarms.get();
    owner->dispatcher = std::make_unique<Dispatcher>(
        owner.get(), std::make_unique<Helper>(owner->clock), std::move(alarms));
    owner->writer = new Writer(owner.get());
    owner->dispatcher->InitializeWithWriter(owner->writer);
  } else {
    // A dialer owns its helpers directly for the lifetime of one session.
    owner->client_crypto = std::make_unique<QuicCryptoClientConfig>(
        std::make_unique<Verifier>(owner.get()));
    owner->client_crypto->set_tls_signature_algorithms(
        "ed25519:ecdsa_secp256r1_sha256");
    {
      auto proof = std::make_unique<DefaultClientProofSource>();
      // Require the proof source to accept the local certificate and key.
      if (!proof->AddCertAndKey(
              {"*"},
              quiche::QuicheReferenceCountedPointer<ProofSource::Chain>(
                  new ProofSource::Chain(chain)),
              std::move(*private_key)))
        return nullptr;
      owner->client_crypto->set_proof_source(std::move(proof));
    }
    owner->client_helper = std::make_unique<Helper>(owner->clock);
    owner->client_alarms = std::make_unique<Alarms>(owner->clock);
    owner->alarms = owner->client_alarms.get();
    owner->client_writer = std::make_unique<Writer>(owner.get());
    owner->writer = owner->client_writer.get();
  }
  return owner;
}
// Create a client session and generation; let the public TLS stream start the
// handshake.
int rq_connect(rq_transport *owner, uint16_t port) {
  // Reject duplicate dials and exhausted generation counters.
  if (!owner || !port || owner->server || owner->client ||
      owner->next_generation == UINT64_MAX)
    return 0;
  owner->status = 0;
  uint8_t id[8];
  QuicRandom::GetInstance()->RandBytes(id, sizeof(id));
  const auto remote = QuicSocketAddress(QuicIpAddress::Loopback6(), port);
  auto connection = std::make_unique<QuicConnection>(
      QuicConnectionId(reinterpret_cast<const char *>(id), sizeof(id)),
      owner->local, remote, owner->client_helper.get(), owner->alarms,
      owner->writer, false, Perspective::IS_CLIENT,
      ParsedQuicVersionVector{ParsedQuicVersion::RFCv1()},
      owner->cid_generator);
  // Start IPv6 on the minimum path size. QUICHE can probe for larger
  // packets once the path supports them.
  connection->SetMaxPacketLength(Ipv6InitialPacketCapacity);
  // Give each outgoing link its own eight-byte routing ID on the shared socket.
  QuicRandom::GetInstance()->RandBytes(id, sizeof(id));
  connection->set_client_connection_id(
      QuicConnectionId(reinterpret_cast<const char *>(id), sizeof(id)));
  owner->client =
      std::make_unique<Session>(owner, connection.get(), nullptr, nullptr);
  connection.release();
  owner->client->peer_slot = 0;
  owner->peers[0] = owner->client.get();
  owner->generations[0] = ++owner->next_generation;
  owner->client->Start();
  return 1;
}

// Exactly one borrowed datagram from the caller's loopback socket.
void rq_packet_in(rq_transport *owner, const uint8_t *bytes, size_t length,
                  uint16_t port) {
  // Discard invalid datagrams before wrapping caller-owned memory.
  if (!length || length > DatagramCapacity || !port)
    return;
  const QuicSocketAddress remote(QuicIpAddress::Loopback6(), port);
  const QuicReceivedPacket packet(reinterpret_cast<const char *>(bytes), length,
                                  owner->clock.Now(), false);
  // Delegate listener routing and time-wait handling to QUICHE.
  if (owner->dispatcher)
    owner->dispatcher->ProcessPacket(owner->local, remote, packet);
  // Deliver a routed response only to a connected client session.
  else if (owner->client && owner->client->connection()->connected())
    owner->client->connection()->ProcessUdpPacket(owner->local, remote, packet);
}

// Snapshot an authenticated slot as an owner-scoped peer reference.
int rq_peer_at(rq_transport *owner, unsigned slot, rq_peer_ref *result) {
  // Keep pending and retiring sessions invisible to new callers.
  if (!owner || !result || slot >= owner->peer_capacity ||
      !owner->peers[slot] || owner->peer_closing[slot] ||
      !owner->peers[slot]->authenticated || owner->destroying)
    return 0;
  *result = {owner->owner_id, owner->generations[slot], slot};
  return 1;
}
// Defer a targeted close until the next safe processing turn.
int rq_close_peer(rq_transport *owner, const rq_peer_ref *peer) {
  auto *session = Peer(owner, peer);
  // A stale close must never affect the next slot occupant.
  if (!session)
    return 0;
  session->RequestClose();
  return 1;
}

// Pull contiguous bytes and distinguish EOF from a pending read.
int64_t rq_stream_read(void *pointer, uint8_t *bytes, size_t length) {
  auto *handle = static_cast<Handle *>(pointer);
  // Require a handle before consulting the borrowed stream.
  if (!handle)
    return -1;
  // A detached stream can still report previously observed EOF.
  if (!handle->stream)
    return handle->fin_received ? 0 : -1;
  iovec destination{bytes, length};
  const size_t size = handle->stream->Reader()->Readv(&destination, 1);
  // Deliver the last bytes before reporting FIN on a subsequent poll.
  if (size)
    return static_cast<int64_t>(size);
  return handle->fin_received ||
                 (handle->stream && handle->stream->Reader()->IsClosed())
             ? 0
             : -2;
}
// Accept at most one bounded chunk while QUICHE has send-buffer capacity.
int64_t rq_stream_write(void *pointer, const uint8_t *bytes, size_t length) {
  auto *handle = static_cast<Handle *>(pointer);
  // Reject writes after detachment or local FIN.
  if (!handle || !handle->stream || handle->write_done)
    return -1;
  // Signal backpressure without taking ownership of caller bytes.
  if (!handle->stream->CanWriteNewData())
    return -2;
  const size_t accepted = std::min(length, WriteChunk);
  handle->stream->WriteOrBufferData(
      absl::string_view(reinterpret_cast<const char *>(bytes), accepted), false,
      nullptr);
  return static_cast<int64_t>(accepted);
}

// Queue a single FIN after all buffered writes.
bool rq_stream_fin(void *pointer) {
  auto *handle = static_cast<Handle *>(pointer);
  // Prevent duplicate FIN submission or access to a detached stream.
  if (!handle || !handle->stream || handle->write_done)
    return false;
  handle->stream->WriteOrBufferData({}, true, nullptr);
  handle->write_done = true;
  return true;
}
} // namespace
