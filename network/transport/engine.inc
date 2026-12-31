// Copyright (c) 2026 ragnarox contributors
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
#include "absl/log/log.h"
#include "openssl/pem.h"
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
/* A null local address leaves source selection to the bound socket and routing
 * table. */
typedef int (*rq_send_cb)(void *, const uint8_t *, size_t, const uint8_t *local,
                          const uint8_t *peer, uint16_t peer_port);
// Admission belongs to one outstanding Accept, even if TLS finishes out of
// order.
constexpr unsigned IncomingLimit = 32;
constexpr unsigned HandshakeSeconds = 5;
enum { RQ_PEER_ACCEPTED, RQ_PEER_CLOSED };
uint64_t claim_accept(void *user);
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
  QuicTime Now() const override {
    const auto value = std::chrono::duration_cast<std::chrono::microseconds>(
                           std::chrono::steady_clock::now().time_since_epoch())
                           .count();
    return CreateTimeFromMicroseconds(static_cast<uint64_t>(value) + 1);
  }
  QuicTime ApproximateNow() const override { return Now(); }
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
  explicit Schedule(const Clock &value) : clock(value) {}
  const Clock &clock;
  std::multimap<int64_t, Alarm *> queue;
};
// Ordered cancellation removes retired alarms before their foreign owners die.
class Alarms final : public QuicAlarmFactory {
public:
  explicit Alarms(const Clock &clock)
      : state_(std::make_shared<Schedule>(clock)) {}
  QuicAlarm *CreateAlarm(QuicAlarm::Delegate *delegate) override;
  QuicArenaScopedPtr<QuicAlarm>
  CreateAlarm(QuicArenaScopedPtr<QuicAlarm::Delegate> delegate,
              QuicConnectionArena *arena) override;
  void Process();
  int64_t Next() const {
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
  Alarm(std::shared_ptr<Schedule> owner, QuicArenaScopedPtr<Delegate> delegate)
      : QuicAlarm(std::move(delegate)), owner_(std::move(owner)) {}
  ~Alarm() override { CancelImpl(); }
  void Run() {
    CancelImpl();
    Fire();
  }

protected:
  void SetImpl() override {
    CancelImpl();
    entry_ = owner_->queue.emplace(deadline().ToDebuggingValue(), this);
    armed_ = true;
  }
  void CancelImpl() override {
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

QuicAlarm *Alarms::CreateAlarm(QuicAlarm::Delegate *delegate) {
  return new Alarm(state_, QuicArenaScopedPtr<QuicAlarm::Delegate>(delegate));
}
QuicArenaScopedPtr<QuicAlarm>
Alarms::CreateAlarm(QuicArenaScopedPtr<QuicAlarm::Delegate> delegate,
                    QuicConnectionArena *arena) {
  if (arena)
    return arena->New<Alarm>(state_, std::move(delegate));
  return QuicArenaScopedPtr<QuicAlarm>(new Alarm(state_, std::move(delegate)));
}
void Alarms::Process() {
  for (unsigned count = 0; count < TurnBudget && !state_->queue.empty();
       ++count) {
    if (state_->queue.begin()->first > state_->clock.Now().ToDebuggingValue())
      break;
    state_->queue.begin()->second->Run();
  }
}

// Buffer allocation and entropy remain QUICHE/BoringSSL primitives.
class Helper final : public QuicConnectionHelperInterface {
public:
  explicit Helper(const Clock &clock) : clock_(clock) {}
  const QuicClock *GetClock() const override { return &clock_; }
  QuicRandom *GetRandomGenerator() override {
    return QuicRandom::GetInstance();
  }
  quiche::QuicheBufferAllocator *GetStreamSendBufferAllocator() override {
    return quiche::SimpleBufferAllocator::Get();
  }

private:
  const Clock &clock_;
};

// Legacy gQUIC CHLO is never accepted; this endpoint selects only RFCv1 TLS.
class CryptoHelper final : public QuicCryptoServerStreamBase::Helper {
  bool CanAcceptClientHello(const CryptoHandshakeMessage &,
                            const QuicSocketAddress &,
                            const QuicSocketAddress &,
                            const QuicSocketAddress &,
                            std::string *) const override {
    return false;
  }
};

// Canonical copied IP metadata uses the same IPv4-mapped representation as
// caller.
void CopyIp(const QuicIpAddress &ip, uint8_t bytes[16]) {
  std::memset(bytes, 0, 16);
  const std::string packed = ip.ToPackedString();
  if (packed.size() == 4) {
    bytes[10] = bytes[11] = 255;
    std::memcpy(bytes + 12, packed.data(), 4);
  } else if (packed.size() == 16) {
    std::memcpy(bytes, packed.data(), 16);
  }
}
QuicSocketAddress SocketAddress(const uint8_t bytes[16], uint16_t port,
                                bool ipv6) {
  QuicIpAddress ip;
  ip.FromPackedString(reinterpret_cast<const char *>(bytes + (ipv6 ? 0 : 12)),
                      ipv6 ? 16 : 4);
  return QuicSocketAddress(ip, port);
}

// One monotonic owner identity per endpoint, on the shared dispatcher thread.
thread_local uint64_t next_owner = 0;
std::once_flag logging;
} // namespace

// All callback records are scalar or owned by this stable endpoint. Session and
// stream destruction run before these records and before the caller's caller
// owner.
struct rq_transport {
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
  ~rq_transport();
  void Process();
  void Notify();
  bool Admit(Session *session);
  void Retire(Session *session);
};

namespace {
// Synchronous public verifier delegates identity policy without retaining DER
// spans.
class Verifier final : public ProofVerifier {
public:
  explicit Verifier(rq_transport *owner) : owner_(owner) {}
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
  QuicAsyncStatus
  VerifyCertChain(const std::string &, uint16_t,
                  const std::vector<absl::string_view> &certs,
                  const std::string &, const std::string &,
                  const ProofVerifyContext *, std::string *error,
                  std::unique_ptr<ProofVerifyDetails> *, uint8_t *alert,
                  std::unique_ptr<ProofVerifierCallback>) override {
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
  explicit Writer(rq_transport *owner) : owner_(owner) {}
  WriteResult WritePacket(const char *bytes, size_t length,
                          const QuicIpAddress &self,
                          const QuicSocketAddress &peer, PerPacketOptions *,
                          const QuicPacketWriterParams &) override {
    if (length > DatagramCapacity)
      return WriteResult(WRITE_STATUS_MSG_TOO_BIG, EMSGSIZE);
    if (blocked_ || attempts_ >= TurnBudget) {
      blocked_ = true;
      return WriteResult(WRITE_STATUS_BLOCKED, EAGAIN);
    }
    uint8_t address[16], source[16];
    CopyIp(peer.host(), address);
    // Some sends have no concrete local IP. Wildcard listeners use it when
    // available.
    const bool have_source = self.IsInitialized() &&
                             self != QuicIpAddress::Any4() &&
                             self != QuicIpAddress::Any6();
    if (have_source)
      CopyIp(self, source);
    ++attempts_; // Hard errors also consume bounded work on shared and
                 // time-wait writers.
    const int error = owner_->send(
        owner_->user, reinterpret_cast<const uint8_t *>(bytes), length,
        have_source ? source : nullptr, address, peer.port());
    if (error == EAGAIN || error == EWOULDBLOCK || error == EINTR) {
      blocked_ = true;
      return WriteResult(WRITE_STATUS_BLOCKED, error);
    }
    // A destination or path failure belongs to the connection attempting this
    // write.
    if (error == EMSGSIZE)
      return WriteResult(WRITE_STATUS_MSG_TOO_BIG, error);
    if (error != 0)
      return WriteResult(WRITE_STATUS_ERROR, error);
    return WriteResult(WRITE_STATUS_OK, static_cast<int>(length));
  }
  bool IsWriteBlocked() const override { return blocked_; }
  void SetWritable() override {
    blocked_ = false;
    attempts_ = 0;
  }
  std::optional<int> MessageTooBigErrorCode() const override {
    return EMSGSIZE;
  }
  QuicByteCount GetMaxPacketSize(const QuicSocketAddress &) const override {
    return 1472;
  }
  bool SupportsReleaseTime() const override { return false; }
  bool IsBatchMode() const override { return false; }
  bool SupportsEcn() const override { return false; }
  QuicPacketBuffer GetNextWriteLocation(const QuicIpAddress &,
                                        const QuicSocketAddress &) override {
    return {nullptr, nullptr};
  }
  WriteResult Flush() override { return WriteResult(WRITE_STATUS_OK, 0); }

private:
  rq_transport *owner_;
  bool blocked_ = false;
  unsigned attempts_ = 0;
};

// No legacy proof or application state is used by this TLS-only client.
class ProofHandler final : public QuicCryptoClientStream::ProofHandler {
  void OnProofValid(const QuicCryptoClientConfig::CachedState &) override {}
  void OnProofVerifyDetailsAvailable(const ProofVerifyDetails &) override {}
  bool OnCertificateRequested(const std::vector<std::string> &) override {
    return false;
  }
};

// A session owns QUICHE state; its endpoint owns the separate native handles.
class Session final : public QuicSession {
public:
  Session(rq_transport *owner, QuicConnection *connection, Visitor *visitor,
          QuicCompressedCertsCache *cache);
  ~Session() override;
  const QuicCryptoStream *GetCryptoStream() const override {
    return crypto_.get();
  }
  QuicCryptoStream *GetMutableCryptoStream() override { return crypto_.get(); }
  std::vector<std::string> GetAlpnsToOffer() const override {
    return owner->alpns;
  }
  std::vector<absl::string_view>::const_iterator
  SelectAlpn(const std::vector<absl::string_view> &offered) const override {
    for (const auto &supported : owner->alpns) {
      auto match = std::find(offered.begin(), offered.end(), supported);
      if (match != offered.end())
        return match;
    }
    return offered.end();
  }
  void OnAlpnSelected(absl::string_view selected) override {
    protocol.assign(selected);
  }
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
  bool ShouldKeepConnectionAlive() const override { return false; }
  void OnTlsHandshakeComplete() override;
  void OnConnectionClosed(const QuicConnectionCloseFrame &frame,
                          ConnectionCloseSource source) override {
    QuicSession::OnConnectionClosed(frame, source);
    owner->Retire(this);
  }
  void Start() {
    if (client_stream_)
      client_stream_->CryptoConnect();
  }
  Handle *TryOpen();
  void SettleHandshake();
  void RequestClose() { close_pending = true; }
  std::string PeerDer() const;
  rq_transport *owner;
  std::string protocol;
  bool authenticated = false, close_pending = false, retired = false;
  int peer_slot = -1;
  uint64_t reservation = 0;
  bool handshake_pending = false;

protected:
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
  Stream(QuicStreamId id, Session *session, Handle *handle)
      : QuicStream(id, session, false, BIDIRECTIONAL), handle_(handle) {
    handle_->stream = this;
    sequencer()->set_level_triggered(true);
  }
  ~Stream() override { Detach(); }
  QuicStreamSequencer *Reader() { return sequencer(); }
  void OnDataAvailable() override {}
  void OnCanWriteNewData() override {}
  void OnFinRead() override {
    if (handle_)
      handle_->fin_received = true;
    QuicStream::OnFinRead();
  }
  void OnStreamReset(const QuicRstStreamFrame &frame) override {
    if (handle_) {
      handle_->peer_reset = frame.ietf_error_code;
    }
    QuicStream::OnStreamReset(frame);
  }
  bool OnStopSending(QuicResetStreamError error) override {
    if (handle_) {
      handle_->peer_stop = error.ietf_application_code();
    }
    return QuicStream::OnStopSending(error);
  }
  // Keep the handle attached to zombies until the last outstanding ACK.
  void OnWriteSideInDataRecvdState() override {
    if (handle_ && fin_sent())
      handle_->delivered = true;
  }

private:
  void Detach() {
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
  if (owner->server) {
    crypto_ = CreateCryptoServerStream(owner->server_crypto.get(), cache, this,
                                       &crypto_helper_);
    reservation = claim_accept(owner->user);
    handshake_pending = true;
    ++owner->handshakes;
    if (!reservation)
      close_pending = true;
  } else {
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
  if (!retired)
    owner->Retire(this);
  for (auto &handle : owner->handles) {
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
  if (!chain || sk_CRYPTO_BUFFER_num(chain) != 1)
    return {};
  const auto *leaf = sk_CRYPTO_BUFFER_value(chain, 0);
  const size_t size = CRYPTO_BUFFER_len(leaf);
  if (!size || size > 8192)
    return {};
  return std::string(reinterpret_cast<const char *>(CRYPTO_BUFFER_data(leaf)),
                     size);
}

// Only the reservation that started this handshake may receive its result.
void Session::SettleHandshake() {
  if (!handshake_pending)
    return;
  handshake_pending = false;
  --owner->handshakes;
  if (!authenticated && reservation)
    fail_accept(owner->user, reservation);
}

// Finish QUICHE TLS bookkeeping before admission; refusals close on a later
// safe turn.
void Session::OnTlsHandshakeComplete() {
  QuicSession::OnTlsHandshakeComplete();
  if (owner->server) {
    const bool accepted =
        !retired && !close_pending && reservation && owner->Admit(this);
    SettleHandshake();
    if (!accepted) {
      close_pending = true;
      return;
    }
  } else {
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
  explicit Versions(rq_transport *owner)
      : QuicVersionManager({ParsedQuicVersion::RFCv1()}), owner_(owner) {
    RefilterSupportedVersions();
  }

protected:
  void RefilterSupportedVersions() override {
    QuicVersionManager::RefilterSupportedVersions();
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
  Dispatcher(rq_transport *owner, std::unique_ptr<Helper> helper,
             std::unique_ptr<Alarms> alarms)
      : QuicDispatcher(&owner->config, owner->server_crypto.get(),
                       owner->versions.get(), std::move(helper),
                       std::make_unique<CryptoHelper>(), std::move(alarms), 8,
                       owner->cid_generator),
        owner_(owner) {}

protected:
  QuicPacketFate
  ValidityChecksOnFullChlo(const ReceivedPacketInfo &,
                           const ParsedClientHello &) const override {
    return owner_->handshakes >= IncomingLimit ||
                   owner_->sessions.size() >=
                       owner_->peer_capacity + IncomingLimit
               ? kFateDrop
               : kFateProcess;
  }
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
  while (slot < peer_capacity && peers[slot])
    ++slot;
  const std::string der = session->PeerDer();
  bool allowed = slot < peer_capacity && next_generation != UINT64_MAX;
  if (allowed && admission)
    allowed =
        !der.empty() && !session->protocol.empty() &&
        admission(user, session->reservation, slot,
                  reinterpret_cast<const uint8_t *>(der.data()), der.size(),
                  reinterpret_cast<const uint8_t *>(session->protocol.data()),
                  session->protocol.size()) == 1;
  if (!allowed)
    return false;
  session->authenticated = true;
  session->peer_slot = static_cast<int>(slot);
  peers[slot] = session;
  generations[slot] = ++next_generation;
  status = 1;
  if (peer)
    peer(user, slot, RQ_PEER_ACCEPTED,
         reinterpret_cast<const uint8_t *>(der.data()), der.size());
  return true;
}

// Mark a generation closing; its final peer notification waits for
// stream-handle retirement.
void rq_transport::Retire(Session *session) {
  if (session->retired)
    return;
  session->retired = true;
  session->SettleHandshake();
  if (session->peer_slot >= 0)
    peer_closing[session->peer_slot] = true;
  if (!server)
    status = -1;
}

// Rotate ready streams; reserve a separate budget so busy readers cannot starve
// peer retirement.
void rq_transport::Notify() {
  unsigned budget = TurnBudget;
  size_t remaining = handles.size();
  while (remaining-- && budget && !handles.empty()) {
    // Rotate stable heap handles so one permanently ready peer cannot
    // consume every callback turn ahead of later peers.
    auto current = handles.begin();
    Handle *handle = current->get();
    if (!handle->announced && handle->stream && handle->session &&
        handle->session->authenticated) {
      handle->peer_slot = handle->session->peer_slot;
      handle->generation = generations[handle->peer_slot];
      handle->announced = true;
      --budget;
      stream(user, handle, 0);
    }
    if (handle->closing && (!handle->announced || budget)) {
      if (handle->announced) {
        --budget;
        stream(user, handle, 3);
      }
      handles.erase(current);
    } else {
      handles.splice(handles.end(), handles, current);
    }
  }
  unsigned retire_budget = TurnBudget;
  for (unsigned slot = 0; slot < peer_capacity; ++slot) {
    if (peer_closing[slot]) {
      if (!retire_budget)
        break;
      bool pending = false;
      for (const auto &handle : handles) {
        if (handle->peer_slot == static_cast<int>(slot) &&
            handle->generation == generations[slot] && handle->announced) {
          pending = true;
          break;
        }
      }
      if (pending)
        continue;
      --retire_budget;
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
  if (processing || destroying)
    return;
  struct ProcessingGuard {
    bool &flag;
    ~ProcessingGuard() { flag = false; }
  } guard{processing};
  processing = true;
  writer->SetWritable();
  if (dispatcher) {
    dispatcher->ProcessBufferedChlos(8);
    dispatcher->OnCanWrite();
  }
  if (client && client->connection()->connected() && !writer->IsWriteBlocked())
    client->connection()->OnCanWrite();
  alarms->Process();
  const std::vector<Session *> snapshot(sessions.begin(), sessions.end());
  for (auto *session : snapshot) {
    if (!sessions.count(session))
      continue;
    if (session->close_pending && session->connection()->connected())
      session->connection()->CloseConnection(
          QUIC_NO_ERROR, "local close",
          ConnectionCloseBehavior::SEND_CONNECTION_CLOSE_PACKET);
  }
  Notify();
  if (client && client->retired && client->peer_slot >= 0 &&
      !peers[client->peer_slot])
    client.reset();
}

// Send a best-effort close before the owning socket goes away. Keep all
// callback storage alive until QUICHE has finished destroying its streams.
rq_transport::~rq_transport() {
  destroying = true;
  if (writer)
    writer->SetWritable();
  for (auto it = sessions.begin(); it != sessions.end();) {
    auto *session = *it++;
    if (session->connection()->connected())
      session->connection()->CloseConnection(
          QUIC_NO_ERROR, "endpoint shutdown",
          ConnectionCloseBehavior::SEND_CONNECTION_CLOSE_PACKET);
  }
  dispatcher.reset();
  client.reset();
  // Native final callbacks have no per-turn budget during explicit teardown.
  for (auto &handle : handles) {
    if (handle->announced)
      stream(user, handle.get(), 3);
  }
  handles.clear();
}
std::unique_ptr<rq_transport>
make_engine(bool server, uint16_t port, const std::string &cert,
            const std::string &key, const std::vector<std::string> &names,
            void *user, rq_verify_cb verify, rq_send_cb send,
            rq_stream_cb stream) {
  if (next_owner == UINT64_MAX)
    return {};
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
  uint8_t loopback[16]{};
  loopback[15] = 1;
  owner->local = SocketAddress(loopback, port, true);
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
  if (!private_key)
    return {};
  if (server) {
    auto proof = ProofSourceX509::Create(
        quiche::QuicheReferenceCountedPointer<ProofSource::Chain>(
            new ProofSource::Chain(chain)),
        std::move(*private_key));
    if (!proof)
      return nullptr;
    uint8_t secret[32];
    QuicRandom::GetInstance()->RandBytes(secret, sizeof(secret));
    owner->server_crypto = std::make_unique<QuicCryptoServerConfig>(
        absl::string_view(reinterpret_cast<const char *>(secret),
                          sizeof(secret)),
        QuicRandom::GetInstance(), std::move(proof),
        KeyExchangeSource::Default(), std::make_unique<Verifier>(owner.get()));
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
    owner->client_crypto = std::make_unique<QuicCryptoClientConfig>(
        std::make_unique<Verifier>(owner.get()));
    owner->client_crypto->set_tls_signature_algorithms(
        "ed25519:ecdsa_secp256r1_sha256");
    {
      auto proof = std::make_unique<DefaultClientProofSource>();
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
int rq_connect_address(rq_transport *owner, const uint8_t *address,
                       uint16_t port) try {
  if (!owner || !address || !port || owner->server || owner->client ||
      owner->next_generation == UINT64_MAX)
    return 0;
  owner->status = 0;
  uint8_t id[8];
  QuicRandom::GetInstance()->RandBytes(id, sizeof(id));
  const auto remote = SocketAddress(address, port, true);
  auto connection = std::make_unique<QuicConnection>(
      QuicConnectionId(reinterpret_cast<const char *>(id), sizeof(id)),
      owner->local, remote, owner->client_helper.get(), owner->alarms,
      owner->writer, false, Perspective::IS_CLIENT,
      ParsedQuicVersionVector{ParsedQuicVersion::RFCv1()},
      owner->cid_generator);
  // Start IPv6 on the minimum path size. QUICHE can probe for larger
  // packets once the path supports them.
  if (remote.host().Normalized().IsIPv6())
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
} catch (const std::exception &error) {
  ABSL_LOG(ERROR) << "rq_connect_address failed: " << error.what();
  return 0;
}
// Dial the profile family loopback endpoint through the common address path.
int rq_connect(rq_transport *owner, uint16_t port) {
  if (!owner)
    return 0;
  uint8_t address[16]{};
  address[15] = 1;
  return rq_connect_address(owner, address, port);
}
// Dispatch one borrowed datagram synchronously with the receiving endpoint's
// concrete IP.
static void ProcessDatagram(rq_transport *owner, const uint8_t *bytes,
                            size_t length, const QuicSocketAddress &local,
                            const QuicSocketAddress &remote) {
  const QuicReceivedPacket packet(reinterpret_cast<const char *>(bytes), length,
                                  owner->clock.Now(), false);
  if (owner->dispatcher)
    owner->dispatcher->ProcessPacket(local, remote, packet);
  else if (owner->client && owner->client->connection()->connected())
    owner->client->connection()->ProcessUdpPacket(local, remote, packet);
}

// Fixed bind addresses need no per-packet interface metadata.
int rq_packet_in_address(rq_transport *owner, const uint8_t *bytes,
                         size_t length, const uint8_t *source,
                         uint16_t port) try {
  if (!owner || !bytes || !source || !length || length > DatagramCapacity)
    return -1;
  const auto remote = SocketAddress(source, port, true);
  ProcessDatagram(owner, bytes, length, owner->local, remote);
  return 0;
} catch (const std::exception &error) {
  ABSL_LOG(ERROR) << "rq_packet_in_address failed: " << error.what();
  return -1;
}
int rq_packet_in(rq_transport *owner, const uint8_t *bytes, size_t length,
                 uint16_t port) {
  if (!owner)
    return -1;
  uint8_t address[16]{};
  address[15] = 1;
  return rq_packet_in_address(owner, bytes, length, address, port);
}
int rq_peer_at(rq_transport *owner, unsigned slot, rq_peer_ref *result) {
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
  if (!session)
    return 0;
  session->RequestClose();
  return 1;
}
int64_t rq_stream_read(void *pointer, uint8_t *bytes, size_t length) try {
  auto *handle = static_cast<Handle *>(pointer);
  if (!handle)
    return -1;
  if (!handle->stream)
    return handle->fin_received ? 0 : -1;
  iovec destination{bytes, length};
  const size_t size = handle->stream->Reader()->Readv(&destination, 1);
  if (size)
    return static_cast<int64_t>(size);
  return handle->fin_received ||
                 (handle->stream && handle->stream->Reader()->IsClosed())
             ? 0
             : -2;
} catch (const std::exception &error) {
  ABSL_LOG(ERROR) << "rq_stream_read failed: " << error.what();
  return -1;
}
// Accept at most one bounded chunk while QUICHE has send-buffer capacity.
int64_t rq_stream_write(void *pointer, const uint8_t *bytes,
                        size_t length) try {
  auto *handle = static_cast<Handle *>(pointer);
  if (!handle || !handle->stream || handle->write_done)
    return -1;
  if (!handle->stream->CanWriteNewData())
    return -2;
  const size_t accepted = std::min(length, WriteChunk);
  handle->stream->WriteOrBufferData(
      absl::string_view(reinterpret_cast<const char *>(bytes), accepted), false,
      nullptr);
  return static_cast<int64_t>(accepted);
} catch (const std::exception &error) {
  ABSL_LOG(ERROR) << "rq_stream_write failed: " << error.what();
  return -1;
}
bool rq_stream_fin(void *pointer) {
  auto *handle = static_cast<Handle *>(pointer);
  if (!handle || !handle->stream || handle->write_done)
    return false;
  handle->stream->WriteOrBufferData({}, true, nullptr);
  handle->write_done = true;
  return true;
}
} // namespace
