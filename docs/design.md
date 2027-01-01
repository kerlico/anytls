# AnyTLS Design

[English](design.md) · [简体中文](zh/design.md)

## 1. Scope

`kerlico/anytls` provides the AnyTLS inbound and `make_anytls_landing` dialer for [Kerlico](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md). Both roles accept `anytls`.

Both roles multiplex streams over TLS 1.2/1.3 or ShadowTLS v1/v2/v3. The inbound accepts sing UDP over TCP (UoT) v1 and v2 and supports transparent ShadowTLS fallback to a handshake server. The landing uses UoT v2 for UDP and accepts a custom CA, SNI and ALPN. ShadowTLS v0, bare plaintext connections, mKCP and WebSocket are unsupported.

## 2. Interoperability

The references are the AnyTLS protocol used by anytls-go, mihomo and sing-box and the ShadowTLS v3 specification. `tests/anytls.cpp` implements clients for the baseline wire format, split authentication, v2 negotiation, concurrent streams and UoT. `test_shadowtls_all_versions` pairs a Kerlico landing with an inbound for each of v1, v2 and v3 and verifies TCP, UDP and fallback for ordinary TLS clients.

## 3. Architecture

```mermaid
flowchart TB
    CLI["external AnyTLS client"]
    subgraph IN["src/anytls.cpp · AnyTlsInbound"]
        CARRIER["carrier: TLS (BoringSSL)<br/>or ShadowTLS"]
        AUTH["sha256(password) auth<br/>+ padding"]
        SESS["session: many streams,<br/>frames multiplexed"]
    end
    ST["src/shadowtls.hpp<br/>src/shadowtls.cpp"]
    WIRE["src/wire.hpp<br/>src/wire.cpp<br/>frame codec + UoT"]
    OUT["kerlico-outbound (SDK)"]
    LAND["src/landing.cpp<br/>make_anytls_landing"]
    RING["src/byte_ring.hpp"]
    HS["handshake server<br/>(ShadowTLS fallback)"]
    RMT["remote AnyTLS server"]
    CLI --> CARRIER
    CARRIER -->|"ShadowTLS mode"| ST
    ST -->|"fallback"| HS
    CARRIER --> AUTH --> SESS --> WIRE
    SESS -- "Handoff per stream" --> OUT
    OUT --> LAND --> RMT
    SESS & LAND --> RING
    LAND --> WIRE
    SESS --> REACTOR["src/relay_reactor.cpp<br/>epoll / kqueue"]
```

The handshake server participates in the outer ShadowTLS exchange. Only `kerlico-outbound` dials the requested destination.

| File | Role |
| --- | --- |
| `src/anytls.cpp`, `src/anytls.hpp` | `AnyTlsInbound`, carrier setup, authentication, multiplexing, users |
| `src/landing.cpp` | `make_anytls_landing`, client sessions, stream opening and carrier reuse |
| `src/byte_ring.hpp` | Bounded receive buffers shared by inbound and landing streams |
| `src/wire.cpp`, `src/wire.hpp` | Frame codec and UoT v1/v2 encapsulation (`kerlico::anytls_internal`) |
| `src/shadowtls.cpp`, `src/shadowtls.hpp` | ShadowTLS v1/v2/v3 handshake relay, SNI checks and v2/v3 HMAC authentication (`kerlico::anytls_internal`) |
| `src/relay_reactor.hpp`, `src/relay_reactor.cpp` | `AnyTlsRelayReactor` manages native TCP and UDP descriptors |
| `src/module.cpp` | `kerlico::modules::anytls()` parses inbound and landing JSON |

## 4. Wire format

| Message | Fields in wire order |
| --- | --- |
| Authentication | `sha256(password)[32]`, `padding0-len(BE16)`, zero padding |
| Frame | `command(u8)`, `streamId(BE32)`, `length(BE16)`, `data[length]` |
| First `CmdPsh` bytes | SOCKS-style target (`ATYP + addr + port`), then payload |

`CmdSettings` precedes the first `CmdSyn`. Streams carry `CmdPsh` data and use `CmdFin` to close one direction. Version 2 adds `CmdServerSettings` and `CmdSynAck`. Other commands include `CmdWaste`, `CmdAlert`, `CmdUpdatePaddingScheme`, `CmdHeartRequest` and `CmdHeartResponse`.

UoT v1 uses `sp.udp-over-tcp.arpa` or `sp.v1.udp-over-tcp.arpa`. UoT v2 uses `sp.v2.udp-over-tcp.arpa` and supports a fixed destination or an address per datagram. ShadowTLS relays the outer TLS handshake to a real server. Versions 2 and 3 authenticate the outer stream independently of the AnyTLS password.

## 5. Handshake and session lifecycle

```mermaid
sequenceDiagram
    participant C as Client
    participant I as AnyTlsInbound
    participant HS as Handshake server
    participant O as Outbound
    participant T as Target
    C->>I: TLS or ShadowTLS handshake
    opt ShadowTLS
        I->>HS: Relay handshake
        HS-->>I: TLS handshake records
    end
    alt ShadowTLS fallback
        I->>HS: Relay client bytes
    else AnyTLS carrier
        C->>I: sha256(password) and padding
        alt Valid user
            C->>I: CmdSettings
            loop Streams
                C->>I: CmdSyn then CmdPsh with target
                I->>O: Handoff(tag, user, target, stream)
                O->>T: Dial
                I-->>C: CmdSynAck for v2
                C->>I: Data, heartbeats and padding
                I-->>C: Multiplexed frames
            end
        else Authentication failed
            I->>I: Close carrier
        end
    end
```

ShadowTLS decides whether to fall back before handing the connection to AnyTLS. A failed AnyTLS login after that handoff closes the carrier.

```mermaid
stateDiagram-v2
    [*] --> CarrierHandshake
    CarrierHandshake --> Fallback : ShadowTLS fallback
    Fallback --> [*] : relay ends
    CarrierHandshake --> AuthWait
    AuthWait --> [*] : invalid password
    AuthWait --> Session : user authenticated
    Session --> Session : stream opens or closes
    Session --> Heartbeat : CmdHeartRequest
    Heartbeat --> Session : CmdHeartResponse
    Session --> [*] : carrier closes or protocol error
```

Streams share the authenticated session. An ordinary stream close leaves sibling streams open.

A listener that cannot start its accept thread releases its socket, stop pipe and TLS or ShadowTLS state before reporting failure. The same node can retry. Connection and non-adopted substream tasks run on a bounded joinable `CompactThread` pool (`256` concurrent carrier connections and `512` concurrent substream dial/relay tasks, keeping up to `32` idle workers warm), and pooled landing reader loops also run on joinable `CompactThread`s.

Each server session allows `256` active streams. Excess `CmdSyn` requests receive `CmdFin`, preceded by `CmdSynAck` for v2. Each non-connect UoT stream allows `128` destinations. Reusing an active stream ID in `CmdSyn` causes `CmdAlert` and immediate session teardown.

The inbound publishes a worker count only after the launch succeeds, under the mutex that workers take to retire. A failed connection launch closes the accepted socket. A failed substream launch retires only that TCP stream or UoT target, leaving sibling streams usable. A failed UoT target can be recreated on the next datagram.

On shutdown, the SDK `StopPipe` wakes the accept thread even on platforms where a listening socket rejects `shutdown`. Both descriptors in the poll set stay open until the thread joins. Only then does the inbound interrupt active handshakes and sessions, wait for `active_workers_` to reach zero, and join every pooled `CompactThread`.

The landing sends at most one `CmdFin` per stream. TCP `close_write()` preserves queued replies. UoT `close_write()` discards unread datagrams and wakes the reader. Both `abort()` and destruction remove the stream from the session, but only destruction releases its pool slot.

The peer can receive `CmdSynAck` before the reactor adopts a newly connected TCP target. If the session is closing, the stream has retired or its ID has been reused, the dial worker takes ownership and closes that socket immediately. It skips the blocking relay. A peer `CmdFin` alone only ends uplink and still allows target replies.

## 6. Data plane

```mermaid
flowchart TB
    C["TLS 1.3"] --> AEAD["Direct RX EVP_AEAD_CTX<br/>in place, no ssl_mutex_"] --> R["FrameReader per session"]
    O["TLS 1.2 or ShadowTLS"] --> R
    R --> V["Complete frame view"]
    V -->|"Adopted TCP"| UP["Nonblocking send()<br/>ContiguousByteRing on spill"]
    V -->|"Adopted UoT"| UUDP["Zero-copy parse and cached leg<br/>inline send()"]
    V -->|"Landing or fallback"| Q["Bounded stream queue"]
    S["AnyTlsRelayReactor<br/>4 lazy shards"] -->|"readv / recv into cork_buf_"| P["TransportIo batch<br/>up to 4 records"]
    P --> TX["TLS 1.3 send() or ShadowTLS v3 sendmsg()"]
```

Both inbound and pooled landing sessions read complete frames through `FrameReader`. Its 16 KiB initial buffer accepts several frames or one full TLS plaintext record. Only an incomplete frame compacts and a larger frame grows once to `7 + 65,535` bytes (64-byte aligned).

Completed TLS 1.3 connections (`0x1301`, `0x1302`, `0x1303`) flush any deferred server `NewSessionTicket` records, extract traffic secrets and sequence numbers via BoringSSL, drain residual memory-BIO bytes, and free `SSL*` and both memory BIOs. Thereafter RX and TX run on cache-line-separated inline `EVP_AEAD_CTX` states (`rx_tls13_` is single-reader-only with zero mutexes, `tx_tls13_` is guarded solely by `write_mutex_` and seals up to 4 records into one `send`). Client-only `NewSessionTicket` messages, RFC 8446 `KeyUpdate` boundaries, and `close_notify` / `user_canceled` alerts are enforced strictly in order. TLS 1.2 stays on `SSL*` + `BIO_s_mem`.

Native TCP and UDP targets opened by `Outbound::dial_native` are adopted onto `AnyTlsRelayReactor` (`4` lazy `1 MiB`-stack `CompactThread` shards pinned by `SessionTable*`, using `epoll` on Linux and `kqueue` on macOS/BSD).

Each shard’s `Poller` owns its poll descriptor and wake pipe until the worker joins. Token `0` identifies the command pipe. Other tokens identify registrations, so a late command cannot affect a new flow that reuses a descriptor. The shard flushes the last data batch before sending `CmdFin`.

Adopted TCP streams drain `initial_uplink` + pre-adoption queue under `table->mutex` -> `mutex_` -> `Shard::mu_`, write uplink directly to `target_fd` (spilling into `ContiguousByteRing` on `EAGAIN`, deferring `SHUT_WR` on peer `CmdFin` until the spill empties), and emit per-direction `CmdFin` once on target EOF. Downlink reads use `readv` directly into `TransportIo::cork_buf_` with 7-byte header gaps (`cork_recv_tcp`) and `recv` directly into `cork_buf_` when `kqueue` reports `ev.data <= max_dgram` (`cork_recv_udp`).

Adopted UoT legs send uplink datagrams inline without `std::vector` allocations or condition-variable wakeups. Connect-mode UoT streams cache `uot_connect_leg` with an atomic `closed_flag_` and `accounts_epoch_` check.

Teardown sets `table->closing = true` under `table->mutex`, synchronously prunes the pinned shard (`close_owner_sync`), and releases `cork_buf_` after `session_loop` returns (never inside `close()`). Task captures are destroyed before `active_workers_` decrements so post-stop descriptor counts recover immediately.

ShadowTLS v3 configures `TransportIo` with `max_psh_data_ = 16,373` so each `7 + 16,373 = 16,380 B` frame plus the 4-byte HMAC-SHA1 tag fits in a single `16,384 B` TLS ApplicationData record without spilling a 13-byte extra record. `ShadowTlsV3Transport::write_locked` batches up to 4 outer records per `sendmsg`, `HmacSha1` uses pre-keyed POD `SHA_CTX` pairs, and `PlainTcpTransport` / `ShadowTlsV{2,3}Transport` use lazy `AlignedRawBuf` RX buffers. Stream, account, and non-connect UoT tables use `FlatHashMap` with MRU caches. `uniform_random_below` uses a `thread_local` ChaCha20 buffer, and `make_anytls_landing` caches its client `SSL_CTX`.

Landing streams and fallback paths retain blocking `read()`/`write()` queues (TCP rings grow 4 KiB → 4 MiB). `AnyTlsTcpStream::close_write()` emits `CmdFin` and closes only the outgoing write half while preserving incoming `read()` until peer `CmdFin` or `abort()`. Once carrier authentication finishes, TLS 1.2/1.3 and ShadowTLS v1/v2/v3 transports all enter `steady_idle_mode_` so `30 s` `SO_RCVTIMEO` slices retry across active pure-downlink or pure-uplink transfers up to the `300 s` bidirectional idle limit. Per-stream overflow retires only the offending stream.

## 7. Configuration

`src/module.cpp` accepts a comma-separated string or an array of strings for each list. Inbound users supply `email` and `password` (alias `pass`).

**Inbound settings.** TLS is the default. Setting `security` to `"shadowtls"`, providing `shadowtls` or specifying a nonempty top-level `handshakeServer` or `target` selects ShadowTLS. The module reads ShadowTLS fields from the `shadowtls` object if present, otherwise directly from `settings`.

| Key | Type | Default | Alias | Notes |
| --- | --- | --- | --- | --- |
| `certificate` | string | required for TLS | `certificateFile` | Inline PEM or file path |
| `privateKey` | string | required for TLS | `keyFile` | Inline PEM or file path |
| `security` | string | — | — | `"shadowtls"` selects ShadowTLS |
| `shadowtls` | object | — | — | Nested carrier settings |
| `version` | number | `3` | `shadowTlsVersion` | `1`, `2` or `3`. The alias is top-level. |
| `password` | string | `""` | `shadowTlsPassword` | v2/v3 require this or `passwords`. Top-level fallbacks are `handshakePassword` and `shadowTlsPassword`. |
| `passwords` | list | `[]` | — | Additional outer passwords |
| `handshakeServer` | string | required | `target` | Host or `host:port`. Falls back to top-level values. |
| `handshakePort` | number | `443` | — | Used when the host omits the port |
| `strictSni` | list | `[]` | `serverNames` | SNI allowlist for v1/v2/v3 |

**Landing settings.** A `shadowtls` object takes priority. Without it, providing `shadowTlsVersion` or setting `security` to `"shadowtls"` enables the flat form. Otherwise the landing uses TLS.

| Key | Type | Default | Alias | Notes |
| --- | --- | --- | --- | --- |
| `password` | string | required | `pass` | AnyTLS password |
| `serverName` | string | `""` | `sni` | Defaults to the landing address |
| `insecure` | bool | `false` | — | `true` skips certificate verification |
| `ca` | string | `""` | `caCertificate` | Inline PEM or file path |
| `alpn` | list | `[]` | — | ALPN protocols |
| `security` | string | — | — | Flat form selector |
| `shadowtls` | object | — | — | Nested carrier settings |
| `shadowtls.version` | number | `3` | `shadowTlsVersion` | Versions 1, 2 and 3 |
| `shadowtls.password` | string | required for v2/v3 | `shadowtls.pass` | Flat keys are `shadowTlsPassword` and `handshakePassword` |
| `shadowtls.serverName` | string | `""` | `shadowtls.sni` | Flat key `shadowTlsServerName`. Defaults to `serverName`. |

## 8. Security notes

- Plain TLS authentication failures close the carrier. ShadowTLS can transparently forward ordinary TLS clients to the handshake server. Version 1 checks the full 32-byte AnyTLS authentication digest before switching; shorter or unmatched payloads fall back to the handshake server. After the switch, v1 carries AnyTLS bytes directly over TCP.
- ShadowTLS v3 checks authenticated `ClientHello` digests of `(client_random, session_id)` against `ShadowTlsReplayCache` (`16,384` entries, sliding `1 h` window). Replays fall back without v3 tags.
- ShadowTLS v2 clients remove `"h2"` from `ClientHello` ALPN and default to `"http/1.1"`. The server briefly holds TLS 1.3 `ClientFinished` while checking the next record for the 8-byte transcript HMAC proof. This keeps unsolicited `NewSessionTicket` and `SETTINGS` records from the HTTP/2 handshake server out of authenticated v2 streams.
- `CmdUpdatePaddingScheme` permits at most `4 KiB` of text, `64` lines, `stop <= 64`, `16` intervals per packet (`128` total), `256 KiB` per padded packet and `1 MiB` of cumulative padding. Malformed or oversized updates terminate the client session.
- Keep `shadowtls.password`, `shadowtls.passwords`, user passwords and landing credentials out of logs, API responses and errors. The inbound authenticates and hands off flows. Its handshake-server relay forwards only the outer carrier.

## 9. Testing

The `anytls` test executable covers the following cases.

| Area | Coverage |
| --- | --- |
| Wire format | Wire client with TLS, SHA-256 authentication and framing |
| Session | split auth, `CmdWaste`, hearts, v2 negotiation, concurrent streams, UoT v1/v2, IPv6 |
| TLS landing | repeated `close_write()` preserves downlink and repeated `abort()` leaves sibling streams usable, inbound ↔ landing over TLS (TCP, UoT v2 UDP, CA verify, large transfers, wrong password, node → outbound landing → node) |
| ShadowTLS | `test_shadowtls_all_versions` checks v1/v2/v3 landing TCP and UDP, TLS 1.2/1.3 fallback, unmatched SNI, incorrect inner passwords and incorrect v2/v3 outer passwords |
| Startup and shutdown | listener teardown with incomplete handshakes and injected launch failures for listeners, connections, TCP streams and UoT targets |
| Framing | split/coalesced frames, maximum-length and truncated payloads, bounded batches, sibling progress and queued data across a native half-close |
| Reactor | late adoption after teardown or stream ID reuse, per-owner retirement on a shared shard, stale command tokens, reactor contract tests (pending FIN + sibling, 8x TCP+UDP stop with immediate FD equality, blocked-carrier stop) |
| TLS control | TLS 1.2/1.3 control peer tests (`NewSessionTicket`, unrequested/requested `KeyUpdate`, 997-byte reads, clean `close_notify`, fatal alert) |
| Limits and lifecycle | hardening regressions (duplicate `CmdSyn` protocol-error teardown, `256`-stream cap, oversized/amplified `CmdUpdatePaddingScheme` rejection, server-first `close_write()` preserving uplink `read()` + `abort()`, ShadowTLS v2/v3 steady-state downlink continuity, ShadowTLS v3 `ClientHello` replay cache, ShadowTLS v2 `h2` ALPN handling) |

## 10. Performance

The [benchmark plan](plans/2026-12-26-data-plane-optimization.md) identifies the revisions (`r2`, `r3` and `r4`) and checks. Two isolated-process ABBA runs used macOS arm64 with `0.2 s` warmup, a `3.0 s` window and `-O3 -UNDEBUG`.

| Workload | Baseline (`5276843`) | Final (`0b53ac7`) | Key gain |
|---|---|---|---|
| **W1a** (TLS 1.3 TCP Down, 8 streams, 1 Gbps) | `1.68 / 1.85 ns/B`, `2.47 / 2.67 MiB`, `19` threads | `1.11 / 0.81 ns/B`, `1.56 / 1.53 MiB`, `4` threads (`r2` PASS) | About half the CPU time per byte, `-40%` footprint |
| **W1b** (TLS 1.3 TCP Up, 8 streams, 1 Gbps) | `2.02 / 1.50 ns/B`, `208 / 200 calls/MiB`, `3.95 / 4.06 MiB`, `19` threads | `0.79 / 0.91 ns/B`, `149 / 142 calls/MiB`, `1.47 / 1.47 MiB`, `4` threads (`r4` PASS) | About half the CPU time per byte, `-63%` footprint |
| **W2** (ShadowTLS v3 Down, 4 streams, 1 Gbps) | `2.08 / 1.94 ns/B`, `238 / 238 calls/MiB`, `1.70 / 1.57 MiB`, `11` threads | `0.93 / 0.98 ns/B`, `72.9 / 73.2 calls/MiB`, `1.12 / 1.12 MiB`, `4` threads (`r4` vs `r2`, `r3` vs `base` PASS) | 3.3× fewer syscalls, about half the CPU time per byte, `-32%` footprint |
| **W3** (UoT v2 UDP Echo, 4 legs, 500 Mbps) | `12.14 / 12.11 ns/B`, `5,055 / 5,051 calls/MiB`, `1.76 / 1.87 MiB`, `11` threads | `4.40 / 4.59 ns/B`, `2,880–2,920 calls/MiB`, `1.53 / 1.65 MiB`, `4` threads (`r2` vs `base` PASS, `r4` cut user CPU `-15..-20%`) | 2.7× lower CPU time per byte, `-43%` syscalls, `4.8×` fewer context switches |

See [optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) for shared techniques and benchmarking guidance.
