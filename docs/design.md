# AnyTLS Design

- Repository: `kerlico/anytls` (module `anytls`, config alias `anytls`)
- Role: server inbound (`AnyTLS + TLS`, `AnyTLS + ShadowTLS v1/v2/v3`) and landing dialer
- Interoperability: anytls-go / mihomo / sing-box AnyTLS, ShadowTLS v1/v2/v3, sing udp-over-tcp v1/v2 (UoT)
- Upstream design: [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md)

## 1. Scope

**Supported inbound**: `AnyTLS + TLS` (plain TLS carrier, server certificate) and `AnyTLS + ShadowTLS v1/v2/v3` (a ShadowTLS carrier wrapping the AnyTLS session, with transparent fallback of unauthenticated clients to the handshake server). UDP over TCP via sing UoT v1 and v2 (`sp.v2.udp-over-tcp.arpa`).
**Supported landing**: `make_anytls_landing`, over TLS or ShadowTLS (v2/v3), with optional CA pinning, SNI and ALPN.
**Not supported**: ShadowTLS v0, plaintext (non-TLS) carriers, and mKCP / WebSocket carriers.

## 2. Interoperability

The references are the AnyTLS specification (anytls-go, mihomo, sing-box) and the ShadowTLS v3 specification. `tests/anytls.cpp` implements official clients: the baseline wire format client, a split-auth / v2-negotiation / multi-stream / UoT client, and ShadowTLS v1/v2/v3 clients checking both authenticated relay and transparent fallback.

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
    LAND["make_anytls_landing"]
    HS["handshake server<br/>(ShadowTLS fallback)"]
    RMT["remote AnyTLS server"]
    CLI --> CARRIER
    CARRIER -->|"ShadowTLS mode"| ST
    ST -->|"unauthenticated client"| HS
    CARRIER --> AUTH --> SESS --> WIRE
    SESS -- "Handoff per stream" --> OUT
    OUT --> LAND --> RMT
```

| File | Role |
|---|---|
| `src/anytls.cpp/.hpp` | `AnyTlsInbound` (carrier, auth, session / stream multiplexing, users) and `make_anytls_landing` |
| `src/wire.cpp/.hpp` | frame encode/decode and UoT v1/v2 wrapping (`kerlico::anytls_internal`) |
| `src/shadowtls.cpp/.hpp` | ShadowTLS v1/v2/v3 outer carrier: handshake relay, strict SNI, HMAC auth (`kerlico::anytls_internal`) |
| `src/module.cpp` | `kerlico::modules::anytls()`: JSON → inbound / landing |

## 4. Wire format

Auth (first bytes after the carrier): `sha256(password)[32] | padding0-len(BE16) | zero-padding`. Frames: `command(u8) | streamId(BE32) | length(BE16) | data[length]`. Commands include connect / PSV push, waste, heart request / response, and session close. A stream's first payload bytes are the SOCKS-style target address (`ATYP + addr + port`); non-connect streams carry UoT v1/v2 (`sp.v2.udp-over-tcp.arpa`) UDP payloads.

ShadowTLS v2/v3 wrap the whole AnyTLS byte stream in a TLS 1.3-looking handshake relayed to a real handshake server; authenticated data is forwarded and unauthenticated bytes go to the handshake server transparently.

## 5. Handshake and session lifecycle

```mermaid
sequenceDiagram
    participant C as client
    participant I as AnyTlsInbound
    participant HS as handshake server
    participant O as Outbound
    participant T as target
    C->>I: carrier handshake (TLS or ShadowTLS)
    C->>I: sha256(password) auth + padding
    alt password ok
        loop streams
            C->>I: connect frame (streamId, target)
            I->>O: Handoff(tag, user, target)
            O->>T: dial
            C->>I: data frames / hearts / waste
            I-->>C: data frames, muxed on one carrier
        end
    else ShadowTLS + wrong password
        I->>HS: relay untouched (fallback)
    end
```

```mermaid
stateDiagram-v2
    [*] --> CarrierHandshake
    CarrierHandshake --> AuthWait
    AuthWait --> Session : sha256 matches a user
    AuthWait --> Fallback : ShadowTLS mode, no match
    Session --> Session : per-stream open / data / close
    Session --> Heartbeat : heart request
    Heartbeat --> Session : heart response
    Session --> [*] : carrier closes
```

A listener that cannot start its accept thread releases its socket, stop pipe and TLS or ShadowTLS state before reporting failure. The same node can retry. Connection and non-adopted substream tasks run on a bounded joinable `CompactThread` pool (`256` concurrent carrier connections and `512` concurrent substream dial/relay tasks, keeping up to `32` idle workers warm), and pooled landing reader loops also run on joinable `CompactThread`s. Each server session caps concurrent active streams at `256` (rejecting excess `CmdSyn` streams with `CmdSynAck` + `CmdFin`) and non-connect UoT destination legs at `128`, and treats a duplicate `CmdSyn` for an active stream ID as a protocol error (`CmdAlert` plus immediate session teardown). The inbound publishes a worker count only after the launch succeeds, under the mutex that workers take to retire. A failed connection launch closes the accepted socket. A failed substream launch retires only that TCP stream or UoT target, leaving sibling streams usable. A failed UoT target can be recreated on the next datagram.

On shutdown, the SDK `StopPipe` wakes the accept thread even on platforms where a listening socket rejects `shutdown`. Both descriptors in the poll set stay open until the thread joins. Only then does the inbound interrupt active handshakes and sessions, wait for `active_workers_` to reach zero, and join every pooled `CompactThread`.

## 6. Data plane

```mermaid
flowchart LR
    C["TLS 1.3 or ShadowTLS carrier"] --> AEAD["Direct TLS 1.3 RX EVP_AEAD_CTX<br/>(0 ssl_mutex_ locks, in-place)"]
    AEAD --> R["One FrameReader per session"]
    R --> V["Complete frame view"]
    V -->|"TCP adopted"| UP["Direct nonblocking send()<br/>spill to ContiguousByteRing"]
    V -->|"UoT adopted"| UUDP["Zero-copy parse + cached connect leg<br/>lock-free send()"]
    V -->|"landing / fallback"| Q["Bounded stream queue"]
    S["Carrier-pinned AnyTlsRelayReactor<br/>4 lazy 1 MiB CompactThread shards"] -->|"readv/recv directly into cork_buf_"| P["TransportIo cork batch<br/>(<= 4 records)"]
    P --> TX["Direct TLS 1.3 TX (1 send)<br/>or ShadowTLS v3 (4-rec sendmsg)"]
```

Both inbound and pooled landing sessions read complete frames through `FrameReader`. Its 16 KiB initial buffer accepts several frames or one full TLS plaintext record; only an incomplete frame compacts and a larger frame grows once to `7 + 65,535` bytes (64-byte aligned).

Completed TLS 1.3 connections (`0x1301`, `0x1302`, `0x1303`) flush any deferred server `NewSessionTicket` records, extract traffic secrets and sequence numbers via BoringSSL, drain residual memory-BIO bytes, and free `SSL*` and both memory BIOs. Thereafter RX and TX run on cache-line-separated inline `EVP_AEAD_CTX` states (`rx_tls13_` is single-reader-only with zero mutexes; `tx_tls13_` is guarded solely by `write_mutex_` and seals up to 4 records into one `send`). Client-only `NewSessionTicket` messages, RFC 8446 `KeyUpdate` boundaries, and `close_notify` / `user_canceled` alerts are enforced strictly in order. TLS 1.2 stays on `SSL*` + `BIO_s_mem`.

Native TCP and UDP targets opened by `Outbound::dial_native` are adopted onto `AnyTlsRelayReactor` (`4` lazy `1 MiB`-stack `CompactThread` shards pinned by `SessionTable*`). Adopted TCP streams drain `initial_uplink` + pre-adoption queue under `table->mutex` -> `mutex_` -> `Shard::mu_`, write uplink directly to `target_fd` (spilling into `ContiguousByteRing` on `EAGAIN`, deferring `SHUT_WR` on peer `CmdFin` until the spill empties), and emit per-direction `CmdFin` once on target EOF. Downlink reads use `readv` directly into `TransportIo::cork_buf_` with 7-byte header gaps (`cork_recv_tcp`) and `recv` directly into `cork_buf_` when `kqueue` reports `ev.data <= max_dgram` (`cork_recv_udp`). Adopted UoT legs send uplink datagrams inline without `std::vector` allocations or condition-variable wakeups; connect-mode UoT streams cache `uot_connect_leg` with an atomic `closed_flag_` and `accounts_epoch_` check. Teardown sets `table->closing = true` under `table->mutex`, synchronously prunes the pinned shard (`close_owner_sync`), and releases `cork_buf_` after `session_loop` returns (never inside `close()`). Task captures are destroyed before `active_workers_` decrements so post-stop descriptor counts recover immediately.

ShadowTLS v3 configures `TransportIo` with `max_psh_data_ = 16,373` so each `7 + 16,373 = 16,380 B` frame plus the 4-byte HMAC-SHA1 tag fits in a single `16,384 B` TLS ApplicationData record without spilling a 13-byte extra record. `ShadowTlsV3Transport::write_locked` batches up to 4 outer records per `sendmsg`, `HmacSha1` uses pre-keyed POD `SHA_CTX` pairs, and `PlainTcpTransport` / `ShadowTlsV{2,3}Transport` use lazy `AlignedRawBuf` RX buffers. Stream, account, and non-connect UoT tables use `FlatHashMap` with MRU caches; `uniform_random_below` uses a `thread_local` ChaCha20 buffer; and `make_anytls_landing` caches its client `SSL_CTX`.

Landing streams and fallback paths retain blocking `read()`/`write()` queues (TCP rings grow 4 KiB → 4 MiB). `AnyTlsTcpStream::close_write()` emits `CmdFin` and closes only the outgoing write half while preserving incoming `read()` until peer `CmdFin` or `abort()`. Once carrier authentication finishes, TLS 1.2/1.3 and ShadowTLS v1/v2/v3 transports all enter `steady_idle_mode_` so `30 s` `SO_RCVTIMEO` slices retry across active pure-downlink or pure-uplink transfers up to the `300 s` bidirectional idle limit. Per-stream overflow retires only the offending stream.

## 7. Configuration

Inbound `settings` (`src/module.cpp`):

| Key | Type | Default | Alias | Notes |
|---|---|---|---|---|
| `certificate` | string | required (TLS mode) | `certificateFile` | inline PEM or file path |
| `privateKey` | string | required (TLS mode) | `keyFile` | inline PEM or file path |
| `security` | string | — | — | `"shadowtls"` selects the ShadowTLS carrier |
| `shadowtls.version` | number | `3` | `shadowTlsVersion` | 1 / 2 / 3 |
| `shadowtls.password` | string | required v2/v3 | `shadowTlsPassword`, `handshakePassword` | |
| `shadowtls.passwords` | string[] | — | | multiple accepted passwords |
| `shadowtls.handshakeServer` | string | required | `target` | `host:port` |
| `shadowtls.handshakePort` | number | `443` | | |
| `shadowtls.strictSni` | string[] | — | `serverNames` | v3 strict SNI list |

Per-user fields: `email`, `password` (alias `pass`).

Landing `settings`:

| Key | Type | Default | Alias | Notes |
|---|---|---|---|---|
| `password` | string | required | `pass` | |
| `serverName` | string | `""` | `sni` | |
| `insecure` | bool | `false` | | skip TLS verification |
| `ca` | string | — | `caCertificate` | inline PEM or file path |
| `alpn` | string[] | — | | |
| `shadowtls.version` / `password` / `serverName` (or the flat `shadowTlsVersion` / `shadowTlsPassword` / `shadowTlsServerName` forms) | | | | ShadowTLS-wrapped landing |

## 8. Security notes

- Auth failures in plain TLS mode close the carrier; in ShadowTLS mode the client is relayed to the handshake server, indistinguishable from an ordinary TLS client.
- ShadowTLS v3 server nodes check authenticated `ClientHello` `(client_random, session_id)` digests against a bounded sliding-window `ShadowTlsReplayCache` (`16,384` entries, `1 h` window); replayed `ClientHello`s fall back transparently to the handshake server without emitting v3 tags.
- ShadowTLS v2 clients strip `"h2"` from `ClientHello` ALPN (defaulting to `"http/1.1"`), and ShadowTLS v2 servers briefly hold TLS 1.3 `ClientFinished` until checking the client's next record for the 8-byte transcript HMAC proof so an HTTP/2 decoy server never injects unsolicited `NewSessionTicket` or `SETTINGS` records into an authenticated v2 stream.
- `CmdUpdatePaddingScheme` payloads are bounded to `4 KiB`, `64` lines, `stop <= 64`, `16` intervals per packet (`128` total), `256 KiB` per padded packet, and `1 MiB` cumulative padding per scheme; malformed or oversized updates terminate the client session.
- `shadowtls.password`(s) and user passwords never appear in logs, the API or error messages.
- The inbound only authenticates and hands off; it never dials (the handshake-server relay in ShadowTLS mode is byte forwarding of the outer carrier, not an outbound dial).

## 9. Testing

| Test | Covers |
|---|---|
| `anytls` | 1. baseline official wire client (TLS + sha256 auth + frames); 2. split auth, `cmdWaste`, hearts, v2 negotiation, concurrent streams, UoT v1/v2, IPv6; 3. inbound ↔ landing over TLS (TCP, UoT v2 UDP, CA verify, large transfers, wrong password, node → outbound landing → node); 4. ShadowTLS v1/v2/v3 authenticated relay plus transparent fallback; 5. listener teardown with incomplete handshakes and injected launch failures for listeners, connections, TCP streams and UoT targets; 6. split/coalesced frames, maximum-length and truncated payloads, bounded batches, sibling progress and queued data across a native half-close; 7. reactor contract tests (pending FIN + sibling, 8x TCP+UDP stop with immediate FD equality, blocked-carrier stop); 8. TLS 1.2/1.3 control peer tests (`NewSessionTicket`, unrequested/requested `KeyUpdate`, 997-byte reads, clean `close_notify`, fatal alert); 9. hardening regressions (duplicate `CmdSyn` protocol-error teardown, `256`-stream cap, oversized/amplified `CmdUpdatePaddingScheme` rejection, server-first `close_write()` preserving uplink `read()` + `abort()`, ShadowTLS v2/v3 steady-state downlink continuity, ShadowTLS v3 `ClientHello` replay cache, ShadowTLS v2 `h2` ALPN handling) |

## 10. Performance

Isolated-process `2x ABBA` results (macOS arm64, `0.2 s` warmup + `3.0 s` window, `-O3 -UNDEBUG`):

| Workload | Baseline (`5276843`) | Final (`0b53ac7`) | Key gain |
|---|---|---|---|
| **W1a** (TLS 1.3 TCP Down, 8 streams, 1 Gbps) | `1.68 / 1.85 ns/B`, `2.47 / 2.67 MiB`, `19` threads | `1.11 / 0.81 ns/B`, `1.56 / 1.53 MiB`, `4` threads (`r2` PASS) | **~2× CPU**, `-40%` footprint |
| **W1b** (TLS 1.3 TCP Up, 8 streams, 1 Gbps) | `2.02 / 1.50 ns/B`, `208 / 200 calls/MiB`, `3.95 / 4.06 MiB`, `19` threads | `0.79 / 0.91 ns/B`, `149 / 142 calls/MiB`, `1.47 / 1.47 MiB`, `4` threads (`r4` PASS) | **~2× CPU**, `-63%` footprint |
| **W2** (ShadowTLS v3 Down, 4 streams, 1 Gbps) | `2.08 / 1.94 ns/B`, `238 / 238 calls/MiB`, `1.70 / 1.57 MiB`, `11` threads | `0.93 / 0.98 ns/B`, `72.9 / 73.2 calls/MiB`, `1.12 / 1.12 MiB`, `4` threads (`r4` vs `r2`; `r3` vs `base` PASS) | **3.3× fewer syscalls**, **~2× CPU**, `-32%` footprint |
| **W3** (UoT v2 UDP Echo, 4 legs, 500 Mbps) | `12.14 / 12.11 ns/B`, `5,055 / 5,051 calls/MiB`, `1.76 / 1.87 MiB`, `11` threads | `4.40 / 4.59 ns/B`, `2,880–2,920 calls/MiB`, `1.53 / 1.65 MiB`, `4` threads (`r2` vs `base` PASS; `r4` cut user CPU `-15..-20%`) | **2.7× faster**, `-43%` syscalls, `4.8×` fewer csw |

See [optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) for shared techniques and benchmarking guidance.
