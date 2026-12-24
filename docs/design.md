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

A listener that cannot start its accept thread releases its socket, stop pipe and TLS or ShadowTLS state before reporting failure. The same node can retry. The inbound publishes a worker count only after the launch succeeds, under the mutex that workers take to retire. A failed connection launch closes the accepted socket. A failed substream launch retires only that TCP stream or UoT target, leaving sibling streams usable. A failed UoT target can be recreated on the next datagram.

On shutdown, the SDK `StopPipe` wakes the accept thread even on platforms where a listening socket rejects `shutdown`. Both descriptors in the poll set stay open until the thread joins. Only then does the inbound interrupt active handshakes and sessions and wait for workers to finish under the connection mutex.

## 6. Data plane

```mermaid
flowchart LR
    C["TLS or ShadowTLS carrier"] --> R["One FrameReader per session"]
    R --> V["Complete frame view"]
    V --> S["Control handler or stream lookup"]
    S --> Q["Bounded stream queue"]
    Q --> A["Outbound or landing consumer"]
    A --> W["Serialized session writer"]
    W --> P["Negotiated padding or PSH framing"]
    P --> T["TLS up to four records per write"]
    P --> H["ShadowTLS per-frame writes"]
```

Both inbound and pooled landing sessions read complete frames through the same `FrameReader`. Its 16 KiB initial buffer accepts several frames or one full TLS plaintext record. Only an incomplete frame moves when the remaining tail cannot fit it. A larger frame grows the buffer once to fit 7 + 65,535 bytes, rounded to 64-byte alignment. The payload view expires at the next read. Consumers finish parsing it synchronously or copy into their own queue before then.

TCP queues grow in powers of two from 4 KiB to a 4 MiB per-stream cap using uninitialized aligned storage. Only committed bytes are readable. Overflow retires just that stream, so a slow reader cannot stall other streams. An orderly `CmdFin` leaves unread bytes available to drain. The single session reader and the stream writers share the TLS state lock only during BoringSSL operations. Blocking socket I/O runs outside that lock.

After negotiated padding, a PSH write splits payloads at 16,377 bytes so each full frame including the 7-byte header fills one 16 KiB record. With BoringSSL, the writer submits up to four such frames together, including any short final frame. It never waits for future writes or gathers data from another stream. ShadowTLS retains per-frame writes because outer proofs or tags affect the available record space. Control frames and padded packets retain their own boundaries.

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
- `shadowtls.password`(s) and user passwords never appear in logs, the API or error messages.
- The inbound only authenticates and hands off; it never dials (the handshake-server relay in ShadowTLS mode is byte forwarding of the outer carrier, not an outbound dial).

## 9. Testing

| Test | Covers |
|---|---|
| `anytls` | 1. baseline official wire client (TLS + sha256 auth + frames); 2. split auth, `cmdWaste`, hearts, v2 negotiation, concurrent streams, UoT v1/v2, IPv6; 3. inbound ↔ landing over TLS (TCP, UoT v2 UDP, CA verify, large transfers, wrong password, node → outbound landing → node); 4. ShadowTLS v1/v2/v3 authenticated relay plus transparent fallback, 5. listener teardown with incomplete handshakes and injected launch failures for listeners, connections, TCP streams and UoT targets, 6. split and coalesced frames, maximum-length and truncated payloads, bounded batches, sibling progress and queued data across a native half-close |

## 10. Performance

With eight full PSH frames and a one-byte tail, the simulated TLS carrier receives three writes and the unbatched carrier receives nine. A single simulated carrier read supplies 128 adjacent empty control frames. These are transport call counts, not network throughput measurements. See [optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) for shared techniques and benchmarking guidance.
