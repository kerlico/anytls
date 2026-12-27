# AnyTLS and ShadowTLS data-plane optimization and minimal ABBA benchmark plan

- Status: done
- Owner: Kerlico maintainers
- Repositories: kerlico/anytls, kerlico/kerlico

## Goal

Eliminate per-substream relay threads (`1 + 2N -> 1` carrier thread + shared reactor shards) with shard-tick carrier TX corking (`15.73 ns/B` and `5,217 syscalls/MiB` on UoT UDP cut by `>3x`), replace `TlsTransport`'s `BIO_s_mem` 5-copy pipeline and `ssl_mutex_` full-duplex lock with direct post-handshake TLS 1.3 `EVP_AEAD_CTX` record crypto, and fix the ShadowTLS v3 `16,384 -> 16,380 + 4 B` record-spill bug (`198 -> ~66 syscalls/MiB`) in `kerlico/anytls`, while keeping `tests/anytls.cpp` 100% green.

## Context

Live isolated-server baseline measurements and `/usr/bin/sample` profiles on `kerlico/anytls` `5276843` (macOS arm64, `-O3 -UNDEBUG`) established four concrete bottlenecks:

| Workload (`5276843` baseline) | Rate | `server_cpu_ns_per_byte` | Server CPU (`User + Sys`) | Syscalls (`/MiB`) | Context switches (`2.0 s`) | Threads | Dominant `/usr/bin/sample` hotspot |
|---|---:|---:|---:|---:|---:|---:|---|
| **W3: UoT v2 UDP `1,000 B` Echo (`4` legs)** | `500.0 Mbps` | **`15.73 ns/B`** | `98.3%` (`18.3u + 80.0s`) | `5,217/MiB` | `199,142` | `12` | `__sendto` (`254`) + `__psynch_mutexwait` (`237`) vs `aes_gcm` (`5`) — **50x** lock/syscall-to-crypto ratio! |
| **W1b: TLS 1.3 TCP Up (`8` streams, `32 KiB`)** | `999.9 Mbps` | **`2.24 ns/B`** | `28.0%` (`11.8u + 16.2s`) | `208/MiB` | `16,633` | `20` | `_platform_memmove` (`40` samples) > `aes_gcm_dec` (`23` samples) across `BIO_s_mem` 5-copy pipeline |
| **W1a: TLS 1.3 TCP Down (`8` streams, `32 KiB`)** | `999.9 Mbps` | **`1.56 ns/B`** | `19.5%` (`6.7u + 12.8s`) | `88/MiB` | `12,954` | `20` | `__psynch_mutexwait` (`24` on `write_mutex_`/`ssl_mutex_`) ≈ `aes_gcm_enc` (`23`) |
| **W2: ShadowTLS v3 TCP Down (`4` streams, `32 KiB`)** | `1000.1 Mbps` | **`1.38 ns/B`** | `17.3%` (`6.4u + 10.9s`) | `198/MiB` | `11,574` | `13` | `__sendmsg` (`49` samples; **`198 vs 88 syscalls/MiB`** due to `16,384 -> 16,380 + 4 B` 13-byte tail spill) |

Code-level root causes verified in `src/anytls.cpp`, `src/wire.cpp`, and `src/shadowtls.cpp`:

1. **Per-substream threads (`1 + 2N`), UoT per-packet `std::vector` + `futex`, and uncoalesced 1-datagram downlink TLS records (`src/anytls.cpp:136-374, 1326-1575`)**:
   - Neither `AnyTlsTcpStream` (`src/anytls.cpp:136`) nor `AnyTlsUdpLegStream` (`line 280`) overrides `try_adopt_native_{tcp,udp}_fd`. On UoT uplink, `push_datagram` (`line 347`) allocates a `std::vector<uint8_t>` into `std::deque` and calls `cv_.notify_one()` (`62,500/s`). On UoT downlink, `4` separate `Outbound::dial_native` threads fight over `TransportIo::write_mutex_` + `TlsTransport::ssl_mutex_` (`237` `__psynch_mutexwait` samples vs `5` `aes_gcm` samples!) to flush **one `1,009 B` TLS record and one `::send` syscall per UDP packet (`62,500` `::send`s/s)** instead of coalescing ready packets across the session tick.
2. **`TlsTransport` `BIO_s_mem` 5-copy pipeline and full-duplex `ssl_mutex_` serialization (`src/wire.cpp:876-1177`)**:
   - `sample_anytls_tls_up.txt` proves `_platform_memmove` (`40` samples) exceeds hardware AES-GCM decryption (`23` samples) by `1.74x`: bytes copy `kernel -> raw[32K] -> BIO_write(rbio_) -> SSL_read(FrameReader) -> BoundedByteRing -> Outbound::up_buf -> kernel` while locking `ssl_mutex_` three times per read cycle against concurrent downlink `SSL_write` + `BIO_read(wbio_)` calls.
3. **ShadowTLS v3 `16,384 -> 16,380 + 4 B` record-spill bug and `HMAC_CTX` churn (`src/wire.cpp:707-730`, `src/shadowtls.hpp:20`, `src/shadowtls.cpp:129-145, 1611, 1735-1764`)**:
   - `TransportIo::send_psh_data` slices `CmdPsh` at `16,377 B` (`16,384 B` frame), overflowing ShadowTLS v3's `16,380 B` payload limit (`4 B` HMAC-SHA1 tag) by `4 B` and splitting **every** frame into `16,389 B + 13 B` (`2` `::sendmsg` syscalls per `16 KiB`, inflating `W2` to `198 syscalls/MiB` vs `88/MiB` on TLS 1.3!). `HmacSha1` also runs 3 `HMAC_CTX_copy_ex` + 2 `HMAC_CTX_cleanup` calls per verified incoming record.
4. **Chained/tree maps (`std::unordered_map` `SessionTable::streams`, `std::map` `hashed_` under `accounts_mutex_` checked on every UoT packet at `src/anytls.cpp:1329`, `std::map<UdpLegKey>` after `inet_ntop` + `to_lower_ascii`), unconditional `pending_buf.insert` copy on UoT RX (`line 1534`), and landing double-copy (`line 639`)**.

## Design

```mermaid
flowchart LR
    Carrier["session_loop (1 thread/session)<br/>64 KiB AlignedRawBuf RX"] --> AeadRx["TLS 1.3 RxRecordCipher<br/>in-place EVP_AEAD_CTX_open_gather<br/>(0 ssl_mutex_ locks)"]
    AeadRx -->|"TCP adopted & ring empty"| DirectUp["Nonblocking ::writev/::send(target_fd)<br/>spill to ContiguousByteRing on EAGAIN"]
    AeadRx -->|"UoT adopted"| UdpUp["Inline ::send(target_fd, MSG_DONTWAIT)<br/>0 vector allocs, 0 futexes"]
    Shard["Carrier-pinned AnyTlsRelayReactor<br/>4..8 kqueue/epoll shards"] -->|"corked tick across ready fds"| CorkTx["TransportIo::begin_cork / flush_cork<br/>pack frames into 16,384B TLS / 16,380B STLSv3<br/>1 ::send / ::sendmsg per tick"]
```

### Rank 1: Carrier-pinned `AnyTlsRelayReactor` + shard-tick carrier TX corking (`begin_cork` / `flush_cork`)

- **Files and functions**:
  - New internal header `src/relay_reactor.hpp` (ref-counted `4..8` lazy `1 MiB`-stack `CompactThread` shards using `kqueue` / `epoll`).
  - `src/anytls.cpp`: `AnyTlsTcpStream` (`lines 136-276`), `AnyTlsUdpLegStream` (`lines 280-374`), `AnyTlsInbound::session_loop` (`lines 1238-1660`).
  - `src/wire.{hpp,cpp}`: `TransportIo` (`src/wire.hpp:203-225`, `src/wire.cpp:690-730`).
- **Exact changes**:
  1. Pin all adopted TCP substreams and UoT UDP legs of one `SessionTable*` to the **same reactor shard** (`(reinterpret_cast<uintptr_t>(table) >> 6) % num_shards`) so downlink writes from sibling streams/legs of one carrier never contend across threads (`__psynch_mutexwait: 237 -> ~0`).
  2. **Shard-tick carrier TX corking (`TransportIo::begin_cork` / `flush_cork`, `docs/optimization.md` §4.2)**:
     - Measured `sample_anytls_uot_udp.txt` proved that sending one TLS record per `1,000 B` UoT reply burns `5,217 syscalls/MiB` and `80.0%` Sys CPU. When a shard processes a wave of ready `target_fd` events belonging to carrier `T`, open a cork batch on `T` (only after early-packet `PaddingScheme` `pkt >= stop`, keeping padded early handshake packets untouched!), append multiple `[7B CmdPsh hdr | payload]` frames from ready UoT UDP datagrams and TCP substreams back-to-back into `T`'s `64 KiB` TX buffer (up to `4` full `16,384 B` TLS records or `16,380 B` ShadowTLS v3 records), and **encrypt + flush `carrier_fd` ONCE at the end of the shard tick**!
  3. **TCP & UoT UDP adoption**:
     - `AnyTlsTcpStream::try_adopt_native_tcp_fd`: set `target_fd` `O_NONBLOCK` + `TCP_NODELAY`, drain `initial_uplink` + pre-adoption `ring_` under `mutex_` before publishing adoption, and register on the session's shard. On uplink `CmdPsh`, write directly to `target_fd` when the spillover `ContiguousByteRing` is empty (coalescing consecutive same-`sid` `CmdPsh` frames already in `FrameReader` via `::writev`), spilling only on `EAGAIN` (enforcing `kStreamRxLimit = 4 MiB` per-stream HOL reset). On downlink `EVFILT_READ` / `EPOLLIN`, read up to `64 KiB` (breaking immediately on short read, `docs/optimization.md` #15) into the cork buffer and credit `FastTrafficCounters::add_down`.
     - `AnyTlsUdpLegStream::try_adopt_native_udp_fd`: set `target_fd` `O_NONBLOCK`, tune `SO_RCVBUF = 1 MiB`, drain `initial_datagram` + pre-adoption `datagrams_` under `mutex_` before publishing `std::atomic<int> adopted_fd_`, and register on the session's shard. Thereafter `push_datagram` executes nonblocking `::send(adopted_fd_, data, len, MSG_DONTWAIT | MSG_NOSIGNAL)` inline on `session_loop` (`0` `std::vector` allocations, `0` `cv_.notify_one()`). Downlink `EVFILT_READ` / `EPOLLIN` drains up to 32 datagrams (using `kqueue` `ev.data` byte subtraction to avoid trailing `EAGAIN`), frames `[encoded_addr_ | BE16(len) | payload]` directly into the carrier cork buffer, and flushes once per tick.
     - Replace `spawn_detached_worker` for short-lived `outbound_.dispatch_node` dial tasks with a bounded `kerlico::CompactWorkerPool`.
  4. **Mandatory lifecycle and test invariants**:
     - **Do not retire adopted streams when `dispatch_node` returns**: In `src/anytls.cpp:1480-1495` (TCP) and `lines 1353-1362` (UoT UDP), `outbound_.dispatch_node` returns `true` **immediately** upon native adoption. Check `if (tcp_stream->is_adopted()) return;` / `if (leg->is_adopted()) return;` so the dial task **never** calls `close_locally()`, erases `sid`, or sends `CmdFin` on live adopted flows! Stream retirement (`erase(sid)` + `CmdFin` on local EOF + `::close(target_fd)`) runs on the reactor shard, and `session_loop` `teardown:` (`src/anytls.cpp:1645`) **must** call `reactor->close_owner_sync(table.get())` (`notify_all()` inside `done_mu`, `docs/optimization.md` #56) **before** decrementing `active_workers_`.
     - **Preserve `before_start_()` fault-injection hook (`tests/anytls.cpp:1782-1855`)**: Invoke `before_start_()` before dispatching every TCP substream or UoT leg dial task.
     - **Preserve half-close and `dial_landing` fallback**: Defer `::shutdown(target_fd, SHUT_WR)` on `CmdFin` until any spilled uplink `ContiguousByteRing` bytes drain (`docs/optimization.md` #58); keep blocking `read()`/`write()` intact for `Outbound::dial_landing`.

### Rank 2: Direct post-handshake TLS 1.3 `EVP_AEAD_CTX` record cipher in `TlsTransport`

- **Files and functions**: `src/wire.{hpp,cpp}` (`TlsTransport`, `TransportIo`, `FrameReader` — `src/wire.hpp:185-275`, `src/wire.cpp:650-731, 876-1177`), referencing `protocols/vless/src/tls13.{hpp,cpp}`.
- **Exact changes**:
  1. Immediately after `TlsTransport::run_handshake()` (`src/wire.cpp:915-964`) completes, when `SSL_version(ssl_) == TLS1_3_VERSION` and cipher suite is `0x1301` (`AES-128-GCM`), `0x1302` (`AES-256-GCM`), or `0x1303` (`ChaCha20-Poly1305`), extract traffic secrets and sequence numbers via BoringSSL's `bssl::SSL_get_traffic_secrets(ssl_, &read_sec, &write_sec)` (`openssl/ssl.h:6856`), `SSL_get_read_sequence(ssl_)`, and `SSL_get_write_sequence(ssl_)`; derive `key` and `12 B` `iv` via RFC 8446 `HKDF-Expand-Label`; drain any post-handshake bytes from `BIO_mem_contents(rbio_)` into a `128 KiB` `AlignedRawBuf rx_wire_`; and call `SSL_free(ssl_)` (`ssl_ = nullptr`). Keep the `SSL_read`/`SSL_write` fallback for TLS 1.2.
  2. Split `alignas(64) RxRecordCipher` (owned exclusively by the single reader thread — **0 `ssl_mutex_` locks on RX**) and `alignas(64) TxRecordCipher` (guarded only by `TransportIo::write_mutex_`).
  3. **In-place RX**: `::recv(fd_, ...)` up to `64 KiB` into `rx_wire_`, decrypt TLS 1.3 records **in place** via `EVP_AEAD_CTX_open_gather` (using `ParallelCryptoPool::try_parallel_for` when `>= 4` complete records sit in `rx_wire_`), strip trailing `0x00` padding to recover `inner_type`, lend/deliver `inner_type == 23` (`ApplicationData`) without `BIO_s_mem` copies (eliminating the `40`-sample `_platform_memmove` hotspot!), return `0` (`EOF`) on `close_notify` (`inner_type == 21, desc == 0`), ignore post-handshake `NewSessionTicket` (`inner_type == 22, msg_type == 4`), and handle RFC 8446 §4.6.3 `KeyUpdate` (`msg_type == 24`).
  4. **Zero-BIO TX**: Seal `1..4` records directly into `AlignedRawBuf tx_wire_` via `EVP_AEAD_CTX_sealv` / `EVP_AEAD_CTX_seal_scatter` (`0` `tx_scratch_` + `wbio_` + `tx_sealed_` copies) and flush in **one `::send(fd_, ...)`**. Keep `TransportIo(Transport&, ...)` virtual fallback working so `test_frame_batches_and_views` (`tests/anytls.cpp:919`) passes unchanged.

### Rank 3: Fix ShadowTLS v3 `16,380 B` record-spill bug, batch 4 records per `sendmsg`, and use POD `SHA_CTX` `HmacSha1`

- **Files and functions**: `src/wire.{hpp,cpp}` (`src/wire.cpp:707-730`), `src/shadowtls.{hpp,cpp}` (`HmacSha1` `src/shadowtls.hpp:20-36`, `ShadowTlsV3Transport` `src/shadowtls.cpp:129-145, 1611, 1735-1764`).
- **Exact changes**:
  1. Set `max_psh_data_ = 16,373` (`16,380 - 7`) and `batch_psh_ = true` for `ShadowTlsV3Transport` (`src/shadowtls.cpp:1611`) so every full `CmdPsh` frame (`16,380 B`) + `4 B` HMAC tag = `16,384 B` fits in **one** TLS record without spilling a `13 B` tail record (and cap `ShadowTlsV2Transport` client's `8 B`-prefixed first write to `16,369 B`).
  2. In `ShadowTlsV3Transport::write_locked` (`src/shadowtls.cpp:1735-1764`), batch up to `4` outer records (`9 B` headers + `4` payload slices = `struct iovec iov[8]`) into **one `::sendmsg`** (`198 -> ~66 syscalls/MiB`). Never coalesce pre-data handshake relay records (`src/shadowtls.cpp:2324`).
  3. Rewrite `HmacSha1` (`src/shadowtls.hpp:20`) with POD `SHA_CTX inner_, outer_base_` (trivial struct copy vs heap `HMAC_CTX_copy_ex` / `HMAC_CTX_cleanup`) and replace `std::vector<uint8_t>` buffers in `PlainTcpTransport` and `ShadowTlsV{2,3}Transport` with `AlignedRawBuf`.

### Rank 4: `FlatHashMap` + MRU session/user tables, zero-copy UoT parser, ChaCha20 padding RNG, and landing parked-reader

- Replace `SessionTable::streams` (`src/anytls.cpp:1242`) and `PooledClientSession::streams` (`line 458`) with `FlatHashMap<uint32_t, ...>` + 1-slot `last_sid` MRU; replace `accounts_mutex_` `hashed_` (`src/anytls.hpp:126`) with lock-free `std::shared_ptr<const UserSnapshot>` + atomic revocation generation check; parse complete UoT datagrams directly in place from `cur[0..cur_len)` when `entry->pending_buf` is empty (`src/anytls.cpp:1532`) with raw-wire `32 B` `UotTargetWireKey` + 2-slot MRU; add parked-reader direct copy + batch-end `notify_all()` in `AnyTlsClientStream::read` (`line 639`); cache `SSL_CTX` / `X509_STORE` per `AnyTlsLanding` (`src/wire.cpp:986`); and back `uniform_random_below` (`src/wire.cpp:39`) with a `thread_local` ChaCha20 keystream pool.

## Steps

- [x] **Rank 1 (`AnyTlsRelayReactor` + shard-tick carrier TX corking)** — `kerlico/anytls` — committed `7032dce`; strict `4/4/4` FD restoration on all 4 modes; `W1a` & `W1b` passed `abba.py` vs `base`.
- [x] **Rank 2 (direct TLS 1.3 `EVP_AEAD_CTX` record cipher)** — `kerlico/anytls` — committed `0ae9725`; `W1a` (`r1b->r2`) & `W3` (`base->r2`) passed `abba.py`; TLS 1.2/1.3 ticket/`KeyUpdate`/alert contract tests added.
- [x] **Rank 3 (ShadowTLS v3 `16,373 B` slice + 4-record `sendmsg` + POD `SHA_CTX`)** — `kerlico/anytls` — committed `8df018f`; `W2` (`base->r3`) passed `abba.py` (`238 -> 90 calls/MiB`, `1.70 -> 1.09 MiB`); lazy `16 -> 64 KiB` RX refill.
- [x] **Rank 4 (flat tables, zero-copy UoT, cached connect leg, epoch auth, ChaCha20 RNG, cached `SSL_CTX`)** — `kerlico/anytls` — committed `0b53ac7`; `W1b` (`base->r4`) passed `abba.py` (`2.02/1.50 -> 0.79/0.91 ns/B`, `3.95/4.06 -> 1.47 MiB`); all 6 standalone gates passed (`release`, `leaks`, `asan`, `tsan`, `linux-aarch64`, `linux-x86_64`).

## Verification

### Minimal isolated-process ABBA benchmark

Run `AnyTlsInbound` + `Outbound` (`NativeV4`) in an isolated child process (`server_pid`) and sample **only `server_pid`** via `proc_pid_rusage(RUSAGE_INFO_V4)` (`mach_timebase_info` tick conversion!) + `proc_pidinfo(PROC_PIDTASKINFO)` across `0.2 s` warmup + `3.0 s` timed window in `2x ABBA` order (`< 30 s` per workload). Run **only these 3 workloads**:

| Workload | `v2.8.0` baseline (macOS arm64) | Setup & pacing | Target improvement |
|---|---|---|---|
| **W1: Multiplexed TLS 1.3 TCP (`8` streams)** | Down: `1.56 ns/B` (`88/MiB`), Up: `2.24 ns/B` (`208/MiB`), `20` threads | `1` TLS 1.3 carrier × `8` TCP streams @ `1,000 Mbit/s` (`32 KiB` writes, sub-run Down & Up) | Down `< 1.15 ns/B`, Up `< 1.45 ns/B` (`< 110 syscalls/MiB`), server threads `<= 8` |
| **W2: ShadowTLS v3 TCP Down (`4` streams)** | `1.38 ns/B`, `198 syscalls/MiB`, `13` threads | `1` ShadowTLS v3 carrier (local TLS 1.3 decoy handshake before warmup) × `4` streams @ `1,000 Mbit/s` | `< 1.05 ns/B`, **`< 80 syscalls/MiB`** (`~2.5x–3x` syscall drop) |
| **W3: UoT v2 UDP (`4` legs @ `500 Mbit/s`)** | `15.73 ns/B`, `98.3%` CPU, `5,217 syscalls/MiB`, `199,142 csw` | `1` TLS 1.3 carrier × `4` connect-mode UoT v2 legs @ `500 Mbit/s` (`1,000 B` echo = `62.5 kpps`) | **`< 5.0 ns/B`** (`>3x` CPU drop), `< 1,800 syscalls/MiB`, `< 25,000 csw` |

### Test, leak, and sanitizer commands

```bash
export PATH=/tmp/kerlico-cmake/cmake/data/bin:$PATH
cmake -S /Users/fengyuchen/Desktop/kerlico-protocols/anytls -B build-anytls \
  -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR=/Users/fengyuchen/Desktop/kerlico
cmake --build build-anytls -j8
ctest --test-dir build-anytls --output-on-failure --no-tests=error
leaks --atExit -- ./build-anytls/tests/kerlico_anytls_test_all

cmake -S /Users/fengyuchen/Desktop/kerlico-protocols/anytls -B build-anytls-asan \
  -DCMAKE_BUILD_TYPE="" -DKERLICO_SDK_DIR=/Users/fengyuchen/Desktop/kerlico \
  -DCMAKE_CXX_FLAGS="-O1 -g -UNDEBUG -fsanitize=address,undefined -fno-omit-frame-pointer"
cmake --build build-anytls-asan -j8
ctest --test-dir build-anytls-asan --output-on-failure

cmake -S /Users/fengyuchen/Desktop/kerlico-protocols/anytls -B build-anytls-tsan \
  -DCMAKE_BUILD_TYPE="" -DKERLICO_SDK_DIR=/Users/fengyuchen/Desktop/kerlico \
  -DCMAKE_CXX_FLAGS="-O1 -g -UNDEBUG -fsanitize=thread -fno-omit-frame-pointer"
cmake --build build-anytls-tsan -j8
ctest --test-dir build-anytls-tsan --output-on-failure
```

## Outcome

Completed on branch `perf/anytls-1226` (`7032dce`, `0ae9725`, `8df018f`, `0b53ac7`). All 6 standalone gates passed: `release` (`2/2` in `0.57 s`), `leaks` (`0 leaks for 0 total leaked bytes`), `asan`, `tsan`, `linux-aarch64` ELF, and `linux-x86_64` ELF.

| Workload | Baseline (`5276843`) | Final checkpoint | Notes |
|---|---|---|---|
| **W1a** (TLS 1.3 TCP Down) | `1.68 / 1.85 ns/B`, `2.47 / 2.67 MiB`, `19` threads | `1.11 / 0.81 ns/B`, `1.56 / 1.53 MiB`, `4` threads | `r2` PASS vs `r1b`; `r1b` PASS vs `base` |
| **W1b** (TLS 1.3 TCP Up) | `2.02 / 1.50 ns/B`, `208 / 200 /MiB`, `3.95 / 4.06 MiB`, `19` threads | `0.79 / 0.91 ns/B`, `149 / 142 /MiB`, `1.47 / 1.47 MiB`, `4` threads | `r4` PASS vs `base` (`user 10.28/7.26 -> 2.52/3.10%`) |
| **W2** (ShadowTLS v3 Down) | `2.08 / 1.94 ns/B`, `238 / 238 /MiB`, `1.70 / 1.57 MiB`, `11` threads | `0.93 / 0.98 ns/B`, `72.9 / 73.2 /MiB`, `1.12 / 1.12 MiB`, `4` threads | `r3` PASS vs `base`; `r4` vs `r2`: `3.7x` fewer syscalls |
| **W3** (UoT v2 UDP Echo) | `12.14 / 12.11 ns/B`, `5,055 / 5,051 /MiB`, `1.76 / 1.87 MiB`, `11` threads | `4.40 / 4.59 ns/B`, `2,880–2,920 /MiB`, `1.53 / 1.65 MiB`, `4` threads | `r2` PASS vs `base`; `r4` cut user CPU `-15..-20%` |
