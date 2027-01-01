# AnyTLS 设计

[English](../design.md) · [简体中文](design.md)

## 1. 适用范围

`kerlico/anytls` 为 [Kerlico](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md) 提供 AnyTLS 入站和 `make_anytls_landing` 落地拨号器。两种角色均可使用 `anytls`。

两种角色都可在 TLS 1.2/1.3 或 ShadowTLS v1/v2/v3 上复用多条流。入站支持 sing UDP over TCP（UoT）v1 和 v2，ShadowTLS 可透明回退到握手服务器。落地端使用 UoT v2 转发 UDP，可自定义 CA、SNI 和 ALPN。模块不支持 ShadowTLS v0、直接明文连接、mKCP 或 WebSocket。

## 2. 互操作性

互操作依据是 anytls-go、mihomo 和 sing-box 使用的 AnyTLS 协议及 ShadowTLS v3 规范。`tests/anytls.cpp` 实现了测试客户端，覆盖基本报文格式、分段认证、v2 协商、并发流和 UoT。`test_shadowtls_all_versions` 分别为 v1、v2 和 v3 配对 Kerlico 落地端与入站端，验证 TCP、UDP 以及普通 TLS 客户端的回退行为。

## 3. 架构

```mermaid
flowchart TB
    CLI["外部 AnyTLS 客户端"]
    subgraph IN["src/anytls.cpp · AnyTlsInbound"]
        CARRIER["外层传输为 TLS (BoringSSL)<br/>或 ShadowTLS"]
        AUTH["sha256(password) 认证<br/>和填充"]
        SESS["会话内多条流<br/>按帧复用"]
    end
    ST["src/shadowtls.hpp<br/>src/shadowtls.cpp"]
    WIRE["src/wire.hpp<br/>src/wire.cpp<br/>帧编解码与 UoT"]
    OUT["kerlico-outbound (SDK)"]
    LAND["src/landing.cpp<br/>make_anytls_landing"]
    RING["src/byte_ring.hpp"]
    HS["握手服务器<br/>(ShadowTLS 回退)"]
    RMT["远端 AnyTLS 服务端"]
    CLI --> CARRIER
    CARRIER -->|"ShadowTLS 模式"| ST
    ST -->|"回退"| HS
    CARRIER --> AUTH --> SESS --> WIRE
    SESS -- "按流移交 Handoff" --> OUT
    OUT --> LAND --> RMT
    SESS & LAND --> RING
    LAND --> WIRE
    SESS --> REACTOR["src/relay_reactor.cpp<br/>epoll / kqueue"]
```

握手服务器参与外层 ShadowTLS 握手。只有 `kerlico-outbound` 负责连接请求中的目标。

| 文件 | 职责 |
| --- | --- |
| `src/anytls.cpp`, `src/anytls.hpp` | `AnyTlsInbound`、外层连接建立、认证、多路复用、用户管理 |
| `src/landing.cpp` | `make_anytls_landing`、客户端会话、开流和外层连接复用 |
| `src/byte_ring.hpp` | 入站流和落地流共用的有界接收缓冲区 |
| `src/wire.cpp`, `src/wire.hpp` | 帧编解码和 UoT v1/v2 封装（`kerlico::anytls_internal`） |
| `src/shadowtls.cpp`, `src/shadowtls.hpp` | ShadowTLS v1/v2/v3 握手转发、SNI 检查和 v2/v3 HMAC 认证（`kerlico::anytls_internal`） |
| `src/relay_reactor.hpp`, `src/relay_reactor.cpp` | `AnyTlsRelayReactor` 管理原生 TCP 和 UDP 描述符 |
| `src/module.cpp` | `kerlico::modules::anytls()` 解析入站和落地 JSON 配置 |

## 4. 报文格式

| 消息 | 字段顺序 |
| --- | --- |
| 认证 | `sha256(password)[32]`、`padding0-len(BE16)`、零填充 |
| 帧 | `command(u8)`、`streamId(BE32)`、`length(BE16)`、`data[length]` |
| 首段 `CmdPsh` 数据 | SOCKS 格式的目标（`ATYP + addr + port`），随后是载荷 |

首个 `CmdSyn` 前须发送 `CmdSettings`。流通过 `CmdPsh` 传输数据，使用 `CmdFin` 关闭一个方向。版本 2 还使用 `CmdServerSettings` 和 `CmdSynAck`。其他命令包括 `CmdWaste`、`CmdAlert`、`CmdUpdatePaddingScheme`、`CmdHeartRequest` 和 `CmdHeartResponse`。

UoT v1 使用 `sp.udp-over-tcp.arpa` 或 `sp.v1.udp-over-tcp.arpa`。UoT v2 使用 `sp.v2.udp-over-tcp.arpa`，支持固定目标或逐数据报指定地址。ShadowTLS 将外层 TLS 握手转发给真实服务器。版本 2 和 3 单独认证外层流，与 AnyTLS 密码相互独立。

## 5. 握手与会话生命周期

```mermaid
sequenceDiagram
    participant C as 客户端
    participant I as AnyTlsInbound
    participant HS as 握手服务器
    participant O as Outbound
    participant T as 目标端
    C->>I: TLS 或 ShadowTLS 握手
    opt ShadowTLS
        I->>HS: 转发握手
        HS-->>I: TLS 握手记录
    end
    alt ShadowTLS 回退
        I->>HS: 转发客户端字节
    else AnyTLS 外层连接
        C->>I: sha256(password) 和填充
        alt 用户有效
            C->>I: CmdSettings
            loop 多条流
                C->>I: CmdSyn，随后是含目标的 CmdPsh
                I->>O: Handoff(tag, user, target, stream)
                O->>T: 拨号
                I-->>C: v2 返回 CmdSynAck
                C->>I: 数据、心跳和填充
                I-->>C: 多路复用帧
            end
        else 认证失败
            I->>I: 关闭外层连接
        end
    end
```

ShadowTLS 在把连接移交给 AnyTLS 前决定是否回退。移交后若 AnyTLS 认证失败，则关闭外层连接。

```mermaid
stateDiagram-v2
    [*] --> CarrierHandshake
    CarrierHandshake --> Fallback : ShadowTLS 回退
    Fallback --> [*] : 转发结束
    CarrierHandshake --> AuthWait
    AuthWait --> [*] : 密码错误
    AuthWait --> Session : 认证通过
    Session --> Session : 流打开或关闭
    Session --> Heartbeat : CmdHeartRequest
    Heartbeat --> Session : CmdHeartResponse
    Session --> [*] : 外层连接关闭或协议错误
```

多条流共享同一认证会话。正常关闭一条流时，其他流保持打开。

如果监听器无法启动接收连接的线程，它会在报错前释放套接字、停止管道及 TLS 或 ShadowTLS 状态，同一节点可重试。连接和未被接管的子流任务使用可等待退出的有界 `CompactThread` 线程池，最多并发处理 `256` 条外层连接和 `512` 个子流拨号或转发任务，最多保留 `32` 个空闲线程。池中落地会话的读取循环也运行在可等待退出的 `CompactThread` 上。

每个服务端会话最多容纳 `256` 条活跃流。超出上限的 `CmdSyn` 请求会收到 `CmdFin`，v2 还会在此之前收到 `CmdSynAck`。非固定目标模式下，每条 UoT 流最多容纳 `128` 个目标。若 `CmdSyn` 重用活跃流 ID，服务端会发送 `CmdAlert` 并立即关闭会话。

入站只在启动成功后更新工作线程计数，更新时持有线程退出所用的同一把互斥锁。连接任务启动失败时关闭已接受的套接字。子流任务启动失败时，仅关闭对应 TCP 流或 UoT 目标，其他流仍可用。下一个数据报可重新创建失败的 UoT 目标。

关闭时，即使平台不允许对监听套接字调用 `shutdown`，SDK 的 `StopPipe` 也会唤醒接收连接的线程。轮询集合内两个描述符保持打开，直到该线程退出。入站随后中断活跃握手和会话，等待 `active_workers_` 归零，再等待池中所有 `CompactThread` 退出。

落地端每条流最多发送一次 `CmdFin`。TCP 的 `close_write()` 保留排队的回复，UoT 的 `close_write()` 丢弃未读的数据报并唤醒读取线程。`abort()` 和析构都会从会话中移除该流，只有析构时才归还连接池中的流名额。

与直连目标建立 TCP 连接后，客户端可能在事件分片接管套接字之前就收到 `CmdSynAck`。若此时会话已关闭、流已结束或流 ID 已被其他流复用，拨号线程会接管并立即关闭迟到的套接字，不会启动阻塞式转发。单独收到 `CmdFin` 只关闭上行方向，仍可接收目标的回复。

## 6. 数据面

```mermaid
flowchart TB
    C["TLS 1.3"] --> AEAD["直接接收 EVP_AEAD_CTX<br/>原地处理，无需 ssl_mutex_"] --> R["每会话一个 FrameReader"]
    O["TLS 1.2 或 ShadowTLS"] --> R
    R --> V["完整帧视图"]
    V -->|"已接管 TCP"| UP["非阻塞 send()<br/>溢出时写入 ContiguousByteRing"]
    V -->|"已接管 UoT"| UUDP["零复制解析和目标缓存<br/>直接 send()"]
    V -->|"落地或回退"| Q["有界流队列"]
    S["AnyTlsRelayReactor<br/>4 个按需启动的分片"] -->|"readv / recv 写入 cork_buf_"| P["TransportIo 批处理<br/>最多 4 条记录"]
    P --> TX["TLS 1.3 send() 或 ShadowTLS v3 sendmsg()"]
```

入站和池中的落地会话均通过 `FrameReader` 读取完整帧。初始 16 KiB 缓冲区能容纳多帧或一条完整 TLS 明文记录。只有遇到不完整的帧时才压紧缓冲区。更大的帧触发一次扩容，容量增至 `7 + 65,535` 字节，按 64 字节对齐。

TLS 1.3 连接（`0x1301`、`0x1302`、`0x1303`）完成握手后，先发送延迟的服务端 `NewSessionTicket` 记录，通过 BoringSSL 提取流量密钥材料和序列号，排空内存 BIO 剩余字节，再释放 `SSL*` 和两个内存 BIO。此后收发各用一份内嵌的 `EVP_AEAD_CTX` 状态，分占不同缓存行。`rx_tls13_` 由单个读取线程无锁使用，`tx_tls13_` 仅由 `write_mutex_` 保护，一次 `send` 最多发送 4 条加密记录。模块按顺序严格处理仅客户端接收的 `NewSessionTicket`、RFC 8446 `KeyUpdate` 边界和 `close_notify` / `user_canceled` 告警。TLS 1.2 继续使用 `SSL*` 和 `BIO_s_mem`。

`Outbound::dial_native` 打开的原生 TCP 和 UDP 目标由 `AnyTlsRelayReactor` 接管。它按 `SessionTable*` 固定到 `4` 个按需启动的 `CompactThread` 分片之一，每个线程栈为 `1 MiB`。Linux 使用 `epoll`，macOS/BSD 使用 `kqueue`。

每个分片的 `Poller` 持有轮询描述符和唤醒管道，直到工作线程退出。令牌 `0` 专用于唤醒命令队列。其他令牌标识一次注册，流结束后即使系统复用其描述符，迟到的命令也不会作用于新流。分片先写出最后一批数据，再发送 `CmdFin`。

已接管的 TCP 流按 `table->mutex` → `mutex_` → `Shard::mu_` 的锁顺序排空 `initial_uplink` 和接管前队列，再将上行直接写入 `target_fd`。遇到 `EAGAIN` 时，剩余数据转入 `ContiguousByteRing`。收到对端 `CmdFin` 时，等缓冲区排空后再执行 `SHUT_WR`。目标端 EOF 时，每个方向只发送一次 `CmdFin`。下行通过 `readv` 直接读入 `TransportIo::cork_buf_`，预留 7 字节帧头（`cork_recv_tcp`）。当 `kqueue` 报告 `ev.data <= max_dgram` 时，`recv` 直接读入 `cork_buf_`（`cork_recv_udp`）。

已接管的 UoT 目标直接发送上行数据报，无需分配 `std::vector` 或唤醒条件变量。固定目标模式缓存 `uot_connect_leg`，并检查原子变量 `closed_flag_` 和 `accounts_epoch_`。

关闭时在 `table->mutex` 保护下设置 `table->closing = true`，通过 `close_owner_sync` 同步清理所属分片。`cork_buf_` 仅在 `session_loop` 返回后释放，不能在 `close()` 中释放。任务捕获的对象先销毁，再递减 `active_workers_`，确保停止后描述符计数立即恢复。

ShadowTLS v3 在 `TransportIo` 中设置 `max_psh_data_ = 16,373`，使每个 `7 + 16,373 = 16,380 B` 的帧加上 4 字节 HMAC-SHA1 标签后恰好装进一条 `16,384 B` 的 TLS ApplicationData 记录，避免额外生成一条 13 字节记录。`ShadowTlsV3Transport::write_locked` 每次 `sendmsg` 最多批量发送 4 条外层记录。`HmacSha1` 使用预设密钥的成对 POD `SHA_CTX`，`PlainTcpTransport` / `ShadowTlsV{2,3}Transport` 按需分配 `AlignedRawBuf` 接收缓冲区。流表、账户表和非固定目标的 UoT 表使用带 MRU 缓存的 `FlatHashMap`。`uniform_random_below` 使用 `thread_local` ChaCha20 缓冲区，`make_anytls_landing` 缓存客户端 `SSL_CTX`。

落地流和回退路径保留阻塞式 `read()` / `write()` 队列，TCP 环形缓冲区从 4 KiB 增长到 4 MiB。`AnyTlsTcpStream::close_write()` 发送 `CmdFin`，仅关闭写方向。`read()` 仍可接收数据，直到对端发送 `CmdFin` 或调用 `abort()`。外层认证完成后，TLS 1.2/1.3 和 ShadowTLS v1/v2/v3 均进入 `steady_idle_mode_`。在只有上行或下行流量时，`30 s` 的 `SO_RCVTIMEO` 时间片到期后继续重试，直到双向都空闲 `300 s`。流缓冲区溢出时仅关闭该流。

## 7. 配置

`src/module.cpp` 的列表项均可使用逗号分隔的字符串或字符串数组。入站用户提供 `email` 和 `password`（别名 `pass`）。

**入站配置。** 默认使用 TLS。将 `security` 设为 `"shadowtls"`、提供 `shadowtls`，或在顶层提供非空的 `handshakeServer` 或 `target` 均会选择 ShadowTLS。模块优先读取 `shadowtls` 对象内的字段，没有该对象时直接读取 `settings`。

| 配置项 | 类型 | 默认值 | 别名 | 说明 |
| --- | --- | --- | --- | --- |
| `certificate` | string | TLS 必填 | `certificateFile` | 内联 PEM 或文件路径 |
| `privateKey` | string | TLS 必填 | `keyFile` | 内联 PEM 或文件路径 |
| `security` | string | — | — | `"shadowtls"` 选择 ShadowTLS |
| `shadowtls` | object | — | — | 嵌套的外层传输配置 |
| `version` | number | `3` | `shadowTlsVersion` | `1`、`2` 或 `3`，别名位于顶层。 |
| `password` | string | `""` | `shadowTlsPassword` | v2/v3 须设置此项或 `passwords`。还可回退到顶层的 `handshakePassword` 和 `shadowTlsPassword`。 |
| `passwords` | list | `[]` | — | 其他可接受的外层密码 |
| `handshakeServer` | string | 必填 | `target` | 主机名或 `host:port`，可回退到顶层同名项。 |
| `handshakePort` | number | `443` | — | 主机未指定端口时使用 |
| `strictSni` | list | `[]` | `serverNames` | v1/v2/v3 的 SNI 允许列表 |

**落地配置。** 优先使用 `shadowtls` 对象。没有该对象时，提供 `shadowTlsVersion` 或将 `security` 设为 `"shadowtls"` 会启用平铺配置。其余情况使用 TLS。

| 配置项 | 类型 | 默认值 | 别名 | 说明 |
| --- | --- | --- | --- | --- |
| `password` | string | 必填 | `pass` | AnyTLS 密码 |
| `serverName` | string | `""` | `sni` | 默认使用落地地址 |
| `insecure` | bool | `false` | — | `true` 跳过证书校验 |
| `ca` | string | `""` | `caCertificate` | 内联 PEM 或文件路径 |
| `alpn` | list | `[]` | — | ALPN 协议列表 |
| `security` | string | — | — | 平铺配置选择项 |
| `shadowtls` | object | — | — | 嵌套的外层传输配置 |
| `shadowtls.version` | number | `3` | `shadowTlsVersion` | 版本 1、2、3 |
| `shadowtls.password` | string | v2/v3 必填 | `shadowtls.pass` | 平铺配置使用 `shadowTlsPassword` 或 `handshakePassword` |
| `shadowtls.serverName` | string | `""` | `shadowtls.sni` | 平铺配置使用 `shadowTlsServerName`。默认使用 `serverName`。 |

## 8. 安全说明

- 普通 TLS 模式认证失败时关闭连接。ShadowTLS 可将普通 TLS 客户端透明转发至握手服务器。v1 在切换前检查完整的 32 字节 AnyTLS 认证摘要，不足 32 字节或不匹配时回退至握手服务器，切换后直接通过 TCP 传输 AnyTLS 字节。
- ShadowTLS v3 使用 `ShadowTlsReplayCache`（`16,384` 条记录、`1 h` 滑动窗口）检查已认证 `ClientHello` 的 `(client_random, session_id)` 摘要。遇到重放时回退，不发送 v3 标签。
- ShadowTLS v2 客户端从 `ClientHello` 的 ALPN 列表中移除 `"h2"`，默认使用 `"http/1.1"`。服务端短暂保留 TLS 1.3 的 `ClientFinished`，检查下一条记录是否带有 8 字节握手记录 HMAC 证明，避免 HTTP/2 握手服务器主动发出的 `NewSessionTicket` 和 `SETTINGS` 进入已认证的 v2 流。
- `CmdUpdatePaddingScheme` 上限为 `4 KiB` 文本、`64` 行、`stop <= 64`，每包最多 `16` 个区间（总计 `128` 个），每个填充后的包最多 `256 KiB`，每套方案累计填充最多 `1 MiB`。格式错误或超限的更新会终止客户端会话。
- 日志、API 响应和错误信息中不得出现 `shadowtls.password`、`shadowtls.passwords`、用户密码和落地凭据。入站负责认证并移交流量，与握手服务器之间仅转发外层连接的字节。

## 9. 测试

测试程序 `anytls` 覆盖以下场景。

| 场景 | 覆盖范围 |
| --- | --- |
| 报文格式 | 测试客户端使用 TLS、SHA-256 认证和帧传输 |
| 会话 | 分段认证、`CmdWaste`、心跳、v2 协商、并发流、UoT v1/v2 和 IPv6 |
| TLS 落地 | 重复调用 `close_write()` 后保留 TCP 下行、重复调用 `abort()` 后同一连接上的其他流继续传输、TLS 入站与落地互通（TCP、UoT v2 UDP、CA 校验、大流量传输、错误密码和节点 → 出站落地 → 节点） |
| ShadowTLS | `test_shadowtls_all_versions` 验证 v1/v2/v3 落地 TCP 和 UDP、TLS 1.2/1.3 回退、SNI 不匹配、内层密码错误及 v2/v3 外层密码错误 |
| 启动与关闭 | 握手未完成时关闭监听器，注入监听器、连接、TCP 流和 UoT 目标的启动失败 |
| 帧处理 | 拆帧和合帧、最大长度与截断载荷、有界批处理、其他流继续传输，以及原生连接半关闭时的排队数据 |
| 事件循环 | 会话关闭或流 ID 复用后接管迟到的套接字、同分片中按会话移除流、忽略过期令牌、待发送的 FIN 和其他流、8 次 TCP+UDP 停止后描述符计数立即恢复，以及外层连接阻塞时停止 |
| TLS 控制消息 | TLS 1.2/1.3 对端控制测试（`NewSessionTicket`、请求和未请求对端更新的 `KeyUpdate`、997 字节读取、正常 `close_notify` 和致命告警） |
| 限制和生命周期 | 重复 `CmdSyn` 导致协议错误并关闭会话、`256` 条流上限、拒绝超大或产生过量填充的 `CmdUpdatePaddingScheme`、服务端先调用 `close_write()` 后保留上行 `read()` 及 `abort()`、ShadowTLS v2/v3 持续下行、ShadowTLS v3 的 `ClientHello` 重放缓存和 ShadowTLS v2 的 `h2` ALPN 处理 |

## 10. 性能

[基准测试计划](../plans/2026-12-26-data-plane-optimization.md)列出各次测量的版本（`r2`、`r3` 和 `r4`）及检查项。在 macOS arm64 上运行两轮独立进程 ABBA 测试，预热 `0.2 s`，测量窗口 `3.0 s`，编译选项为 `-O3 -UNDEBUG`。

| 负载 | 基线（`5276843`） | 结果（`0b53ac7`） | 主要变化 |
|---|---|---|---|
| **W1a**（TLS 1.3 TCP 下行，8 条流，1 Gbps） | `1.68 / 1.85 ns/B`，`2.47 / 2.67 MiB`，`19` 个线程 | `1.11 / 0.81 ns/B`，`1.56 / 1.53 MiB`，`4` 个线程（`r2` 通过） | 每字节 CPU 时间约减半，`-40%` 内存占用 |
| **W1b**（TLS 1.3 TCP 上行，8 条流，1 Gbps） | `2.02 / 1.50 ns/B`，`208 / 200 calls/MiB`，`3.95 / 4.06 MiB`，`19` 个线程 | `0.79 / 0.91 ns/B`，`149 / 142 calls/MiB`，`1.47 / 1.47 MiB`，`4` 个线程（`r4` 通过） | 每字节 CPU 时间约减半，`-63%` 内存占用 |
| **W2**（ShadowTLS v3 下行，4 条流，1 Gbps） | `2.08 / 1.94 ns/B`，`238 / 238 calls/MiB`，`1.70 / 1.57 MiB`，`11` 个线程 | `0.93 / 0.98 ns/B`，`72.9 / 73.2 calls/MiB`，`1.12 / 1.12 MiB`，`4` 个线程（`r4` 对比 `r2`，`r3` 对比 `base` 通过） | 系统调用降至原来的 1/3.3，每字节 CPU 时间约减半，`-32%` 内存占用 |
| **W3**（UoT v2 UDP 回显，4 个目标，500 Mbps） | `12.14 / 12.11 ns/B`，`5,055 / 5,051 calls/MiB`，`1.76 / 1.87 MiB`，`11` 个线程 | `4.40 / 4.59 ns/B`，`2,880–2,920 calls/MiB`，`1.53 / 1.65 MiB`，`4` 个线程（`r2` 对比 `base` 通过，`r4` 用户态 CPU 变化 `-15..-20%`） | 每字节 CPU 时间降至原来的 1/2.7，`-43%` 系统调用，基线的上下文切换次数为优化后的 `4.8×` |

通用技术和基准测试方法见[优化指南](https://github.com/kerlico/kerlico/blob/main/docs/zh/optimization.md)。
