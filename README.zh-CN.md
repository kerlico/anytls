# kerlico/anytls

[English](README.md) · [简体中文](README.zh-CN.md)

[Kerlico](https://github.com/kerlico/kerlico) 的 AnyTLS 入站和落地拨号器都使用 `anytls`。模块面向 anytls-go、mihomo 和 sing-box 的协议实现。

- 在一条 TLS 1.2/1.3 连接上复用多条 TCP 流，支持 SHA-256 密码认证、心跳和 `CmdWaste` 填充。
- 通过 sing UoT v1 或 v2 在 TCP 上转发 UDP。
- 外层可选 ShadowTLS v1、v2 或 v3。入站支持 SNI 允许列表，可透明回退到握手服务器。
- 落地端可自定义 CA、SNI 和 ALPN。

## 构建、测试和运行

需要 CMake 3.22 或更高版本和支持 C++20 的编译器。在仓库根目录运行以下命令，假设 Kerlico 仓库位于 `../kerlico`。如需自动下载 SDK，请使用新的构建目录并省略 `-DKERLICO_SDK_DIR`。可用 `-DKERLICO_SDK_REF` 指定分支或标签，默认为 `main`。

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-anytls-server --version
./build/kerlico-anytls-server -t -c examples/config.json
```

独立服务端与 `kerlico-server` 使用相同的配置格式。启动前请替换[示例配置](examples/config.json)中的所有 `REPLACE_ME`。服务端相对工作目录查找 `cert.pem` 和 `key.pem`。请将证书和私钥放在该目录，或修改配置中的路径。

```bash
./build/kerlico-anytls-server -c examples/config.json
```

## 文档

- [协议设计](docs/zh/design.md)介绍报文格式、生命周期、数据面和配置。
- [Kerlico 系统架构](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md)

## 许可

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
