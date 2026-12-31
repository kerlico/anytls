# kerlico/anytls

[English](README.md) · [简体中文](README.zh-CN.md)

[Kerlico](https://github.com/kerlico/kerlico) uses `anytls` for both the AnyTLS inbound and the landing dialer. The module targets anytls-go, mihomo and sing-box.

- Multiplex TCP streams over TLS 1.2/1.3 with SHA-256 password authentication, heartbeats and `CmdWaste` padding.
- Relay UDP over TCP with sing UoT v1 or v2.
- Use ShadowTLS v1, v2 or v3 as the outer carrier. The inbound supports an SNI allowlist and transparent fallback to the handshake server.
- Configure a custom CA, SNI and ALPN on the landing.

## Build, test and run

Use CMake 3.22 or newer and a C++20 compiler. Run these commands from the repository root with a Kerlico checkout at `../kerlico`. To fetch the SDK instead, use a fresh build directory and omit `-DKERLICO_SDK_DIR`. Select a branch or tag with `-DKERLICO_SDK_REF` (default `main`).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-anytls-server --version
./build/kerlico-anytls-server -t -c examples/config.json
```

The standalone server accepts the same configuration format as `kerlico-server`. Replace every `REPLACE_ME` in [the example configuration](examples/config.json) before starting the server. The server resolves `cert.pem` and `key.pem` relative to its working directory. Supply your certificate and key there or change the paths in the configuration.

```bash
./build/kerlico-anytls-server -c examples/config.json
```

## Documentation

- [Protocol design](docs/design.md) covers the wire format, lifecycle, data plane and configuration.
- [Kerlico architecture](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md)

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
