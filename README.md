# kerlico/anytls

AnyTLS server inbound and landing dialer for [Kerlico](https://github.com/kerlico/kerlico), interoperable with anytls-go / mihomo / sing-box:

- **`AnyTLS + TLS`**: one TLS carrier multiplexing many streams, sha256 password auth, heartbeats, `cmdWaste` padding, and UDP-over-TCP (sing UoT v1 / v2).
- **`AnyTLS + ShadowTLS v1/v2/v3`**: the AnyTLS session behind a ShadowTLS outer carrier, with strict SNI (v3) and transparent fallback of unauthenticated clients to the handshake server.
- **Landing**: AnyTLS over TLS or ShadowTLS, with CA pinning, SNI and ALPN.

Server inbound alias: `anytls`. Landing role: yes.

## Build and test

```bash
cmake -S . -B build -DKERLICO_SDK_DIR=<path to a kerlico checkout>   # omit to fetch kerlico/kerlico
cmake --build build -j8
ctest --test-dir build --output-on-failure
./build/kerlico-anytls-server -t -c examples/config.json   # check a config
./build/kerlico-anytls-server -c examples/config.json
```

The example config expects `cert.pem` / `key.pem` next to it; replace them with your own certificate and key.

## Documentation

- [docs/design.md](docs/design.md): wire format, lifecycle, configuration.
- [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md): overall design.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
