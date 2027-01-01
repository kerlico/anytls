// AnyTLS module entry point: `AnyTLS + TLS` and `AnyTLS + ShadowTLS v1/v2/v3`
// inbounds plus the AnyTLS landing. See docs/design.md.

#include "kerlico/module/module.hpp"
#include "anytls.hpp"

#include <algorithm>
#include <cctype>
#include <stdexcept>

namespace kerlico::modules {

namespace {

using namespace kerlico::modjson;

std::string lower_ascii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

uint16_t parse_shadowtls_version(const json& st, const json& s) {
    if (st.is_object() && st.contains("version")) return u16(st, "version", 0);
    if (s.is_object() && s.contains("shadowTlsVersion")) return u16(s, "shadowTlsVersion", 0);
    return 3;
}

std::unique_ptr<InboundNode> make_inbound(const InboundSpec& spec, Outbound& outbound,
                                          Stats& stats, std::string& error) {
    const json& s = spec.settings;
    const std::string security = lower_ascii(str(s, "security"));
    if (!security.empty() && security != "tls" && security != "shadowtls") {
        error = "unsupported security";
        return nullptr;
    }
    if (s.contains("shadowtls") && !s["shadowtls"].is_null() && !s["shadowtls"].is_object()) {
        error = "invalid shadowtls settings";
        return nullptr;
    }

    auto inbound = std::make_unique<AnyTlsInbound>(spec.tag, outbound, stats);
    for (const auto& account : spec.accounts) {
        if (!inbound->add_user({account.email, account.password})) {
            error = "invalid user credentials";
            return nullptr;
        }
    }

    bool use_shadowtls = security == "shadowtls" ||
                         (s.contains("shadowtls") && s["shadowtls"].is_object()) ||
                         !str(s, "handshakeServer", "target").empty();
    if (use_shadowtls) {
        ShadowTlsServerConfig scfg;
        const json& st =
            (s.contains("shadowtls") && s["shadowtls"].is_object()) ? s["shadowtls"] : s;
        const uint16_t raw_ver = parse_shadowtls_version(st, s);
        if (raw_ver < 1 || raw_ver > 3) {
            error = "unsupported shadowtls version";
            return nullptr;
        }
        scfg.version = static_cast<uint8_t>(raw_ver);
        scfg.password = str(st, "password", "shadowTlsPassword");
        if (scfg.password.empty()) scfg.password = str(s, "handshakePassword", "shadowTlsPassword");
        scfg.passwords = str_list(st, "passwords");
        std::string target = str(st, "handshakeServer", "target");
        if (target.empty()) target = str(s, "handshakeServer", "target");
        if (!split_host_port(target, scfg.handshake_host, scfg.handshake_port)) {
            scfg.handshake_host = target;
            if (st.contains("handshakePort")) {
                scfg.handshake_port = u16(st, "handshakePort", 0);
            } else if (s.contains("handshakePort")) {
                scfg.handshake_port = u16(s, "handshakePort", 0);
            } else {
                scfg.handshake_port = 443;
            }
        }
        scfg.strict_sni = str_list(st, "strictSni", "serverNames");
        if (scfg.strict_sni.empty() && &st != &s) {
            scfg.strict_sni = str_list(s, "strictSni", "serverNames");
        }
        if (scfg.handshake_host.empty() || scfg.handshake_port == 0 ||
            ((scfg.version == 2 || scfg.version == 3) && scfg.password.empty() &&
             scfg.passwords.empty())) {
            error = "incomplete shadowtls settings";
            return nullptr;
        }
        if (!inbound->listen_shadowtls(spec.listen, spec.port, scfg)) {
            error = "listen failed";
            return nullptr;
        }
    } else {
        std::string cert;
        std::string key;
        try {
            cert = pem_or_file(str(s, "certificate", "certificateFile"));
            key = pem_or_file(str(s, "privateKey", "keyFile"));
        } catch (const std::runtime_error& e) {
            error = e.what();
            return nullptr;
        }
        if (cert.empty() || key.empty()) {
            error = "certificate and privateKey are required";
            return nullptr;
        }
        if (!inbound->listen(spec.listen, spec.port, cert, key)) {
            error = "listen failed";
            return nullptr;
        }
    }
    AnyTlsInbound* ptr = inbound.get();
    UserOps ops;
    ops.add = [ptr](const std::string& email, const Settings& us) {
        return ptr->add_user({email, setting(us, "password", "pass")});
    };
    ops.remove = [ptr](const std::string& email) { return ptr->remove_user(email); };
    return std::make_unique<OwnedInboundNode<AnyTlsInbound>>(std::move(inbound), std::move(ops));
}

LandFn make_landing(const LandingSpec& spec, std::string& error) {
    const json& s = spec.settings;
    const std::string security = lower_ascii(str(s, "security"));
    if (!security.empty() && security != "tls" && security != "shadowtls") {
        error = "unsupported security";
        return {};
    }
    if (s.contains("shadowtls") && !s["shadowtls"].is_null() && !s["shadowtls"].is_object()) {
        error = "invalid shadowtls settings";
        return {};
    }

    AnyTlsLandingConfig cfg;
    cfg.address = spec.address;
    cfg.port = spec.port;
    cfg.password = str(s, "password", "pass");
    cfg.server_name = str(s, "serverName", "sni");
    cfg.insecure = boolean(s, "insecure", false);
    try {
        cfg.ca_pem = pem_or_file(str(s, "ca", "caCertificate"));
    } catch (const std::runtime_error& e) {
        error = e.what();
        return {};
    }
    cfg.alpn = str_list(s, "alpn");
    cfg.dns = spec.dns;

    bool use_shadowtls = false;
    uint16_t raw_ver = 3;
    if (s.contains("shadowtls") && s["shadowtls"].is_object()) {
        use_shadowtls = true;
        const auto& st = s["shadowtls"];
        raw_ver = st.contains("version") ? u16(st, "version", 0) : 3;
        cfg.shadowtls_password = str(st, "password", "pass");
        cfg.shadowtls_sni = str(st, "serverName", "sni");
    } else if (s.contains("shadowTlsVersion") || security == "shadowtls") {
        use_shadowtls = true;
        raw_ver = s.contains("shadowTlsVersion") ? u16(s, "shadowTlsVersion", 0) : 3;
        cfg.shadowtls_password = str(s, "shadowTlsPassword", "handshakePassword");
        cfg.shadowtls_sni = str(s, "shadowTlsServerName");
    }
    if (use_shadowtls) {
        if (raw_ver < 1 || raw_ver > 3) {
            error = "unsupported shadowtls version";
            return {};
        }
        cfg.shadowtls_version = static_cast<uint8_t>(raw_ver);
        if ((cfg.shadowtls_version == 2 || cfg.shadowtls_version == 3) &&
            cfg.shadowtls_password.empty()) {
            error = "shadowtls password is required";
            return {};
        }
    }
    if (cfg.password.empty()) {
        error = "password is required";
        return {};
    }
    return make_anytls_landing(std::move(cfg));
}

}  // namespace

const ProtocolModule& anytls() {
    static const ProtocolModule module{"anytls", {"anytls"}, make_inbound, make_landing};
    return module;
}

}  // namespace kerlico::modules
