// AnyTLS module entry point: `AnyTLS + TLS` and `AnyTLS + ShadowTLS v1/v2/v3`
// inbounds plus the AnyTLS landing. See docs/architecture.md.

#include "kerlico/module/module.hpp"
#include "anytls.hpp"

namespace kerlico::modules {

namespace {

using namespace kerlico::modjson;

std::unique_ptr<InboundNode> make_inbound(const InboundSpec& spec, Outbound& outbound,
                                          Stats& stats, std::string& error) {
    const json& s = spec.settings;
    auto inbound = std::make_unique<AnyTlsInbound>(spec.tag, outbound, stats);
    for (const auto& account : spec.accounts) inbound->add_user({account.email, account.password});

    bool use_shadowtls = str(s, "security") == "shadowtls" || s.contains("shadowtls") ||
                         !str(s, "handshakeServer", "target").empty();
    if (use_shadowtls) {
        ShadowTlsServerConfig scfg;
        const json& st =
            (s.contains("shadowtls") && s["shadowtls"].is_object()) ? s["shadowtls"] : s;
        scfg.version = static_cast<uint8_t>(u16(st, "version", u16(s, "shadowTlsVersion", 3)));
        scfg.password = str(st, "password", "shadowTlsPassword");
        if (scfg.password.empty()) scfg.password = str(s, "handshakePassword", "shadowTlsPassword");
        scfg.passwords = str_list(st, "passwords");
        std::string target = str(st, "handshakeServer", "target");
        if (target.empty()) target = str(s, "handshakeServer", "target");
        if (!split_host_port(target, scfg.handshake_host, scfg.handshake_port)) {
            scfg.handshake_host = target;
            scfg.handshake_port = u16(st, "handshakePort", 443);
        }
        scfg.strict_sni = str_list(st, "strictSni", "serverNames");
        if (scfg.handshake_host.empty() ||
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
        auto cert = pem_or_file(str(s, "certificate", "certificateFile"));
        auto key = pem_or_file(str(s, "privateKey", "keyFile"));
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
    AnyTlsLandingConfig cfg;
    cfg.address = spec.address;
    cfg.port = spec.port;
    cfg.password = str(s, "password", "pass");
    cfg.server_name = str(s, "serverName", "sni");
    cfg.insecure = boolean(s, "insecure", false);
    cfg.ca_pem = pem_or_file(str(s, "ca", "caCertificate"));
    cfg.alpn = str_list(s, "alpn");
    cfg.dns = spec.dns;
    if (s.contains("shadowtls") && s["shadowtls"].is_object()) {
        const auto& st = s["shadowtls"];
        cfg.shadowtls_version = static_cast<uint8_t>(u16(st, "version", 3));
        cfg.shadowtls_password = str(st, "password", "pass");
        cfg.shadowtls_sni = str(st, "serverName", "sni");
    } else if (s.contains("shadowTlsVersion") || str(s, "security") == "shadowtls") {
        cfg.shadowtls_version = static_cast<uint8_t>(u16(s, "shadowTlsVersion", 3));
        cfg.shadowtls_password = str(s, "shadowTlsPassword", "handshakePassword");
        cfg.shadowtls_sni = str(s, "shadowTlsServerName", "serverName");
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
