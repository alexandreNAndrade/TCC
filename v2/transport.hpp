// transport.hpp — camada de comunicação.
//  - TlsTransport: perfil TLS da IEC 62351-3 (TLS >= 1.2, autenticação mútua X.509,
//    suites AEAD com sigilo perfeito, verificação de nome e de revogação).
//  - PlainTransport: HTTP em claro, somente com --insecure (desenvolvimento).
#pragma once

#include <arpa/inet.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>
#include <sys/socket.h>
#include <unistd.h>

#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>

#include "iec62351.hpp"

namespace iec62351 {

// ============================ HTTP mínimo ============================
inline std::string dechunk(const std::string& body) {
    std::string out;
    size_t p = 0;
    while (p < body.size()) {
        size_t e = body.find("\r\n", p);
        if (e == std::string::npos) break;
        size_t n = std::stoul(body.substr(p, e - p), nullptr, 16);
        if (n == 0) break;
        out += body.substr(e + 2, n);
        p = e + 2 + n + 2;
    }
    return out;
}

inline std::string buildHttpPost(const std::string& host, const std::string& port, const std::string& body) {
    std::ostringstream req;
    req << "POST / HTTP/1.1\r\nHost: " << host << ":" << port << "\r\n"
        << "Content-Type: application/json\r\nContent-Length: " << body.size() << "\r\n"
        << "Connection: close\r\n\r\n" << body;
    return req.str();
}

// true quando a resposta já está completa (não depende de o servidor fechar a conexão)
inline bool httpComplete(const std::string& raw) {
    size_t split = raw.find("\r\n\r\n");
    if (split == std::string::npos) return false;
    std::string h = raw.substr(0, split);
    for (char& c : h) c = (char)std::tolower((unsigned char)c);
    size_t bodyLen = raw.size() - (split + 4);
    size_t cl = h.find("content-length:");
    if (cl != std::string::npos) return bodyLen >= std::stoul(h.substr(cl + 15));
    if (h.find("transfer-encoding: chunked") != std::string::npos)
        return raw.size() >= 5 && raw.compare(raw.size() - 5, 5, "0\r\n\r\n") == 0;
    return false;  // sem delimitação: lê até o fim da conexão
}

inline std::string httpBody(const std::string& raw) {
    size_t split = raw.find("\r\n\r\n");
    if (raw.empty())
        throw std::runtime_error("conexao encerrada sem resposta (o servidor pode ter exigido TLS ou outro certificado de cliente)");
    if (split == std::string::npos) throw std::runtime_error("resposta HTTP invalida");
    std::string headers = raw.substr(0, split), payload = raw.substr(split + 4);
    size_t eol = headers.find("\r\n");
    std::string status = headers.substr(0, eol);
    if (status.find(" 200") == std::string::npos) throw std::runtime_error("HTTP: " + status);
    std::string lower = headers;
    for (char& c : lower) c = (char)std::tolower((unsigned char)c);
    if (lower.find("transfer-encoding: chunked") != std::string::npos) payload = dechunk(payload);
    return payload;
}

inline int connectTcp(const std::string& host, const std::string& port) {
    addrinfo hints{}, *res = nullptr;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0)
        throw std::runtime_error("nao foi possivel resolver " + host);
    int fd = -1;
    for (addrinfo* a = res; a; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, a->ai_addr, a->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) throw std::runtime_error("falha ao conectar em " + host + ":" + port + " (o no esta rodando?)");
    return fd;
}

class Transport {
public:
    virtual ~Transport() = default;
    virtual std::string post(const std::string& body) = 0;  // devolve o corpo da resposta
};

struct FdCloser {
    int fd;
    ~FdCloser() { if (fd >= 0) ::close(fd); }
};

// ============================ HTTP em claro (somente desenvolvimento) ============================
class PlainTransport : public Transport {
    std::string host_, port_;

public:
    PlainTransport(std::string host, std::string port) : host_(std::move(host)), port_(std::move(port)) {}

    std::string post(const std::string& body) override {
        FdCloser fd{connectTcp(host_, port_)};
        std::string r = buildHttpPost(host_, port_, body);
        for (size_t sent = 0; sent < r.size();) {
            ssize_t n = send(fd.fd, r.data() + sent, r.size() - sent, 0);
            if (n <= 0) throw std::runtime_error("erro ao enviar requisicao");
            sent += (size_t)n;
        }
        std::string resp;
        char buf[4096];
        while (!httpComplete(resp)) {
            ssize_t n = recv(fd.fd, buf, sizeof buf, 0);
            if (n <= 0) break;
            resp.append(buf, (size_t)n);
        }
        return httpBody(resp);
    }
};

// ============================ IEC 62351-3: TLS ============================
inline std::string opensslErrors() {
    std::string out;
    unsigned long e;
    char b[256];
    while ((e = ERR_get_error()) != 0) {
        ERR_error_string_n(e, b, sizeof b);
        if (!out.empty()) out += "; ";
        out += b;
    }
    return out.empty() ? "sem detalhes" : out;
}

struct TlsConfig {
    std::string ca;          // CA que assina o certificado do servidor
    std::string cert, key;   // identidade deste cliente (autenticação mútua)
    std::string crl;         // opcional: lista de revogação (PEM)
    std::string serverName;  // opcional: nome esperado no certificado (padrão: host)
};

class TlsTransport : public Transport {
    std::string host_, port_, verifyName_;
    SSL_CTX* ctx_ = nullptr;
    const EventLog& log_;
    Nsm& nsm_;

    [[noreturn]] void failCtx(const std::string& what) {
        std::string e = opensslErrors();
        SSL_CTX_free(ctx_);
        ctx_ = nullptr;
        throw std::runtime_error("TLS: " + what + " (" + e + ")");
    }

public:
    TlsTransport(std::string host, std::string port, const TlsConfig& cfg, const EventLog& log, Nsm& nsm)
        : host_(std::move(host)), port_(std::move(port)), log_(log), nsm_(nsm) {
        verifyName_ = cfg.serverName.empty() ? host_ : cfg.serverName;
        ctx_ = SSL_CTX_new(TLS_client_method());
        if (!ctx_) throw std::runtime_error("TLS: SSL_CTX_new falhou");

        // Perfil 62351-3: versão mínima TLS 1.2, sem compressão (CRIME), sem renegociação insegura
        SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION);
        SSL_CTX_set_options(ctx_, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
        // Apenas AEAD (AES-GCM) com troca de chaves efêmera ECDHE (sigilo perfeito)
        if (!SSL_CTX_set_cipher_list(ctx_,
                "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
                "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"))
            failCtx("lista de cifras TLS 1.2 recusada");
        if (!SSL_CTX_set_ciphersuites(ctx_, "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256"))
            failCtx("suites TLS 1.3 recusadas");

        // Autenticação mútua: confiamos só na CA informada e apresentamos nosso certificado
        if (SSL_CTX_load_verify_locations(ctx_, cfg.ca.c_str(), nullptr) != 1) failCtx("CA invalida: " + cfg.ca);
        if (SSL_CTX_use_certificate_chain_file(ctx_, cfg.cert.c_str()) != 1) failCtx("certificado: " + cfg.cert);
        if (SSL_CTX_use_PrivateKey_file(ctx_, cfg.key.c_str(), SSL_FILETYPE_PEM) != 1) failCtx("chave: " + cfg.key);
        if (SSL_CTX_check_private_key(ctx_) != 1) failCtx("chave nao corresponde ao certificado");
        SSL_CTX_set_verify(ctx_, SSL_VERIFY_PEER, nullptr);

        if (!cfg.crl.empty()) {  // revogação de certificados (CRL)
            X509_STORE* st = SSL_CTX_get_cert_store(ctx_);
            X509_LOOKUP* lk = X509_STORE_add_lookup(st, X509_LOOKUP_file());
            if (!lk || X509_load_crl_file(lk, cfg.crl.c_str(), X509_FILETYPE_PEM) != 1) failCtx("CRL invalida: " + cfg.crl);
            X509_STORE_set_flags(st, X509_V_FLAG_CRL_CHECK);
        }
    }
    TlsTransport(const TlsTransport&) = delete;
    TlsTransport& operator=(const TlsTransport&) = delete;
    ~TlsTransport() override { SSL_CTX_free(ctx_); }

    std::string post(const std::string& body) override {
        nsm_.tlsHandshakes++;
        FdCloser fd{connectTcp(host_, port_)};
        std::unique_ptr<SSL, decltype(&SSL_free)> ssl(SSL_new(ctx_), SSL_free);
        if (!ssl) throw std::runtime_error("TLS: SSL_new falhou");
        SSL_set_fd(ssl.get(), fd.fd);

        // o certificado do servidor DEVE corresponder ao nome (ou IP) esperado
        in_addr a4;
        in6_addr a6;
        bool isIp = inet_pton(AF_INET, verifyName_.c_str(), &a4) == 1 ||
                    inet_pton(AF_INET6, verifyName_.c_str(), &a6) == 1;
        if (isIp) {
            if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl.get()), verifyName_.c_str()) != 1)
                throw std::runtime_error("TLS: IP de verificacao invalido");
        } else {
            SSL_set1_host(ssl.get(), verifyName_.c_str());
            SSL_set_tlsext_host_name(ssl.get(), verifyName_.c_str());
        }

        if (SSL_connect(ssl.get()) != 1) {
            long vr = SSL_get_verify_result(ssl.get());
            std::string why = vr != X509_V_OK ? std::string("verificacao do certificado: ") + X509_verify_cert_error_string(vr)
                                               : opensslErrors();
            nsm_.tlsFailures++;
            log_.log(Severity::Alarm, "tls.handshake_failed", host_ + ":" + port_ + " — " + why);
            throw std::runtime_error("TLS: handshake falhou (" + why + ")");
        }
        log_.log(Severity::Info, "tls.established",
                 std::string(SSL_get_version(ssl.get())) + " " + SSL_get_cipher_name(ssl.get()) + " com " + verifyName_);

        std::string r = buildHttpPost(host_, port_, body);
        for (size_t sent = 0; sent < r.size();) {
            int n = SSL_write(ssl.get(), r.data() + sent, (int)(r.size() - sent));
            if (n <= 0) throw std::runtime_error("TLS: erro ao enviar (" + opensslErrors() + ")");
            sent += (size_t)n;
        }
        std::string resp, why;
        char buf[4096];
        while (!httpComplete(resp)) {
            int n = SSL_read(ssl.get(), buf, sizeof buf);
            if (n <= 0) { why = opensslErrors(); break; }  // fim da conexão ou alerta TLS
            resp.append(buf, (size_t)n);
        }
        if (resp.empty()) {
            // Em TLS 1.3 o servidor só rejeita o certificado do CLIENTE depois do handshake:
            // o alerta chega aqui, na primeira leitura.
            nsm_.tlsFailures++;
            log_.log(Severity::Alarm, "tls.peer_rejected", host_ + ":" + port_ + " — " + why);
            throw std::runtime_error("TLS: o servidor encerrou a conexao sem responder (" + why +
                                     "); verifique se o certificado do cliente e aceito pelo servidor");
        }
        SSL_shutdown(ssl.get());
        return httpBody(resp);
    }
};

// ============================ JSON-RPC ============================
// Extrai o valor string de "chave":"valor" (suficiente para as respostas que usamos).
inline std::string jsonString(const std::string& json, const std::string& key) {
    size_t k = json.find("\"" + key + "\"");
    if (k == std::string::npos) return "";
    size_t c = json.find(':', k);
    size_t q = json.find_first_not_of(" ", c + 1);
    if (q == std::string::npos || json[q] != '"') return "";
    size_t e = json.find('"', q + 1);
    return json.substr(q + 1, e - q - 1);
}

class JsonRpcClient {
    Transport& t_;
    int id_ = 1;

public:
    explicit JsonRpcClient(Transport& t) : t_(t) {}
    std::string call(const std::string& method, const std::string& params) {
        std::ostringstream b;
        b << "{\"jsonrpc\":\"2.0\",\"id\":" << id_++ << ",\"method\":\"" << method << "\",\"params\":" << params << "}";
        std::string resp = t_.post(b.str());
        if (resp.find("\"error\"") != std::string::npos) throw std::runtime_error("erro do no: " + resp);
        return resp;
    }
};

}  // namespace iec62351
