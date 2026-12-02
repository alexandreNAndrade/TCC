// iec62351.hpp — camadas de segurança inspiradas na série IEC 62351
// (segurança para comunicação em sistemas de energia), aplicadas entre o dado
// bruto e o transporte. Depende apenas de OpenSSL (libcrypto).
//
//  Parte      Tema                                    Onde está aqui
//  ---------  --------------------------------------  ------------------------------
//  62351-3    Perfis TLS sobre TCP/IP                 transport.hpp (TlsTransport)
//  62351-5/-6 Autenticação da mensagem (HMAC, seq.)   Authenticator / SecurePdu
//  62351-7    Gestão de rede e sistema (NSM)          Nsm
//  62351-8    Controle de acesso por papéis (RBAC)    Rbac / Role / Right
//  62351-9    Gestão de chaves                        KeyManager
//  62351-10   Arquitetura de segurança                (organização em camadas do sender)
//  62351-14   Registro de eventos de segurança        EventLog
#pragma once

#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace iec62351 {

using Bytes = std::vector<uint8_t>;

// ============================ utilitários ============================
inline std::string toHex(const Bytes& v) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (uint8_t b : v) { s += d[b >> 4]; s += d[b & 15]; }
    return s;
}

inline Bytes fromHex(const std::string& s) {
    if (s.size() % 2) throw std::runtime_error("hex com tamanho impar");
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        throw std::runtime_error("caractere hex invalido");
    };
    Bytes out;
    for (size_t i = 0; i < s.size(); i += 2) out.push_back((uint8_t)(nib(s[i]) << 4 | nib(s[i + 1])));
    return out;
}

// anexa o inteiro v em n bytes, big-endian
inline void putBe(Bytes& b, uint64_t v, int n) {
    for (int i = n - 1; i >= 0; i--) b.push_back((uint8_t)(v >> (8 * i)));
}

inline Bytes hmacSha256(const Bytes& key, const Bytes& data) {
    unsigned int len = 0;
    Bytes out(EVP_MAX_MD_SIZE);
    const uint8_t dummy = 0;
    if (!HMAC(EVP_sha256(), key.data(), (int)key.size(), data.empty() ? &dummy : data.data(),
              data.size(), out.data(), &len))
        throw std::runtime_error("HMAC-SHA256 falhou");
    out.resize(len);
    return out;
}

// ============================ IEC 62351-14: eventos de segurança ============================
enum class Severity { Info, Notice, Warning, Alarm };

inline const char* severityName(Severity s) {
    switch (s) {
        case Severity::Info: return "INFO";
        case Severity::Notice: return "NOTICE";
        case Severity::Warning: return "WARNING";
        case Severity::Alarm: return "ALARM";
    }
    return "?";
}

class EventLog {
    std::string path_;

public:
    explicit EventLog(std::string path = "") : path_(std::move(path)) {}

    // evita injeção de linhas falsas no log (CR/LF e controles viram espaço)
    static std::string sanitize(std::string s) {
        for (char& c : s)
            if ((unsigned char)c < 0x20 || c == 0x7f) c = ' ';
        return s;
    }

    void log(Severity sev, const std::string& event, const std::string& detail) const {
        time_t now = time(nullptr);
        struct tm tmv;
        gmtime_r(&now, &tmv);
        char ts[32];
        strftime(ts, sizeof ts, "%Y-%m-%dT%H:%M:%SZ", &tmv);
        std::ostringstream l;
        l << ts << " [" << severityName(sev) << "] " << sanitize(event) << " - " << sanitize(detail);
        if (!path_.empty()) {
            std::ofstream f(path_, std::ios::app);
            f << l.str() << "\n";
        }
        if (sev >= Severity::Warning) std::cerr << "[62351-14] " << l.str() << "\n";
    }
};

// ============================ IEC 62351-7: contadores NSM ============================
struct Nsm {
    uint64_t pdusProtected = 0;  // PDUs autenticados
    uint64_t pdusSent = 0;       // enviados ao nó
    uint64_t pdusRejected = 0;   // recusados (revert on-chain)
    uint64_t rbacDenied = 0;     // acessos negados pelo RBAC
    uint64_t tlsHandshakes = 0;  // handshakes TLS tentados
    uint64_t tlsFailures = 0;    // handshakes TLS que falharam
    uint64_t keyRotations = 0;   // rotações de chave de sessão

    std::string report() const {
        std::ostringstream o;
        o << "NSM: pdus_protegidos=" << pdusProtected << " pdus_enviados=" << pdusSent
          << " pdus_recusados=" << pdusRejected << " rbac_negados=" << rbacDenied
          << " tls_handshakes=" << tlsHandshakes << " tls_falhas=" << tlsFailures
          << " rotacoes_chave=" << keyRotations;
        return o.str();
    }
};

// ============================ IEC 62351-8: RBAC ============================
enum class Role { Viewer, Operator, Engineer, SecAdm, SecAud };

namespace Right {
constexpr uint32_t VIEW = 1, READ = 2, DATAFLOW = 4, CONTROL = 8, CONFIG = 16, SECADM = 32, AUDIT = 64;
}

inline uint32_t rightsOf(Role r) {
    using namespace Right;
    switch (r) {
        case Role::Viewer: return VIEW | READ;
        case Role::Operator: return VIEW | READ | DATAFLOW | CONTROL;
        case Role::Engineer: return VIEW | READ | DATAFLOW | CONFIG;
        case Role::SecAdm: return VIEW | SECADM;
        case Role::SecAud: return VIEW | AUDIT;
    }
    return 0;
}

inline Role parseRole(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return std::toupper(c); });
    if (s == "VIEWER") return Role::Viewer;
    if (s == "OPERATOR") return Role::Operator;
    if (s == "ENGINEER") return Role::Engineer;
    if (s == "SECADM") return Role::SecAdm;
    if (s == "SECAUD") return Role::SecAud;
    throw std::runtime_error("papel desconhecido: " + s);
}

class Rbac {
    std::map<std::string, Role> users_;

public:
    void assign(const std::string& id, Role r) { users_[id] = r; }

    // negar por padrão: identidade desconhecida não tem nenhum direito
    bool allowed(const std::string& id, uint32_t right) const {
        auto it = users_.find(id);
        return it != users_.end() && (rightsOf(it->second) & right) == right;
    }

    // formato: "<identidade> <PAPEL>" por linha; '#' inicia comentário
    static Rbac load(const std::string& path) {
        std::ifstream f(path);
        if (!f) throw std::runtime_error("arquivo RBAC nao encontrado: " + path);
        Rbac r;
        std::string line;
        int n = 0;
        while (std::getline(f, line)) {
            n++;
            size_t h = line.find('#');
            if (h != std::string::npos) line.resize(h);
            std::istringstream is(line);
            std::string id, role;
            if (!(is >> id)) continue;
            if (!(is >> role)) throw std::runtime_error(path + ":" + std::to_string(n) + ": papel ausente");
            r.assign(id, parseRole(role));
        }
        return r;
    }
};

// identidade = CN do certificado X.509 (o papel fica vinculado a ela, como na 62351-8)
inline std::string certificateCommonName(const std::string& pemPath) {
    FILE* f = fopen(pemPath.c_str(), "r");
    if (!f) throw std::runtime_error("nao foi possivel abrir o certificado: " + pemPath);
    X509* x = PEM_read_X509(f, nullptr, nullptr, nullptr);
    fclose(f);
    if (!x) throw std::runtime_error("certificado PEM invalido: " + pemPath);
    char buf[256];
    int n = X509_NAME_get_text_by_NID(X509_get_subject_name(x), NID_commonName, buf, sizeof buf);
    X509_free(x);
    if (n <= 0) throw std::runtime_error("certificado sem CN: " + pemPath);
    return std::string(buf, (size_t)n);
}

// ============================ IEC 62351-9: gestão de chaves ============================
// Chave mestra pré-compartilhada (PSK) -> chaves de sessão derivadas por HKDF-SHA256.
// keyId = floor(tempo / vida_útil): emissor e receptor derivam a mesma chave sem trocá-la
// de novo, e a chave rotaciona automaticamente a cada período.
class KeyManager {
    Bytes master_;
    uint32_t lifetime_;

public:
    KeyManager(Bytes master, uint32_t lifetimeSec) : master_(std::move(master)), lifetime_(lifetimeSec) {
        if (master_.size() != 32) throw std::runtime_error("chave mestra deve ter 32 bytes");
        if (lifetime_ == 0) throw std::runtime_error("vida util da chave deve ser > 0");
    }

    uint32_t lifetime() const { return lifetime_; }
    uint32_t currentKeyId(uint64_t now) const { return (uint32_t)(now / lifetime_); }

    Bytes derive(uint32_t keyId) const {
        const std::string salt = "IEC62351-9/session-key/v1";
        Bytes prk = hmacSha256(Bytes(salt.begin(), salt.end()), master_);  // HKDF-Extract
        Bytes info = {'k', 'e', 'y'};
        putBe(info, keyId, 4);
        info.push_back(0x01);
        return hmacSha256(prk, info);  // HKDF-Expand (1 bloco = 32 bytes)
    }
};

inline Bytes loadOrCreateMasterKey(const std::string& path, const EventLog& log) {
    std::ifstream f(path);
    if (f) {
        std::string hex;
        f >> hex;
        Bytes k = fromHex(hex);
        if (k.size() != 32) throw std::runtime_error("chave mestra invalida em " + path + " (esperado 64 hex)");
        return k;
    }
    Bytes k(32);
    if (RAND_bytes(k.data(), (int)k.size()) != 1) throw std::runtime_error("RAND_bytes falhou");
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) throw std::runtime_error("nao foi possivel criar " + path);
    std::string line = toHex(k) + "\n";
    ssize_t w = write(fd, line.data(), line.size());
    close(fd);
    if (w != (ssize_t)line.size()) throw std::runtime_error("falha ao gravar " + path);
    log.log(Severity::Warning, "key.master_created",
            "nova chave mestra em " + path + " — distribua ao centro de controle por canal seguro");
    return k;
}

// ============================ IEC 62351-5/-6: autenticação da mensagem ============================
struct SecurePdu {
    uint8_t version = 1;
    uint32_t keyId = 0;
    uint64_t seq = 0;        // contador monotônico: protege contra replay
    uint64_t timestamp = 0;  // segundos Unix
    std::string sourceId;    // identidade do emissor (CN do certificado)
    Bytes payload;
    Bytes tag;               // HMAC-SHA256
};

// serialização canônica coberta pelo MAC
inline Bytes macInput(const SecurePdu& p) {
    Bytes b;
    b.push_back(p.version);
    putBe(b, p.keyId, 4);
    putBe(b, p.seq, 8);
    putBe(b, p.timestamp, 8);
    putBe(b, p.sourceId.size(), 2);
    b.insert(b.end(), p.sourceId.begin(), p.sourceId.end());
    putBe(b, p.payload.size(), 4);
    b.insert(b.end(), p.payload.begin(), p.payload.end());
    return b;
}

// Lado emissor. O contador é persistido ANTES do envio: se o processo cair, nunca reutiliza um número.
class Authenticator {
    const KeyManager& km_;
    std::string sourceId_, stateFile_;
    const EventLog& log_;
    Nsm& nsm_;
    uint64_t lastSeq_ = 0;
    bool haveKey_ = false;
    uint32_t lastKeyId_ = 0;

    void persist(uint64_t seq) const {
        std::string tmp = stateFile_ + ".tmp";
        {
            std::ofstream f(tmp, std::ios::trunc);
            f << seq << "\n";
            f.flush();
            if (!f) throw std::runtime_error("nao foi possivel gravar o contador de sequencia");
        }
        if (rename(tmp.c_str(), stateFile_.c_str()) != 0)
            throw std::runtime_error("nao foi possivel atualizar " + stateFile_);
    }

public:
    Authenticator(const KeyManager& km, std::string sourceId, std::string stateFile, const EventLog& log, Nsm& nsm)
        : km_(km), sourceId_(std::move(sourceId)), stateFile_(std::move(stateFile)), log_(log), nsm_(nsm) {
        std::ifstream f(stateFile_);
        std::string line;
        if (f && std::getline(f, line)) {
            try {
                lastSeq_ = std::stoull(line);
            } catch (...) {
                // não zera em silêncio: voltar a 0 reabriria a janela de replay
                throw std::runtime_error("estado de sequencia corrompido em " + stateFile_);
            }
        }
    }

    uint64_t lastSeq() const { return lastSeq_; }

    SecurePdu protect(const Bytes& payload, uint64_t now) {
        SecurePdu p;
        p.keyId = km_.currentKeyId(now);
        if (!haveKey_) {
            log_.log(Severity::Info, "key.activated", "chave de sessao id=" + std::to_string(p.keyId));
            haveKey_ = true;
        } else if (p.keyId != lastKeyId_) {
            log_.log(Severity::Notice, "key.rotated",
                     "id " + std::to_string(lastKeyId_) + " -> " + std::to_string(p.keyId));
            nsm_.keyRotations++;
        }
        lastKeyId_ = p.keyId;

        p.seq = lastSeq_ + 1;
        persist(p.seq);
        lastSeq_ = p.seq;

        p.timestamp = now;
        p.sourceId = sourceId_;
        p.payload = payload;
        p.tag = hmacSha256(km_.derive(p.keyId), macInput(p));
        nsm_.pdusProtected++;
        return p;
    }
};

// Lado receptor (centro de controle): usado nos testes e como referência.
struct VerifyResult {
    bool ok;
    std::string reason;
};

inline VerifyResult verifyPdu(const KeyManager& km, const SecurePdu& p, uint64_t& lastSeq, uint64_t now,
                              uint32_t maxSkewSec) {
    if (p.version != 1) return {false, "versao nao suportada"};
    int64_t cur = (int64_t)km.currentKeyId(now);
    int64_t kid = (int64_t)p.keyId;
    if (kid < cur - 1 || kid > cur + 1) return {false, "key id fora da janela aceita"};
    if (p.tag.size() != 32) return {false, "tag com tamanho invalido"};
    Bytes expect = hmacSha256(km.derive(p.keyId), macInput(p));
    if (CRYPTO_memcmp(expect.data(), p.tag.data(), 32) != 0) return {false, "tag invalida"};
    // só depois do MAC válido tocamos no estado (evita que um forjador avance o contador)
    if (p.seq <= lastSeq) return {false, "replay: sequencia nao crescente"};
    uint64_t diff = now > p.timestamp ? now - p.timestamp : p.timestamp - now;
    if (diff > maxSkewSec) return {false, "timestamp fora da janela"};
    lastSeq = p.seq;
    return {true, "ok"};
}

}  // namespace iec62351
