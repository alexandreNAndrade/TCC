// sender.cpp — gateway que gera dados e os transmite ao contrato SensorData com a
// arquitetura de segurança da IEC 62351 entre o dado bruto e a comunicação:
//
//   dado bruto ──► [RBAC 62351-8] ──► [PDU autenticado 62351-5/-6 + chaves 62351-9]
//        ──► [eventos 62351-14 / NSM 62351-7] ──► [TLS mútuo 62351-3] ──► nó Ethereum
//
// Compilar: g++ -std=c++17 -O2 -o sender sender.cpp -lssl -lcrypto
// Ver README.md para uso.

#include <chrono>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <memory>
#include <random>
#include <thread>

#include "eth_abi.hpp"
#include "iec62351.hpp"
#include "transport.hpp"

using namespace iec62351;

// ============================ Geração de dados (dado bruto) ============================
// Simula um sensor de temperatura (passeio aleatório) e devolve centésimos de °C.
class SensorSimulator {
    std::mt19937 rng{std::random_device{}()};
    std::normal_distribution<double> step{0.0, 0.4};
    double temp = 22.0;

public:
    int64_t next() {
        temp += step(rng);
        return (int64_t)(temp * 100.0);  // 23.57 -> 2357
    }
};

// endereços entram em JSON: validar evita injeção de campos
static bool isAddress(const std::string& a) {
    if (a.size() != 42 || a[0] != '0' || a[1] != 'x') return false;
    for (size_t i = 2; i < a.size(); i++)
        if (!std::isxdigit((unsigned char)a[i])) return false;
    return true;
}

struct Options {
    std::string rpc = "127.0.0.1:8545", contract, from;
    int count = 5, interval = 1000;
    bool insecure = false;
    std::string user;  // só com --insecure
    std::string ca = "certs/ca.crt", cert = "certs/client.crt", key = "certs/client.key", crl, serverName;
    std::string rbacFile = "rbac.conf", masterKeyFile = "master.key", stateFile = "seq.state",
                logFile = "security_events.log";
    uint32_t keyLifetime = 3600;
};

static void usage(const char* p) {
    std::cerr << "uso: " << p << " --contract 0xENDERECO [opcoes]\n"
              << "  --rpc host:porta        no Ethereum (padrao 127.0.0.1:8545)\n"
              << "  --from 0xCONTA          conta remetente (padrao: primeira de eth_accounts)\n"
              << "  --count N --interval ms numero de leituras e intervalo\n"
              << "  --ca/--cert/--key PEM   TLS mutuo (padrao certs/ca.crt, client.crt, client.key)\n"
              << "  --crl PEM               lista de revogacao de certificados (opcional)\n"
              << "  --server-name NOME      nome esperado no certificado do servidor\n"
              << "  --rbac ARQ              tabela identidade->papel (padrao rbac.conf)\n"
              << "  --master-key ARQ        chave mestra PSK (padrao master.key; criada se ausente)\n"
              << "  --key-lifetime SEG      vida util da chave de sessao (padrao 3600)\n"
              << "  --state ARQ --log ARQ   contador de sequencia e log de eventos\n"
              << "  --insecure --user NOME  SEM TLS (somente desenvolvimento)\n";
}

int main(int argc, char** argv) {
    Options o;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        auto val = [&]() -> std::string {
            if (i + 1 >= argc) { std::cerr << "faltou valor para " << a << "\n"; std::exit(1); }
            return argv[++i];
        };
        if (a == "--rpc") o.rpc = val();
        else if (a == "--contract") o.contract = val();
        else if (a == "--from") o.from = val();
        else if (a == "--count") o.count = std::atoi(val().c_str());
        else if (a == "--interval") o.interval = std::atoi(val().c_str());
        else if (a == "--ca") o.ca = val();
        else if (a == "--cert") o.cert = val();
        else if (a == "--key") o.key = val();
        else if (a == "--crl") o.crl = val();
        else if (a == "--server-name") o.serverName = val();
        else if (a == "--rbac") o.rbacFile = val();
        else if (a == "--master-key") o.masterKeyFile = val();
        else if (a == "--key-lifetime") o.keyLifetime = (uint32_t)std::strtoul(val().c_str(), nullptr, 10);
        else if (a == "--state") o.stateFile = val();
        else if (a == "--log") o.logFile = val();
        else if (a == "--insecure") o.insecure = true;
        else if (a == "--user") o.user = val();
        else if (a == "--help" || a == "-h") { usage(argv[0]); return 0; }
        else { std::cerr << "argumento desconhecido: " << a << "\n"; usage(argv[0]); return 1; }
    }
    if (!isAddress(o.contract) || (!o.from.empty() && !isAddress(o.from))) {
        usage(argv[0]);
        std::cerr << "\n--contract (e --from, se usado) devem ser enderecos 0x + 40 hex\n";
        return 1;
    }
    size_t colon = o.rpc.rfind(':');
    if (colon == std::string::npos) { std::cerr << "--rpc deve ser host:porta\n"; return 1; }
    std::string host = o.rpc.substr(0, colon), port = o.rpc.substr(colon + 1);

    EventLog log(o.logFile);  // 62351-14
    Nsm nsm;                  // 62351-7
    try {
        // ---- identidade (62351-8): CN do certificado X.509 ----
        std::string identity;
        if (o.insecure) {
            if (o.user.empty()) throw std::runtime_error("--insecure exige --user");
            identity = o.user;
            log.log(Severity::Alarm, "tls.disabled", "transporte SEM IEC 62351-3 (--insecure), identidade nao autenticada");
        } else {
            identity = certificateCommonName(o.cert);
        }
        Rbac rbac = Rbac::load(o.rbacFile);

        // ---- chaves (62351-9) e autenticação da mensagem (62351-5/-6) ----
        KeyManager km(loadOrCreateMasterKey(o.masterKeyFile, log), o.keyLifetime);
        Authenticator auth(km, identity, o.stateFile, log, nsm);

        // ---- transporte (62351-3) ----
        std::unique_ptr<Transport> transport;
        if (o.insecure) transport = std::make_unique<PlainTransport>(host, port);
        else transport = std::make_unique<TlsTransport>(host, port, TlsConfig{o.ca, o.cert, o.key, o.crl, o.serverName}, log, nsm);
        JsonRpcClient rpc(*transport);

        std::string from = o.from;
        if (from.empty()) {
            std::string r = rpc.call("eth_accounts", "[]");
            size_t q = r.find("\"0x");
            if (q == std::string::npos) throw std::runtime_error("nenhuma conta desbloqueada no no");
            from = r.substr(q + 1, r.find('"', q + 1) - q - 1);
        }
        std::cout << "Identidade: " << identity << (o.insecure ? "  (INSEGURO)" : "  (certificado X.509)")
                  << "\nConta: " << from << "\nContrato: " << o.contract << "\n\n";

        SensorSimulator sensor;
        for (int n = 1; n <= o.count; n++) {
            // 1) dado bruto
            uint64_t ts = (uint64_t)std::time(nullptr);
            int64_t value = sensor.next();

            // 2) RBAC (62351-8): quem é a identidade e ela pode enviar dados?
            if (!rbac.allowed(identity, Right::DATAFLOW)) {
                nsm.rbacDenied++;
                log.log(Severity::Alarm, "rbac.denied", "identidade '" + identity + "' sem direito DATAFLOW");
                std::cerr << "Acesso negado pelo RBAC para '" << identity << "'\n" << nsm.report() << "\n";
                return 2;
            }

            // 3) PDU autenticado (62351-5/-6): contador anti-replay + HMAC com chave de sessão (62351-9)
            Bytes payload;
            putBe(payload, ts, 8);
            putBe(payload, (uint64_t)value, 8);
            SecurePdu pdu = auth.protect(payload, ts);

            // 4) codificação para o contrato e envio pelo canal TLS (62351-3)
            std::string data = eth::encodeStoreReading(ts, value, pdu.seq, pdu.tag);
            std::string params = "[{\"from\":\"" + from + "\",\"to\":\"" + o.contract + "\",\"data\":\"" + data + "\"}]";
            std::string txHash = jsonString(rpc.call("eth_sendTransaction", params), "result");
            nsm.pdusSent++;
            log.log(Severity::Info, "pdu.sent", "seq=" + std::to_string(pdu.seq) + " key=" + std::to_string(pdu.keyId) + " tx=" + txHash);
            std::cout << "[" << n << "/" << o.count << "] seq=" << pdu.seq << " ts=" << ts << " valor=" << value / 100.0
                      << " tx=" << txHash << std::flush;

            // 5) confirmação
            for (int t = 0; t < 40; t++) {
                std::string rc = rpc.call("eth_getTransactionReceipt", "[\"" + txHash + "\"]");
                if (rc.find("\"status\"") != std::string::npos) {
                    bool ok = jsonString(rc, "status") == "0x1";
                    if (!ok) {
                        nsm.pdusRejected++;
                        log.log(Severity::Warning, "pdu.rejected", "revert on-chain, seq=" + std::to_string(pdu.seq));
                    }
                    std::cout << (ok ? "  confirmada\n" : "  RECUSADA (revert)\n");
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(250));
                if (t == 39) std::cout << "  sem recibo (timeout)\n";
            }
            if (n < o.count) std::this_thread::sleep_for(std::chrono::milliseconds(o.interval));
        }
        log.log(Severity::Info, "nsm.report", nsm.report());
        std::cout << "\n" << nsm.report() << "\n";
    } catch (const std::exception& e) {
        log.log(Severity::Warning, "sender.error", e.what());
        std::cerr << "\nErro: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
