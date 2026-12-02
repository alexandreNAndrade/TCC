// sender.cpp — gera dados e os transmite para o contrato SensorData (Solidity)
// via JSON-RPC (eth_sendTransaction). Sem dependências externas (POSIX sockets).
//
// Compilar:  g++ -std=c++17 -O2 -o sender sender.cpp
// Usar:      ./sender --contract 0xENDERECO [--rpc 127.0.0.1:8545] [--count 5] [--interval 1000]
//
// Requer um nó com conta desbloqueada (Anvil, Hardhat node, Ganache).

#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iostream>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

// ============================ Keccak-256 ============================
// (o mesmo hash usado pelo Ethereum; NÃO é o SHA3-256 padrão do NIST)
static inline uint64_t rotl64(uint64_t x, int n) { return (x << n) | (x >> (64 - n)); }

static void keccakf(uint64_t st[25]) {
    static const uint64_t rndc[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
    static const int rotc[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
                                 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
    static const int piln[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
                                 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};
    uint64_t bc[5], t;
    for (int r = 0; r < 24; r++) {
        for (int i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        t = st[1];
        for (int i = 0; i < 24; i++) {
            int j = piln[i];
            bc[0] = st[j];
            st[j] = rotl64(t, rotc[i]);
            t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = st[j + i];
            for (int i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= rndc[r];
    }
}

static std::vector<uint8_t> keccak256(const std::vector<uint8_t>& in) {
    const size_t rate = 136;
    uint64_t st[25] = {0};
    size_t pos = 0;
    auto absorb = [&](const uint8_t* block) {
        for (size_t i = 0; i < rate; i++) st[i / 8] ^= (uint64_t)block[i] << (8 * (i % 8));
        keccakf(st);
    };
    while (in.size() - pos >= rate) { absorb(in.data() + pos); pos += rate; }
    uint8_t last[136] = {0};
    std::memcpy(last, in.data() + pos, in.size() - pos);
    last[in.size() - pos] ^= 0x01;
    last[rate - 1] ^= 0x80;
    absorb(last);
    std::vector<uint8_t> out(32);
    for (size_t i = 0; i < 32; i++) out[i] = (uint8_t)(st[i / 8] >> (8 * (i % 8)));
    return out;
}

// ============================ Utilitários hex/ABI ============================
static std::string toHex(const std::vector<uint8_t>& v) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (uint8_t b : v) { s += d[b >> 4]; s += d[b & 15]; }
    return s;
}

// Codifica um inteiro de 256 bits (big-endian). Valores negativos usam complemento de dois.
static std::vector<uint8_t> encodeInt256(int64_t v) {
    std::vector<uint8_t> w(32, v < 0 ? 0xff : 0x00);
    uint64_t u = (uint64_t)v;
    for (int i = 0; i < 8; i++) w[31 - i] = (uint8_t)(u >> (8 * i));
    return w;
}

static std::vector<uint8_t> encodeUint256(uint64_t v) { return encodeInt256((int64_t)v); }

// calldata = selector(4 bytes) + argumentos de 32 bytes
static std::string encodeStoreReading(uint64_t timestamp, int64_t value) {
    const std::string sig = "storeReading(uint256,int256)";
    auto h = keccak256(std::vector<uint8_t>(sig.begin(), sig.end()));
    std::vector<uint8_t> data(h.begin(), h.begin() + 4);
    auto a = encodeUint256(timestamp), b = encodeInt256(value);
    data.insert(data.end(), a.begin(), a.end());
    data.insert(data.end(), b.begin(), b.end());
    return "0x" + toHex(data);
}

// ============================ HTTP / JSON-RPC mínimo ============================
static std::string dechunk(const std::string& body) {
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

static std::string httpPost(const std::string& host, const std::string& port, const std::string& body) {
    addrinfo hints{}, *res = nullptr;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0)
        throw std::runtime_error("nao foi possivel resolver " + host);
    int fd = -1;
    for (addrinfo* a = res; a; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, a->ai_addr, a->ai_addrlen) == 0) break;
        close(fd); fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) throw std::runtime_error("falha ao conectar em " + host + ":" + port + " (o no esta rodando?)");

    std::ostringstream req;
    req << "POST / HTTP/1.1\r\nHost: " << host << ":" << port << "\r\n"
        << "Content-Type: application/json\r\nContent-Length: " << body.size() << "\r\n"
        << "Connection: close\r\n\r\n" << body;
    std::string r = req.str();
    for (size_t sent = 0; sent < r.size();) {
        ssize_t n = send(fd, r.data() + sent, r.size() - sent, 0);
        if (n <= 0) { close(fd); throw std::runtime_error("erro ao enviar requisicao"); }
        sent += n;
    }
    std::string resp;
    char buf[4096];
    ssize_t n;
    while ((n = recv(fd, buf, sizeof buf, 0)) > 0) resp.append(buf, n);
    close(fd);

    size_t split = resp.find("\r\n\r\n");
    if (split == std::string::npos) throw std::runtime_error("resposta HTTP invalida");
    std::string headers = resp.substr(0, split), payload = resp.substr(split + 4);
    if (headers.find("hunked") != std::string::npos) payload = dechunk(payload);
    return payload;
}

// Extrai o valor string de "chave":"valor" (suficiente para as respostas que usamos).
static std::string jsonString(const std::string& json, const std::string& key) {
    size_t k = json.find("\"" + key + "\"");
    if (k == std::string::npos) return "";
    size_t c = json.find(':', k);
    size_t q = json.find_first_not_of(" ", c + 1);
    if (q == std::string::npos || json[q] != '"') return "";
    size_t e = json.find('"', q + 1);
    return json.substr(q + 1, e - q - 1);
}

static int g_id = 1;
static std::string rpc(const std::string& host, const std::string& port,
                       const std::string& method, const std::string& params) {
    std::ostringstream b;
    b << "{\"jsonrpc\":\"2.0\",\"id\":" << g_id++ << ",\"method\":\"" << method
      << "\",\"params\":" << params << "}";
    std::string resp = httpPost(host, port, b.str());
    if (resp.find("\"error\"") != std::string::npos)
        throw std::runtime_error("erro do no: " + resp);
    return resp;
}

// ============================ Geração de dados ============================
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

// ============================ main ============================
int main(int argc, char** argv) {
    std::string rpcAddr = "127.0.0.1:8545", contract, from;
    int count = 5, intervalMs = 1000;

    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        auto val = [&]() -> std::string {
            if (i + 1 >= argc) { std::cerr << "faltou valor para " << a << "\n"; std::exit(1); }
            return argv[++i];
        };
        if (a == "--rpc") rpcAddr = val();
        else if (a == "--contract") contract = val();
        else if (a == "--from") from = val();
        else if (a == "--count") count = std::atoi(val().c_str());
        else if (a == "--interval") intervalMs = std::atoi(val().c_str());
        else { std::cerr << "argumento desconhecido: " << a << "\n"; return 1; }
    }
    if (contract.empty()) {
        std::cerr << "uso: " << argv[0]
                  << " --contract 0xENDERECO [--rpc host:porta] [--from 0xCONTA] [--count N] [--interval ms]\n";
        return 1;
    }
    size_t colon = rpcAddr.rfind(':');
    std::string host = rpcAddr.substr(0, colon), port = rpcAddr.substr(colon + 1);

    try {
        if (from.empty()) {
            std::string r = rpc(host, port, "eth_accounts", "[]");
            size_t q = r.find("\"0x");
            if (q == std::string::npos) throw std::runtime_error("nenhuma conta desbloqueada no no");
            from = r.substr(q + 1, r.find('"', q + 1) - q - 1);
        }
        std::cout << "Conta: " << from << "\nContrato: " << contract << "\n\n";

        SensorSimulator sensor;
        for (int n = 1; n <= count; n++) {
            uint64_t ts = (uint64_t)std::time(nullptr);
            int64_t value = sensor.next();
            std::string data = encodeStoreReading(ts, value);

            std::string params = "[{\"from\":\"" + from + "\",\"to\":\"" + contract +
                                 "\",\"data\":\"" + data + "\"}]";
            std::string txHash = jsonString(rpc(host, port, "eth_sendTransaction", params), "result");
            std::cout << "[" << n << "/" << count << "] ts=" << ts << " valor=" << value / 100.0
                      << " tx=" << txHash << std::flush;

            // aguarda a confirmação
            bool ok = false;
            for (int t = 0; t < 40; t++) {
                std::string rc = rpc(host, port, "eth_getTransactionReceipt", "[\"" + txHash + "\"]");
                if (rc.find("\"status\"") != std::string::npos) {
                    ok = jsonString(rc, "status") == "0x1";
                    std::cout << (ok ? "  confirmada\n" : "  FALHOU (revert)\n");
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(250));
                if (t == 39) std::cout << "  sem recibo (timeout)\n";
            }
            if (n < count) std::this_thread::sleep_for(std::chrono::milliseconds(intervalMs));
        }
    } catch (const std::exception& e) {
        std::cerr << "\nErro: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
