// Testes unitários das camadas IEC 62351 e do codificador ABI.
// g++ -std=c++17 -O2 -o test_iec62351 test_iec62351.cpp -lssl -lcrypto && ./test_iec62351
#include <cstdio>

#include "eth_abi.hpp"
#include "iec62351.hpp"
#include "transport.hpp"

using namespace iec62351;

static int failures = 0;
#define CHECK(c)                                                         \
    do {                                                                 \
        if (!(c)) { std::printf("FALHOU  %s:%d  %s\n", __FILE__, __LINE__, #c); failures++; } \
        else std::printf("ok      %s\n", #c);                           \
    } while (0)

int main() {
    // --- primitivas ---
    {   // RFC 4231, caso 1
        Bytes key(20, 0x0b);
        std::string d = "Hi There";
        CHECK(toHex(hmacSha256(key, Bytes(d.begin(), d.end()))) ==
              "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        std::string t = "transfer(address,uint256)";
        CHECK(toHex(eth::selector(t)) == "a9059cbb");
        CHECK(toHex(eth::keccak256({})) == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
    }

    // --- 62351-9: chaves ---
    Bytes master(32, 0x42);
    KeyManager km(master, 3600);
    CHECK(km.derive(5) == km.derive(5));
    CHECK(km.derive(5) != km.derive(6));
    CHECK(KeyManager(Bytes(32, 0x43), 3600).derive(5) != km.derive(5));
    CHECK(km.currentKeyId(7200) == 2 && km.currentKeyId(7199) == 1);

    // --- 62351-5/-6: autenticação ---
    EventLog log("");
    Nsm nsm;
    std::remove("test_seq.state");
    const uint64_t now = 1800000000;
    Bytes payload = {1, 2, 3, 4, 5, 6, 7, 8};
    {
        Authenticator auth(km, "sensor-gw-01", "test_seq.state", log, nsm);
        SecurePdu p1 = auth.protect(payload, now), p2 = auth.protect(payload, now + 1);
        CHECK(p1.seq == 1 && p2.seq == 2);

        uint64_t rx = 0;  // estado do receptor
        CHECK(verifyPdu(km, p1, rx, now, 300).ok);
        CHECK(!verifyPdu(km, p1, rx, now, 300).ok);                       // replay
        { SecurePdu t = p2; t.payload[0] ^= 1; CHECK(!verifyPdu(km, t, rx, now, 300).ok); }   // adulterado
        { SecurePdu t = p2; t.tag[0] ^= 1;     CHECK(!verifyPdu(km, t, rx, now, 300).ok); }   // tag errada
        { SecurePdu t = p2; t.sourceId = "outro"; CHECK(!verifyPdu(km, t, rx, now, 300).ok); } // identidade trocada
        { SecurePdu t = p2; t.seq = 99;        CHECK(!verifyPdu(km, t, rx, now, 300).ok); }   // seq alterada
        CHECK(rx == 1);                                                   // forjados não avançam o estado
        CHECK(verifyPdu(km, p2, rx, now + 1, 300).ok);
        SecurePdu p3 = auth.protect(payload, now + 2);
        CHECK(!verifyPdu(km, p3, rx, now + 1000, 300).ok);                // fora da janela de tempo
        uint64_t rx2 = 2;
        CHECK(!verifyPdu(KeyManager(Bytes(32, 0x43), 3600), p3, rx2, now + 2, 300).ok);  // chave mestra errada
    }
    {   // reinício do processo: o contador continua de onde parou
        Authenticator auth2(km, "sensor-gw-01", "test_seq.state", log, nsm);
        CHECK(auth2.protect(payload, now + 5).seq == 4);
    }
    {   // rotação de chave
        uint64_t before = nsm.keyRotations;
        Authenticator auth3(km, "sensor-gw-01", "test_seq.state", log, nsm);
        auth3.protect(payload, now);
        auth3.protect(payload, now + 3600);
        CHECK(nsm.keyRotations == before + 1);
    }
    {   // estado corrompido é recusado (não zera o contador)
        { std::ofstream f("test_seq.state"); f << "lixo\n"; }
        bool threw = false;
        try { Authenticator a(km, "x", "test_seq.state", log, nsm); } catch (const std::exception&) { threw = true; }
        CHECK(threw);
    }
    std::remove("test_seq.state");

    // --- 62351-8: RBAC ---
    {
        Rbac r;
        r.assign("op", Role::Operator);
        r.assign("viewer", Role::Viewer);
        r.assign("sec", Role::SecAdm);
        CHECK(r.allowed("op", Right::DATAFLOW));
        CHECK(!r.allowed("viewer", Right::DATAFLOW));
        CHECK(r.allowed("viewer", Right::READ));
        CHECK(!r.allowed("sec", Right::DATAFLOW));
        CHECK(!r.allowed("desconhecido", Right::VIEW));  // negar por padrão
        CHECK(parseRole("operator") == Role::Operator);
    }

    // --- 62351-14: log sem injeção de linhas ---
    CHECK(EventLog::sanitize("a\nb\r[ALARM] falso") == "a b [ALARM] falso");

    // --- HTTP ---
    CHECK(httpComplete("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"));
    CHECK(!httpComplete("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc"));
    CHECK(httpBody("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n") == "abc");

    // --- ABI ---
    {
        std::string cd = eth::encodeStoreReading(1700000000, -2357, 7, Bytes(32, 0xab));
        CHECK(cd.size() == 2 + 8 + 4 * 64);
        CHECK(cd.substr(2, 8) == toHex(eth::selector("storeReading(uint256,int256,uint64,bytes32)")));
        CHECK(cd.substr(2 + 8 + 64, 64) == "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff6cb");
    }

    std::printf("\n%s (%d falha(s))\n", failures ? "FALHOU" : "TODOS OS TESTES PASSARAM", failures);
    return failures ? 1 : 0;
}
