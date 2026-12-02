// eth_abi.hpp — Keccak-256 (o hash do Ethereum, NÃO o SHA3-256 do NIST) e codificação ABI.
#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "iec62351.hpp"

namespace eth {

using iec62351::Bytes;

static inline uint64_t rotl64(uint64_t x, int n) { return (x << n) | (x >> (64 - n)); }

inline void keccakf(uint64_t st[25]) {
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

inline Bytes keccak256(const Bytes& in) {
    const size_t rate = 136;
    uint64_t st[25] = {0};
    size_t pos = 0;
    auto absorb = [&](const uint8_t* block) {
        for (size_t i = 0; i < rate; i++) st[i / 8] ^= (uint64_t)block[i] << (8 * (i % 8));
        keccakf(st);
    };
    while (in.size() - pos >= rate) { absorb(in.data() + pos); pos += rate; }
    uint8_t last[136] = {0};
    if (in.size() > pos) std::memcpy(last, in.data() + pos, in.size() - pos);
    last[in.size() - pos] ^= 0x01;
    last[rate - 1] ^= 0x80;
    absorb(last);
    Bytes out(32);
    for (size_t i = 0; i < 32; i++) out[i] = (uint8_t)(st[i / 8] >> (8 * (i % 8)));
    return out;
}

// inteiro de 256 bits big-endian; negativos em complemento de dois
inline Bytes encodeInt256(int64_t v) {
    Bytes w(32, v < 0 ? 0xff : 0x00);
    uint64_t u = (uint64_t)v;
    for (int i = 0; i < 8; i++) w[31 - i] = (uint8_t)(u >> (8 * i));
    return w;
}
inline Bytes encodeUint256(uint64_t v) { return encodeInt256((int64_t)v); }

inline Bytes selector(const std::string& signature) {
    Bytes h = keccak256(Bytes(signature.begin(), signature.end()));
    return Bytes(h.begin(), h.begin() + 4);
}

// calldata de storeReading(uint256 timestamp, int256 value, uint64 seq, bytes32 tag)
inline std::string encodeStoreReading(uint64_t timestamp, int64_t value, uint64_t seq, const Bytes& tag32) {
    if (tag32.size() != 32) throw std::runtime_error("tag deve ter 32 bytes");
    Bytes data = selector("storeReading(uint256,int256,uint64,bytes32)");
    for (const Bytes& w : {encodeUint256(timestamp), encodeInt256(value), encodeUint256(seq), tag32})
        data.insert(data.end(), w.begin(), w.end());
    return "0x" + iec62351::toHex(data);
}

}  // namespace eth
