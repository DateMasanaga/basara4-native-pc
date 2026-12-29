// SPDX-License-Identifier: GPL-2.0-or-later
// Self-contained PS4 FPKG (.pkg) / PFS / PFSC extractor & non-destructive patch overlay engine.
// References PS4 PKG/PFS container layout and public fake-PKG keysets (GPL-2.0-or-later, shadPS4).

#include "ps4_pkg_patch.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace ps4patch {
namespace {

using Bytes = std::vector<uint8_t>;

// ============================================================================
// Endian & I/O helpers
// ============================================================================

inline uint16_t read_le16(const uint8_t* p) {
    return uint16_t(p[0]) | (uint16_t(p[1]) << 8);
}
inline uint32_t read_le32(const uint8_t* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
inline uint64_t read_le64(const uint8_t* p) {
    return uint64_t(read_le32(p)) | (uint64_t(read_le32(p + 4)) << 32);
}
inline uint32_t read_be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
inline uint64_t read_be64(const uint8_t* p) {
    return (uint64_t(read_be32(p)) << 32) | uint64_t(read_be32(p + 4));
}

bool read_at(std::ifstream& f, uint64_t off, void* dst, size_t len) {
    f.clear();
    f.seekg(static_cast<std::streamoff>(off), std::ios::beg);
    if (!f) return false;
    f.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(len));
    return f.gcount() == static_cast<std::streamsize>(len);
}

std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = char(c - 'A' + 'a');
    }
    return s;
}

// ============================================================================
// Self-contained SHA-256 & HMAC-SHA256
// ============================================================================

struct Sha256 {
    uint32_t h[8];
    uint8_t buf[64];
    size_t buf_len = 0;
    uint64_t total_len = 0;

    Sha256() { reset(); }

    void reset() {
        h[0] = 0x6a09e667u; h[1] = 0xbb67ae85u; h[2] = 0x3c6ef372u; h[3] = 0xa54ff53au;
        h[4] = 0x510e527fu; h[5] = 0x9b05688cu; h[6] = 0x1f83d9abu; h[7] = 0x5be0cd19u;
        buf_len = 0;
        total_len = 0;
    }

    static inline uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

    void process_block(const uint8_t b[64]) {
        static constexpr uint32_t k[64] = {
            0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
            0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
            0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
            0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
            0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
            0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
            0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
            0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
        };
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) w[i] = read_be32(b + i * 4);
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + k[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = bb; bb = a; a = t1 + t2;
        }
        h[0] += a; h[1] += bb; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    void update(const uint8_t* data, size_t len) {
        total_len += len;
        size_t pos = 0;
        if (buf_len > 0) {
            size_t take = std::min(64 - buf_len, len);
            std::memcpy(buf + buf_len, data, take);
            buf_len += take;
            pos += take;
            if (buf_len == 64) {
                process_block(buf);
                buf_len = 0;
            }
        }
        while (pos + 64 <= len) {
            process_block(data + pos);
            pos += 64;
        }
        if (pos < len) {
            buf_len = len - pos;
            std::memcpy(buf, data + pos, buf_len);
        }
    }

    void finish(uint8_t out[32]) {
        uint8_t pad[128] = {0};
        if (buf_len > 0) std::memcpy(pad, buf, buf_len);
        pad[buf_len] = 0x80;
        size_t pad_len = (buf_len < 56) ? 64 : 128;
        uint64_t bits = total_len * 8;
        for (int i = 0; i < 8; ++i) pad[pad_len - 1 - i] = uint8_t((bits >> (i * 8)) & 0xFF);
        process_block(pad);
        if (pad_len == 128) process_block(pad + 64);
        for (int i = 0; i < 8; ++i) {
            out[i * 4 + 0] = uint8_t(h[i] >> 24);
            out[i * 4 + 1] = uint8_t(h[i] >> 16);
            out[i * 4 + 2] = uint8_t(h[i] >> 8);
            out[i * 4 + 3] = uint8_t(h[i]);
        }
    }
};

void sha256_bytes(const uint8_t* data, size_t len, uint8_t out[32]) {
    Sha256 ctx;
    ctx.update(data, len);
    ctx.finish(out);
}

void hmac_sha256(const uint8_t* key, size_t key_len, const uint8_t* data, size_t data_len, uint8_t out[32]) {
    uint8_t kblock[64] = {0};
    if (key_len > 64) {
        sha256_bytes(key, key_len, kblock);
    } else {
        std::memcpy(kblock, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) {
        ipad[i] = kblock[i] ^ 0x36;
        opad[i] = kblock[i] ^ 0x5c;
    }
    uint8_t inner[32];
    Sha256 c1;
    c1.update(ipad, 64);
    c1.update(data, data_len);
    c1.finish(inner);

    Sha256 c2;
    c2.update(opad, 64);
    c2.update(inner, 32);
    c2.finish(out);
}

// ============================================================================
// Self-contained AES-128 (ECB, CBC-Decrypt, XTS-128-Decrypt for PS4 PFS)
// ============================================================================

static constexpr uint8_t kAesSbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static constexpr uint8_t kAesInvSbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

inline uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1) p ^= a;
        bool hi = (a & 0x80) != 0;
        a = uint8_t(a << 1);
        if (hi) a ^= 0x1b;
        b >>= 1;
    }
    return p;
}

struct Aes128 {
    uint8_t rk[176]; // 11 * 16 bytes

    void init(const uint8_t key[16]) {
        static constexpr uint8_t rcon[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};
        std::memcpy(rk, key, 16);
        for (int i = 4; i < 44; ++i) {
            uint8_t t[4];
            std::memcpy(t, rk + (i - 1) * 4, 4);
            if ((i % 4) == 0) {
                uint8_t tmp = t[0];
                t[0] = kAesSbox[t[1]] ^ rcon[(i / 4) - 1];
                t[1] = kAesSbox[t[2]];
                t[2] = kAesSbox[t[3]];
                t[3] = kAesSbox[tmp];
            }
            for (int j = 0; j < 4; ++j) rk[i * 4 + j] = rk[(i - 4) * 4 + j] ^ t[j];
        }
    }

    void encrypt_block(const uint8_t in[16], uint8_t out[16]) const {
        uint8_t s[16];
        for (int i = 0; i < 16; ++i) s[i] = in[i] ^ rk[i];
        for (int round = 1; round <= 10; ++round) {
            uint8_t t[16];
            // SubBytes + ShiftRows
            t[0]  = kAesSbox[s[0]];  t[1]  = kAesSbox[s[5]];  t[2]  = kAesSbox[s[10]]; t[3]  = kAesSbox[s[15]];
            t[4]  = kAesSbox[s[4]];  t[5]  = kAesSbox[s[9]];  t[6]  = kAesSbox[s[14]]; t[7]  = kAesSbox[s[3]];
            t[8]  = kAesSbox[s[8]];  t[9]  = kAesSbox[s[13]]; t[10] = kAesSbox[s[2]];  t[11] = kAesSbox[s[7]];
            t[12] = kAesSbox[s[12]]; t[13] = kAesSbox[s[1]];  t[14] = kAesSbox[s[6]];  t[15] = kAesSbox[s[11]];
            if (round < 10) {
                for (int c = 0; c < 4; ++c) {
                    uint8_t a0 = t[c*4+0], a1 = t[c*4+1], a2 = t[c*4+2], a3 = t[c*4+3];
                    s[c*4+0] = gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3;
                    s[c*4+1] = a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3;
                    s[c*4+2] = a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3);
                    s[c*4+3] = gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2);
                }
            } else {
                std::memcpy(s, t, 16);
            }
            const uint8_t* k = rk + round * 16;
            for (int i = 0; i < 16; ++i) s[i] ^= k[i];
        }
        std::memcpy(out, s, 16);
    }

    void decrypt_block(const uint8_t in[16], uint8_t out[16]) const {
        uint8_t s[16];
        const uint8_t* k = rk + 160;
        for (int i = 0; i < 16; ++i) s[i] = in[i] ^ k[i];
        for (int round = 9; round >= 0; --round) {
            uint8_t t[16];
            // InvShiftRows + InvSubBytes
            t[0]  = kAesInvSbox[s[0]];  t[1]  = kAesInvSbox[s[13]]; t[2]  = kAesInvSbox[s[10]]; t[3]  = kAesInvSbox[s[7]];
            t[4]  = kAesInvSbox[s[4]];  t[5]  = kAesInvSbox[s[1]];  t[6]  = kAesInvSbox[s[14]]; t[7]  = kAesInvSbox[s[11]];
            t[8]  = kAesInvSbox[s[8]];  t[9]  = kAesInvSbox[s[5]];  t[10] = kAesInvSbox[s[2]];  t[11] = kAesInvSbox[s[15]];
            t[12] = kAesInvSbox[s[12]]; t[13] = kAesInvSbox[s[9]];  t[14] = kAesInvSbox[s[6]];  t[15] = kAesInvSbox[s[3]];
            k = rk + round * 16;
            for (int i = 0; i < 16; ++i) t[i] ^= k[i];
            if (round > 0) {
                for (int c = 0; c < 4; ++c) {
                    uint8_t a0 = t[c*4+0], a1 = t[c*4+1], a2 = t[c*4+2], a3 = t[c*4+3];
                    s[c*4+0] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
                    s[c*4+1] = gf_mul(a0, 9)  ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
                    s[c*4+2] = gf_mul(a0, 13) ^ gf_mul(a1, 9)  ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
                    s[c*4+3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9)  ^ gf_mul(a3, 14);
                }
            } else {
                std::memcpy(s, t, 16);
            }
        }
        std::memcpy(out, s, 16);
    }
};

void aes128_cbc_decrypt_ivkey(const uint8_t ivkey[32], const uint8_t* in, uint8_t* out, size_t len) {
    // PS4 PKG convention: iv = ivkey[0..15], key = ivkey[16..31]
    Aes128 aes;
    aes.init(ivkey + 16);
    uint8_t iv[16];
    std::memcpy(iv, ivkey, 16);
    size_t blocks = len / 16;
    for (size_t i = 0; i < blocks; ++i) {
        uint8_t ct[16], dec[16];
        std::memcpy(ct, in + i * 16, 16);
        aes.decrypt_block(ct, dec);
        for (int j = 0; j < 16; ++j) out[i * 16 + j] = dec[j] ^ iv[j];
        std::memcpy(iv, ct, 16);
    }
}

void xts_mult(uint8_t t[16]) {
    uint8_t carry = 0;
    for (int k = 0; k < 16; ++k) {
        uint8_t next = (t[k] >> 7) & 1u;
        t[k] = uint8_t(((t[k] << 1) | carry) & 0xFFu);
        carry = next;
    }
    if (carry) t[0] ^= 0x87;
}

void pfs_xts_decrypt(const Aes128& data_aes, const Aes128& tweak_aes,
                     const uint8_t* src, uint8_t* dst, size_t len, uint64_t start_sector) {
    for (size_t off = 0; off + 0x1000 <= len; off += 0x1000) {
        uint64_t sec = start_sector + (off / 0x1000);
        uint8_t tweak[16] = {0};
        for (int b = 0; b < 8; ++b) tweak[b] = uint8_t((sec >> (b * 8)) & 0xFF);
        uint8_t enc_tweak[16];
        tweak_aes.encrypt_block(tweak, enc_tweak);
        for (size_t p = 0; p < 0x1000; p += 16) {
            uint8_t tmp[16];
            for (int j = 0; j < 16; ++j) tmp[j] = src[off + p + j] ^ enc_tweak[j];
            data_aes.decrypt_block(tmp, tmp);
            for (int j = 0; j < 16; ++j) dst[off + p + j] = tmp[j] ^ enc_tweak[j];
            xts_mult(enc_tweak);
        }
    }
}

// ============================================================================
// Self-contained BigUInt & RSA-2048 CRT Decryption (PKCS#1 v1.5)
// ============================================================================

struct BigUInt {
    std::vector<uint32_t> d; // little-endian base 2^32

    void trim() {
        while (!d.empty() && d.back() == 0) d.pop_back();
    }

    static BigUInt from_be(const uint8_t* bytes, size_t len) {
        BigUInt r;
        size_t limbs = (len + 3) / 4;
        r.d.assign(limbs, 0);
        for (size_t i = 0; i < len; ++i) {
            size_t rev = len - 1 - i;
            r.d[rev / 4] |= uint32_t(bytes[i]) << ((rev % 4) * 8);
        }
        r.trim();
        return r;
    }

    void to_be(uint8_t* out, size_t len) const {
        std::memset(out, 0, len);
        for (size_t i = 0; i < d.size(); ++i) {
            for (int b = 0; b < 4; ++b) {
                size_t byte_pos = i * 4 + b;
                if (byte_pos < len) {
                    out[len - 1 - byte_pos] = uint8_t((d[i] >> (b * 8)) & 0xFF);
                }
            }
        }
    }

    static int cmp(const BigUInt& a, const BigUInt& b) {
        if (a.d.size() != b.d.size()) return a.d.size() < b.d.size() ? -1 : 1;
        for (size_t i = a.d.size(); i > 0; --i) {
            if (a.d[i - 1] != b.d[i - 1]) return a.d[i - 1] < b.d[i - 1] ? -1 : 1;
        }
        return 0;
    }

    static BigUInt add(const BigUInt& a, const BigUInt& b) {
        BigUInt r;
        size_t n = std::max(a.d.size(), b.d.size());
        r.d.resize(n, 0);
        uint64_t carry = 0;
        for (size_t i = 0; i < n; ++i) {
            uint64_t av = (i < a.d.size()) ? a.d[i] : 0;
            uint64_t bv = (i < b.d.size()) ? b.d[i] : 0;
            uint64_t s = av + bv + carry;
            r.d[i] = uint32_t(s);
            carry = s >> 32;
        }
        if (carry) r.d.push_back(uint32_t(carry));
        r.trim();
        return r;
    }

    // Assumes a >= b
    static BigUInt sub(const BigUInt& a, const BigUInt& b) {
        BigUInt r;
        r.d.resize(a.d.size(), 0);
        int64_t borrow = 0;
        for (size_t i = 0; i < a.d.size(); ++i) {
            int64_t av = int64_t(a.d[i]);
            int64_t bv = (i < b.d.size()) ? int64_t(b.d[i]) : 0;
            int64_t diff = av - bv - borrow;
            if (diff < 0) {
                diff += (1LL << 32);
                borrow = 1;
            } else {
                borrow = 0;
            }
            r.d[i] = uint32_t(diff);
        }
        r.trim();
        return r;
    }

    static BigUInt mul(const BigUInt& a, const BigUInt& b) {
        if (a.d.empty() || b.d.empty()) return {};
        BigUInt r;
        r.d.assign(a.d.size() + b.d.size(), 0);
        for (size_t i = 0; i < a.d.size(); ++i) {
            uint64_t carry = 0;
            uint64_t ai = a.d[i];
            for (size_t j = 0; j < b.d.size(); ++j) {
                uint64_t cur = r.d[i + j] + ai * b.d[j] + carry;
                r.d[i + j] = uint32_t(cur);
                carry = cur >> 32;
            }
            size_t k = i + b.d.size();
            while (carry) {
                uint64_t cur = r.d[k] + carry;
                r.d[k] = uint32_t(cur);
                carry = cur >> 32;
                ++k;
            }
        }
        r.trim();
        return r;
    }

    static BigUInt shl_bits(const BigUInt& a, int shift) {
        if (shift == 0 || a.d.empty()) return a;
        BigUInt r;
        r.d.resize(a.d.size() + 1, 0);
        uint32_t carry = 0;
        for (size_t i = 0; i < a.d.size(); ++i) {
            uint64_t v = (uint64_t(a.d[i]) << shift) | carry;
            r.d[i] = uint32_t(v);
            carry = uint32_t(v >> 32);
        }
        r.d[a.d.size()] = carry;
        r.trim();
        return r;
    }

    static BigUInt shr_bits(const BigUInt& a, int shift) {
        if (shift == 0 || a.d.empty()) return a;
        BigUInt r;
        r.d.resize(a.d.size(), 0);
        uint32_t carry = 0;
        for (size_t i = a.d.size(); i > 0; --i) {
            uint32_t cur = a.d[i - 1];
            r.d[i - 1] = (cur >> shift) | (carry << (32 - shift));
            carry = cur & ((1u << shift) - 1u);
        }
        r.trim();
        return r;
    }

    // Remainder a % m via Knuth Algorithm D (base 2^32)
    static BigUInt mod(const BigUInt& a, const BigUInt& m) {
        if (cmp(a, m) < 0) return a;
        size_t n = m.d.size();
        if (n == 1) {
            uint64_t rem = 0;
            uint64_t mv = m.d[0];
            for (size_t i = a.d.size(); i > 0; --i) {
                rem = ((rem << 32) | a.d[i - 1]) % mv;
            }
            BigUInt r;
            if (rem) r.d.push_back(uint32_t(rem));
            return r;
        }
        int norm = 0;
        uint32_t top = m.d.back();
        while ((top & 0x80000000u) == 0) { top <<= 1; ++norm; }
        BigUInt u = shl_bits(a, norm);
        BigUInt v = shl_bits(m, norm);
        if (u.d.size() <= a.d.size()) u.d.resize(a.d.size() + 1, 0);
        size_t m_diff = u.d.size() - n - 1;
        uint64_t vn1 = v.d[n - 1];
        uint64_t vn2 = v.d[n - 2];

        for (size_t j = m_diff + 1; j > 0; --j) {
            size_t idx = j - 1;
            uint64_t num = (uint64_t(u.d[idx + n]) << 32) | u.d[idx + n - 1];
            uint64_t qhat = num / vn1;
            uint64_t rhat = num % vn1;
            while (qhat >= (1ULL << 32) || (qhat * vn2 > ((rhat << 32) | u.d[idx + n - 2]))) {
                --qhat;
                rhat += vn1;
                if (rhat >= (1ULL << 32)) break;
            }
            // u[idx..idx+n] -= qhat * v
            int64_t borrow = 0;
            for (size_t i = 0; i < n; ++i) {
                uint64_t p = qhat * v.d[i];
                int64_t t = int64_t(u.d[idx + i]) - borrow - int64_t(p & 0xFFFFFFFFULL);
                u.d[idx + i] = uint32_t(t);
                borrow = int64_t(p >> 32) - (t >> 32);
            }
            int64_t t = int64_t(u.d[idx + n]) - borrow;
            u.d[idx + n] = uint32_t(t);
            if (t < 0) {
                // Add back v once
                uint64_t carry = 0;
                for (size_t i = 0; i < n; ++i) {
                    uint64_t s = uint64_t(u.d[idx + i]) + v.d[i] + carry;
                    u.d[idx + i] = uint32_t(s);
                    carry = s >> 32;
                }
                u.d[idx + n] += uint32_t(carry);
            }
        }
        u.d.resize(n);
        u.trim();
        return shr_bits(u, norm);
    }

    static BigUInt modexp(const BigUInt& base, const BigUInt& exp, const BigUInt& m) {
        BigUInt result;
        result.d.push_back(1);
        BigUInt b = mod(base, m);
        for (size_t i = 0; i < exp.d.size(); ++i) {
            uint32_t w = exp.d[i];
            int bits = (i + 1 == exp.d.size()) ? 32 : 32;
            for (int bit = 0; bit < bits; ++bit) {
                if (i + 1 == exp.d.size() && (w >> bit) == 0) break;
                if ((w >> bit) & 1u) {
                    result = mod(mul(result, b), m);
                }
                b = mod(mul(b, b), m);
            }
        }
        return result;
    }
};

struct Rsa2048CrtKey {
    const uint8_t* p;    // 128 bytes
    const uint8_t* q;    // 128 bytes
    const uint8_t* dp;   // 128 bytes
    const uint8_t* dq;   // 128 bytes
    const uint8_t* qinv; // 128 bytes
};

// Public PS4 Fake PKG keyset (standard all-zero passcode FPKG) & PkgDerivedKey3 keyset (from shadPS4)
static constexpr uint8_t kFakeP[128] = {
    0xFE,0xF6,0xBF,0x1D,0x69,0xAB,0x16,0x25,0x08,0x47,0x55,0x6B,0x86,0xE4,0x35,0x88,
    0x72,0x2A,0xB1,0x3D,0xF8,0xB6,0x44,0xCA,0xB3,0xAB,0x19,0xD1,0x04,0x24,0x28,0x0A,
    0x74,0x55,0xB8,0x15,0x45,0x09,0xCC,0x13,0x1C,0xF2,0xBA,0x37,0xA9,0x03,0x90,0x8F,
    0x02,0x10,0xFF,0x25,0x79,0x86,0xCC,0x18,0x50,0x9A,0x10,0x5F,0x5B,0x4C,0x1C,0x4E,
    0xB0,0xA7,0xE3,0x59,0xB1,0x2D,0xA0,0xC6,0xB0,0x20,0x2C,0x21,0x33,0x12,0xB3,0xAF,
    0x72,0x34,0x83,0xCD,0x52,0x2F,0xAF,0x0F,0x20,0x5A,0x1B,0xC0,0xE2,0xA3,0x76,0x34,
    0x0F,0xD7,0xFC,0xC1,0x41,0xC9,0xF9,0x79,0x40,0x17,0x42,0x21,0x3E,0x9D,0xFD,0xC7,
    0xC1,0x50,0xDE,0x44,0x5A,0xC9,0x31,0x89,0x6A,0x78,0x05,0xBE,0x65,0xB4,0xE8,0x2D
};
static constexpr uint8_t kFakeQ[128] = {
    0xC7,0x9E,0x47,0x58,0x00,0x7D,0x62,0x82,0xB0,0xD2,0x22,0x81,0xD4,0xA8,0x97,0x1B,
    0x79,0x0C,0x3A,0xB0,0xD7,0xC9,0x30,0xE3,0xC3,0x53,0x8E,0x57,0xEF,0xF0,0x9B,0x9F,
    0xB3,0x90,0x52,0xC6,0x94,0x22,0x36,0xAA,0xE6,0x4A,0x5F,0x72,0x1D,0x70,0xE8,0x76,
    0x58,0xC8,0xB2,0x91,0xCE,0x9C,0xC3,0xE9,0x09,0x7F,0x2E,0x47,0x97,0xCC,0x90,0x39,
    0x15,0x35,0x31,0xDE,0x1F,0x0C,0x8C,0x0D,0xC1,0xC2,0x92,0xBE,0x97,0xBF,0x2F,0x91,
    0xA1,0x8C,0x7D,0x50,0xA8,0x21,0x2F,0xD7,0xA2,0x9A,0x7E,0xB5,0xA7,0x2A,0x90,0x02,
    0xD9,0xF3,0x3D,0xD1,0xEB,0xB8,0xE0,0x5A,0x79,0x9E,0x7D,0x8D,0xCA,0x18,0x6D,0xBD,
    0x9E,0xA1,0x80,0x28,0x6B,0x2A,0xFE,0x51,0x24,0x9B,0x6F,0x4D,0x84,0x77,0x80,0x23
};
static constexpr uint8_t kFakeDp[128] = {
    0x6D,0x48,0xE0,0x54,0x40,0x25,0xC8,0x41,0x29,0x52,0x42,0x27,0xEB,0xD2,0xC7,0xAB,
    0x6B,0x9C,0x27,0x0A,0xB4,0x1F,0x94,0x4E,0xFA,0x42,0x1D,0xB7,0xBC,0xB9,0xAE,0xBC,
    0x04,0x6F,0x75,0x8F,0x10,0x5F,0x89,0xAC,0xAB,0x9C,0xD2,0xFA,0xE6,0xA4,0x13,0x83,
    0x68,0xD4,0x56,0x38,0xFE,0xE5,0x2B,0x78,0x44,0x9C,0x34,0xE6,0x5A,0xA0,0xBE,0x05,
    0x70,0xAD,0x15,0xC3,0x2D,0x31,0xAC,0x97,0x5D,0x88,0xFC,0xC1,0x62,0x3D,0xE2,0xED,
    0x11,0xDB,0xB6,0x9E,0xFC,0x5A,0x5A,0x03,0xF6,0xCF,0x08,0xD4,0x5D,0x90,0xC9,0x2A,
    0xB9,0x9B,0xCF,0xC8,0x1A,0x65,0xF3,0x5B,0xE8,0x7F,0xCF,0xA5,0xA6,0x4C,0x5C,0x2A,
    0x12,0x0F,0x92,0xA5,0xE3,0xF0,0x17,0x1E,0x9A,0x97,0x45,0x86,0xFD,0xDB,0x54,0x25
};
static constexpr uint8_t kFakeDq[128] = {
    0x2A,0x51,0xCE,0x02,0x44,0x28,0x50,0xE8,0x30,0x20,0x7C,0x9C,0x55,0xBF,0x60,0x39,
    0xBC,0xD1,0xF0,0xE7,0x68,0xF8,0x08,0x5B,0x61,0x1F,0xA7,0xBF,0xD0,0xE8,0x8B,0xB5,
    0xB1,0xD5,0xD9,0x16,0xAC,0x75,0x0C,0x6D,0xF2,0xE0,0xB5,0x97,0x75,0xD2,0x68,0x16,
    0x1F,0x00,0x7D,0x8B,0x17,0xE8,0x78,0x48,0x41,0x71,0x2B,0x18,0x96,0x80,0x11,0xDB,
    0x68,0x39,0x9C,0xD6,0xE0,0x72,0x42,0x86,0xF0,0x1B,0x16,0x0D,0x3E,0x12,0x94,0x3D,
    0x25,0xA8,0xA9,0x30,0x9E,0x54,0x5A,0xD6,0x36,0x6C,0xD6,0x8C,0x20,0x62,0x8F,0xA1,
    0x6B,0x1F,0x7C,0x6D,0xB2,0xB1,0xC1,0x2E,0xAD,0x36,0x02,0x9C,0x3A,0xCA,0x2F,0x09,
    0xD2,0x45,0x9E,0xEB,0xF2,0xBC,0x6C,0xAA,0x3B,0x3E,0x90,0xBC,0x38,0x67,0x35,0x4D
};
static constexpr uint8_t kFakeQinv[128] = {
    0x0B,0x67,0x1C,0x0D,0x6C,0x57,0xD3,0xE7,0x05,0x65,0x94,0x31,0x56,0x55,0xFD,0x28,
    0x08,0xFA,0x05,0x8A,0xCC,0x55,0x39,0x61,0x97,0x63,0xA0,0x16,0x27,0x3D,0xED,0xC1,
    0x16,0x40,0x2A,0x12,0xEA,0x6F,0xD9,0xD8,0x58,0x56,0xA8,0x56,0x8B,0x0D,0x38,0x5E,
    0x1E,0x80,0x3B,0x5F,0x40,0x80,0x6F,0x62,0x4F,0x28,0xA2,0x69,0xF3,0xD3,0xF7,0xFD,
    0xB2,0xC3,0x52,0x43,0x20,0x92,0x9D,0x97,0x8D,0xA0,0x15,0x07,0x15,0x6E,0xA4,0x0D,
    0x56,0xD3,0x37,0x1A,0xC4,0x9E,0xDF,0x02,0x49,0xB8,0x0A,0x84,0x62,0xF5,0xFA,0xB9,
    0x3F,0xA4,0x09,0x76,0xCC,0xAA,0xB9,0x9B,0xA6,0x4F,0xC1,0x6A,0x64,0xCE,0xD8,0x77,
    0xAB,0x4B,0xF9,0xA0,0xAE,0xDA,0xF1,0x67,0x87,0x7C,0x98,0x5C,0x7E,0xB8,0x73,0xF5
};

static constexpr uint8_t kDk3P[128] = {
    0xF9,0x67,0xAD,0x99,0x12,0x31,0x0C,0x56,0xA2,0x2E,0x16,0x1C,0x46,0xB3,0x4D,0x5B,
    0x43,0xBE,0x42,0xA2,0xF6,0x86,0x96,0x80,0x42,0xC3,0xC7,0x3F,0xC3,0x42,0xF5,0x87,
    0x49,0x33,0x9F,0x07,0x5D,0x6E,0x2C,0x04,0xFD,0xE3,0xE1,0xB2,0xAE,0x0A,0x0C,0xF0,
    0xC7,0xA6,0x1C,0xA1,0x63,0x50,0xC8,0x09,0x9C,0x51,0x24,0x52,0x6C,0x5E,0x5E,0xBD,
    0x1E,0x27,0x06,0xBB,0xBC,0x9E,0x94,0xE1,0x35,0xD4,0x6D,0xB3,0xCB,0x3C,0x68,0xDD,
    0x68,0xB3,0xFE,0x6C,0xCB,0x8D,0x82,0x20,0x76,0x23,0x63,0xB7,0xE9,0x68,0x10,0x01,
    0x4E,0xDC,0xBA,0x27,0x5D,0x01,0xC1,0x2D,0x80,0x5E,0x2B,0xAF,0x82,0x6B,0xD8,0x84,
    0xB6,0x10,0x52,0x86,0xA7,0x89,0x8E,0xAE,0x9A,0xE2,0x89,0xC6,0xF7,0xD5,0x87,0xFB
};
static constexpr uint8_t kDk3Q[128] = {
    0xD7,0xA1,0x0F,0x9A,0x8B,0xF2,0xC9,0x11,0x95,0x32,0x9A,0x8C,0xF0,0xD9,0x40,0x47,
    0xF5,0x68,0xA0,0x0D,0xBD,0xC1,0xFC,0x43,0x2F,0x65,0xF9,0xC3,0x61,0x0F,0x25,0x77,
    0x54,0xAD,0xD7,0x58,0xAC,0x84,0x40,0x60,0x8D,0x3F,0xF3,0x65,0x89,0x75,0xB5,0xC6,
    0x2C,0x51,0x1A,0x2F,0x1F,0x22,0xE4,0x43,0x11,0x54,0xBE,0xC9,0xB4,0xC7,0xB5,0x1B,
    0x05,0x0B,0xBC,0x56,0x9A,0xCD,0x4A,0xD9,0x73,0x68,0x5E,0x5C,0xFB,0x92,0xB7,0x8B,
    0x0D,0xFF,0xF5,0x07,0xCA,0xB4,0xC8,0x9B,0x96,0x3C,0x07,0x9E,0x3E,0x6B,0x2A,0x11,
    0xF2,0x8A,0xB1,0x8A,0xD7,0x2E,0x1B,0xA5,0x53,0x24,0x06,0xED,0x50,0xB8,0x90,0x67,
    0xB1,0xE2,0x41,0xC6,0x92,0x01,0xEE,0x10,0xF0,0x61,0xBB,0xFB,0xB2,0x7D,0x4A,0x73
};
static constexpr uint8_t kDk3Dp[128] = {
    0x52,0xCC,0x2D,0xA0,0x9C,0x9E,0x75,0xE7,0x28,0xEE,0x3D,0xDE,0xE3,0x45,0xD1,0x4F,
    0x94,0x1C,0xCC,0xC8,0x87,0x29,0x45,0x3B,0x8D,0x6E,0xAB,0x6E,0x2A,0xA7,0xC7,0x15,
    0x43,0xA3,0x04,0x8F,0x90,0x5F,0xEB,0xF3,0x38,0x4A,0x77,0xFA,0x36,0xB7,0x15,0x76,
    0xB6,0x01,0x1A,0x8E,0x25,0x87,0x82,0xF1,0x55,0xD8,0xC6,0x43,0x2A,0xC0,0xE5,0x98,
    0xC9,0x32,0xD1,0x94,0x6F,0xD9,0x01,0xBA,0x06,0x81,0xE0,0x6D,0x88,0xF2,0x24,0x2A,
    0x25,0x01,0x64,0x5C,0xBF,0xF2,0xD9,0x99,0x67,0x3E,0xF6,0x72,0xEE,0xE4,0xE2,0x33,
    0x5C,0xF8,0x00,0x40,0xE3,0x2A,0x9A,0xF4,0x3D,0x22,0x86,0x44,0x3C,0xFB,0x0A,0xA5,
    0x7C,0x3F,0xCC,0xF5,0xF1,0x16,0xC4,0xAC,0x88,0xB4,0xDE,0x62,0x94,0x92,0x6A,0x13
};
static constexpr uint8_t kDk3Dq[128] = {
    0x7C,0x9D,0xAD,0x39,0xE0,0xD5,0x60,0x14,0x94,0x48,0x19,0x7F,0x88,0x95,0xD5,0x8B,
    0x80,0xAD,0x85,0x8A,0x4B,0x77,0x37,0x85,0xD0,0x77,0xBB,0xBF,0x89,0x71,0x4A,0x72,
    0xCB,0x72,0x68,0x38,0xEC,0x02,0xC6,0x7D,0xC6,0x44,0x06,0x33,0x51,0x1C,0xC0,0xFF,
    0x95,0x8F,0x0D,0x75,0xDC,0x25,0xBB,0x0B,0x73,0x91,0xA9,0x6D,0x42,0xD8,0x03,0xB7,
    0x68,0xD4,0x1E,0x75,0x62,0xA3,0x70,0x35,0x79,0x78,0x00,0xC8,0xF5,0xEF,0x15,0xB9,
    0xFC,0x4E,0x47,0x5A,0xC8,0x70,0x70,0x5B,0x52,0x98,0xC0,0xC2,0x58,0x4A,0x70,0x96,
    0xCC,0xB8,0x10,0xE1,0x2F,0x78,0x8B,0x2B,0xA1,0x7F,0xF9,0xAC,0xDE,0xF0,0xBB,0x2B,
    0xE2,0x66,0xE3,0x22,0x92,0x31,0x21,0x57,0x92,0xC4,0xB8,0xF2,0x3E,0x76,0x20,0x37
};
static constexpr uint8_t kDk3Qinv[128] = {
    0x45,0x97,0x55,0xD4,0x22,0x08,0x5E,0xF3,0x5C,0xB4,0x05,0x7A,0xFD,0xAA,0x42,0x42,
    0xAD,0x9A,0x8C,0xA0,0x6C,0xBB,0x1D,0x68,0x54,0x54,0x6E,0x3E,0x32,0xE3,0x53,0x73,
    0x76,0xF1,0x3E,0x01,0xEA,0xD3,0xCF,0xEB,0xEB,0x23,0x3E,0xC0,0xBE,0xCE,0xEC,0x2C,
    0x89,0x5F,0xA8,0x27,0x3A,0x4C,0xB7,0xE6,0x74,0xBC,0x45,0x4C,0x26,0xC8,0x25,0xFF,
    0x34,0x63,0x25,0x37,0xE1,0x48,0x10,0xC1,0x93,0xA6,0xAF,0xEB,0xBA,0xE3,0xA2,0xF1,
    0x3D,0xEF,0x63,0xD8,0xF4,0xFD,0xD3,0xEE,0xE2,0x5D,0xE9,0x33,0xCC,0xAD,0xBA,0x75,
    0x5C,0x85,0xAF,0xCE,0xA9,0x3D,0xD1,0xA2,0x17,0xF3,0xF6,0x98,0xB3,0x50,0x8E,0x5E,
    0xF6,0xEB,0x02,0x8E,0xA1,0x62,0xA7,0xD6,0x2C,0xEC,0x91,0xFF,0x15,0x40,0xD2,0xE3
};

bool rsa2048_pkcs1v15_decrypt_32(const uint8_t ct[256], const Rsa2048CrtKey& key, uint8_t out32[32]) {
    BigUInt c = BigUInt::from_be(ct, 256);
    BigUInt p = BigUInt::from_be(key.p, 128);
    BigUInt q = BigUInt::from_be(key.q, 128);
    BigUInt dp = BigUInt::from_be(key.dp, 128);
    BigUInt dq = BigUInt::from_be(key.dq, 128);
    BigUInt qinv = BigUInt::from_be(key.qinv, 128);

    BigUInt m1 = BigUInt::modexp(c, dp, p);
    BigUInt m2 = BigUInt::modexp(c, dq, q);
    BigUInt m2_mod_p = BigUInt::mod(m2, p);
    BigUInt diff = (BigUInt::cmp(m1, m2_mod_p) >= 0)
                       ? BigUInt::sub(m1, m2_mod_p)
                       : BigUInt::sub(BigUInt::add(m1, p), m2_mod_p);
    BigUInt h = BigUInt::mod(BigUInt::mul(qinv, diff), p);
    BigUInt m = BigUInt::add(m2, BigUInt::mul(h, q));

    uint8_t em[256];
    m.to_be(em, 256);
    if (em[0] != 0x00 || em[1] != 0x02) return false;
    size_t sep = 2;
    while (sep < 256 && em[sep] != 0x00) ++sep;
    if (sep < 10 || sep >= 256) return false;
    size_t msg_off = sep + 1;
    size_t msg_len = 256 - msg_off;
    if (msg_len < 32) return false;
    std::memcpy(out32, em + msg_off, 32);
    return true;
}

// ============================================================================
// Self-contained RFC 1950 + RFC 1951 (zlib / DEFLATE) decompressor
// ============================================================================

struct BitReader {
    const uint8_t* data;
    size_t size;
    size_t pos = 0;
    uint32_t bitbuf = 0;
    int bitcnt = 0;

    bool ensure(int n) {
        while (bitcnt < n) {
            if (pos >= size) return false;
            bitbuf |= uint32_t(data[pos++]) << bitcnt;
            bitcnt += 8;
        }
        return true;
    }

    bool read_bits(int n, uint32_t& out) {
        if (n == 0) { out = 0; return true; }
        if (!ensure(n)) return false;
        out = bitbuf & ((1u << n) - 1u);
        bitbuf >>= n;
        bitcnt -= n;
        return true;
    }

    void align_byte() {
        int drop = bitcnt & 7;
        bitbuf >>= drop;
        bitcnt -= drop;
    }

    bool read_bytes_aligned(uint8_t* dst, size_t n) {
        align_byte();
        while (n > 0 && bitcnt >= 8) {
            *dst++ = uint8_t(bitbuf & 0xFF);
            bitbuf >>= 8;
            bitcnt -= 8;
            --n;
        }
        if (pos + n > size) return false;
        if (n > 0) {
            std::memcpy(dst, data + pos, n);
            pos += n;
        }
        return true;
    }
};

struct HuffTable {
    static constexpr int kMaxBits = 15;
    int count[kMaxBits + 1] = {};
    uint16_t sym[288] = {};

    bool build(const uint8_t* lengths, int num_syms) {
        std::memset(count, 0, sizeof(count));
        for (int i = 0; i < num_syms; ++i) {
            if (lengths[i] > kMaxBits) return false;
            if (lengths[i] > 0) count[lengths[i]]++;
        }
        int offs[kMaxBits + 1] = {};
        int total = 0;
        for (int b = 1; b <= kMaxBits; ++b) {
            offs[b] = total;
            total += count[b];
        }
        if (total > 288) return false;
        for (int i = 0; i < num_syms; ++i) {
            if (lengths[i] > 0) sym[offs[lengths[i]]++] = uint16_t(i);
        }
        return true;
    }

    bool decode(BitReader& br, int& out_sym) const {
        int code = 0;
        int first = 0;
        int index = 0;
        for (int len = 1; len <= kMaxBits; ++len) {
            uint32_t bit = 0;
            if (!br.read_bits(1, bit)) return false;
            code = (code << 1) | int(bit);
            int c = count[len];
            if (code - c < first) {
                out_sym = sym[index + (code - first)];
                return true;
            }
            index += c;
            first = (first + c) << 1;
        }
        return false;
    }
};

bool zlib_inflate(const uint8_t* in, size_t in_len, uint8_t* out, size_t out_cap, size_t& out_written) {
    out_written = 0;
    if (in_len < 6) return false;
    uint8_t cmf = in[0], flg = in[1];
    if ((cmf & 0x0Fu) != 8) return false;
    if (((uint16_t(cmf) << 8) | flg) % 31 != 0) return false;
    size_t hdr_len = (flg & 0x20u) ? 6 : 2;
    if (hdr_len > in_len) return false;

    BitReader br{in + hdr_len, in_len - hdr_len};

    static constexpr uint16_t kLenBase[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,
        35,43,51,59,67,83,99,115,131,163,195,227,258
    };
    static constexpr uint8_t kLenExtra[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,
        3,3,3,3,4,4,4,4,5,5,5,5,0
    };
    static constexpr uint16_t kDistBase[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,
        257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
    };
    static constexpr uint8_t kDistExtra[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,
        7,7,8,8,9,9,10,10,11,11,12,12,13,13
    };
    static constexpr uint8_t kClOrder[19] = {
        16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
    };

    HuffTable fixed_lit, fixed_dist;
    bool fixed_ready = false;
    auto ensure_fixed = [&]() {
        if (fixed_ready) return;
        uint8_t ll[288], dl[32];
        for (int i = 0; i <= 143; ++i) ll[i] = 8;
        for (int i = 144; i <= 255; ++i) ll[i] = 9;
        for (int i = 256; i <= 279; ++i) ll[i] = 7;
        for (int i = 280; i <= 287; ++i) ll[i] = 8;
        for (int i = 0; i < 32; ++i) dl[i] = 5;
        fixed_lit.build(ll, 288);
        fixed_dist.build(dl, 32);
        fixed_ready = true;
    };

    uint32_t bfinal = 0;
    do {
        uint32_t btype = 0;
        if (!br.read_bits(1, bfinal) || !br.read_bits(2, btype)) return false;

        if (btype == 0) {
            uint8_t hdr[4];
            if (!br.read_bytes_aligned(hdr, 4)) return false;
            uint16_t len = read_le16(hdr);
            uint16_t nlen = read_le16(hdr + 2);
            if (uint16_t(len ^ 0xFFFFu) != nlen) return false;
            if (out_written + len > out_cap) return false;
            if (!br.read_bytes_aligned(out + out_written, len)) return false;
            out_written += len;
        } else if (btype == 1 || btype == 2) {
            HuffTable dyn_lit, dyn_dist;
            const HuffTable* lt = nullptr;
            const HuffTable* dt = nullptr;
            if (btype == 1) {
                ensure_fixed();
                lt = &fixed_lit;
                dt = &fixed_dist;
            } else {
                uint32_t hlit_r = 0, hdist_r = 0, hclen_r = 0;
                if (!br.read_bits(5, hlit_r) || !br.read_bits(5, hdist_r) || !br.read_bits(4, hclen_r)) return false;
                int hlit = int(hlit_r) + 257;
                int hdist = int(hdist_r) + 1;
                int hclen = int(hclen_r) + 4;
                if (hlit > 286 || hdist > 30) return false;
                uint8_t cl_lens[19] = {};
                for (int i = 0; i < hclen; ++i) {
                    uint32_t v = 0;
                    if (!br.read_bits(3, v)) return false;
                    cl_lens[kClOrder[i]] = uint8_t(v);
                }
                HuffTable cl_tab;
                if (!cl_tab.build(cl_lens, 19)) return false;
                uint8_t all_lens[320] = {};
                int idx = 0;
                int need = hlit + hdist;
                while (idx < need) {
                    int s = 0;
                    if (!cl_tab.decode(br, s)) return false;
                    if (s < 16) {
                        all_lens[idx++] = uint8_t(s);
                    } else if (s == 16) {
                        if (idx == 0) return false;
                        uint32_t rep = 0;
                        if (!br.read_bits(2, rep)) return false;
                        rep += 3;
                        if (idx + int(rep) > need) return false;
                        uint8_t prev = all_lens[idx - 1];
                        for (uint32_t r = 0; r < rep; ++r) all_lens[idx++] = prev;
                    } else if (s == 17) {
                        uint32_t rep = 0;
                        if (!br.read_bits(3, rep)) return false;
                        rep += 3;
                        if (idx + int(rep) > need) return false;
                        for (uint32_t r = 0; r < rep; ++r) all_lens[idx++] = 0;
                    } else if (s == 18) {
                        uint32_t rep = 0;
                        if (!br.read_bits(7, rep)) return false;
                        rep += 11;
                        if (idx + int(rep) > need) return false;
                        for (uint32_t r = 0; r < rep; ++r) all_lens[idx++] = 0;
                    } else {
                        return false;
                    }
                }
                if (!dyn_lit.build(all_lens, hlit)) return false;
                if (!dyn_dist.build(all_lens + hlit, hdist)) return false;
                lt = &dyn_lit;
                dt = &dyn_dist;
            }

            while (true) {
                int sym = 0;
                if (!lt->decode(br, sym)) return false;
                if (sym < 256) {
                    if (out_written >= out_cap) return false;
                    out[out_written++] = uint8_t(sym);
                } else if (sym == 256) {
                    break;
                } else {
                    int lidx = sym - 257;
                    if (lidx < 0 || lidx >= 29) return false;
                    uint32_t extra = 0;
                    if (!br.read_bits(kLenExtra[lidx], extra)) return false;
                    size_t length = kLenBase[lidx] + extra;
                    int dsym = 0;
                    if (!dt->decode(br, dsym) || dsym < 0 || dsym >= 30) return false;
                    uint32_t dextra = 0;
                    if (!br.read_bits(kDistExtra[dsym], dextra)) return false;
                    size_t dist = kDistBase[dsym] + dextra;
                    if (dist == 0 || dist > out_written || out_written + length > out_cap) return false;
                    for (size_t k = 0; k < length; ++k) {
                        out[out_written] = out[out_written - dist];
                        ++out_written;
                    }
                }
            }
        } else {
            return false;
        }
    } while (!bfinal);
    return true;
}

// ============================================================================
// PS4 PKG Entry Name Mapping (sce_sys metadata)
// ============================================================================

std::string pkg_entry_name(uint32_t id) {
    switch (id) {
        case 0x0400: return "license.dat";
        case 0x0401: return "license.info";
        case 0x0402: return "nptitle.dat";
        case 0x0403: return "npbind.dat";
        case 0x1000: return "param.sfo";
        case 0x1001: return "playgo-chunk.dat";
        case 0x1002: return "playgo-chunk.sha";
        case 0x1003: return "playgo-manifest.xml";
        case 0x1004: return "pronunciation.xml";
        case 0x1005: return "pronunciation.sig";
        case 0x1006: return "pic1.png";
        case 0x1007: return "pubtoolinfo.dat";
        case 0x1008: return "app/playgo-chunk.dat";
        case 0x1009: return "app/playgo-chunk.sha";
        case 0x100A: return "app/playgo-manifest.xml";
        case 0x100B: return "shareparam.json";
        case 0x100C: return "shareoverlayimage.png";
        case 0x100D: return "save_data.png";
        case 0x100E: return "shareprivacyguardimage.png";
        case 0x1200: return "icon0.png";
        case 0x1220: return "pic0.png";
        case 0x1240: return "snd0.at9";
        case 0x1260: return "changeinfo/changeinfo.xml";
        case 0x1280: return "icon0.dds";
        case 0x12A0: return "pic0.dds";
        case 0x12C0: return "pic1.dds";
        default: break;
    }
    if (id >= 0x1201 && id <= 0x121F) {
        char b[32]; std::snprintf(b, sizeof(b), "icon0_%02u.png", id - 0x1201); return b;
    }
    if (id >= 0x1241 && id <= 0x125F) {
        char b[32]; std::snprintf(b, sizeof(b), "pic1_%02u.png", id - 0x1241); return b;
    }
    if (id >= 0x1261 && id <= 0x127F) {
        char b[48]; std::snprintf(b, sizeof(b), "changeinfo/changeinfo_%02u.xml", id - 0x1261); return b;
    }
    return {};
}

bool is_safe_component(const std::string& name) {
    if (name.empty() || name == "." || name == "..") return false;
    for (unsigned char c : name) {
        if (c == '/' || c == '\\' || c == '\0') return false;
    }
    return true;
}

bool should_skip_overlay_rel(const std::string& rel_posix) {
    std::string lo = to_lower_ascii(rel_posix);
    // Keep base game's param.sfo (CATEGORY=gd + USER_DEFINED_PARAM_*) intact; skip internal PKG metadata blobs
    if (lo == "sce_sys/param.sfo" || lo == "param.sfo") return true;
    if (lo == "sce_sys/digests" || lo == "sce_sys/entry_keys" || lo == "sce_sys/image_key" ||
        lo == "sce_sys/general_digests" || lo == "sce_sys/metas" || lo == "sce_sys/entry_names" ||
        lo == "sce_sys/selfinfo.dat" || lo == "sce_sys/imageinfo.dat" ||
        lo == "sce_sys/target-deltainfo.dat" || lo == "sce_sys/origin-deltainfo.dat" ||
        lo == "sce_sys/psreserved.dat") {
        return true;
    }
    if (lo == ".ds_store" || lo == "thumbs.db" || lo.rfind("._", 0) == 0) return true;
    return false;
}

// ============================================================================
// Platform-specific NTFS Junction / Symlink / Safe Removal helpers
// ============================================================================

#ifdef _WIN32
struct ReparseDataBuffer {
    ULONG ReparseTag;
    USHORT ReparseDataLength;
    USHORT Reserved;
    USHORT SubstituteNameOffset;
    USHORT SubstituteNameLength;
    USHORT PrintNameOffset;
    USHORT PrintNameLength;
    WCHAR PathBuffer[1];
};

bool win_create_junction(const std::filesystem::path& link_dir, const std::filesystem::path& target_dir) {
    std::error_code ec;
    std::filesystem::path abs_target = std::filesystem::absolute(target_dir, ec);
    if (ec) abs_target = target_dir;
    std::wstring target_w = abs_target.wstring();
    while (target_w.size() > 3 && (target_w.back() == L'\\' || target_w.back() == L'/')) {
        target_w.pop_back();
    }
    std::wstring subst = L"\\??\\" + target_w;
    std::wstring print = target_w;

    if (!CreateDirectoryW(link_dir.wstring().c_str(), nullptr)) {
        if (GetLastError() != ERROR_ALREADY_EXISTS) return false;
    }
    HANDLE h = CreateFileW(link_dir.wstring().c_str(), GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        RemoveDirectoryW(link_dir.wstring().c_str());
        return false;
    }

    size_t subst_bytes = subst.size() * sizeof(WCHAR);
    size_t print_bytes = print.size() * sizeof(WCHAR);
    size_t data_len = 8 + subst_bytes + sizeof(WCHAR) + print_bytes + sizeof(WCHAR);
    std::vector<uint8_t> buf(8 + data_len, 0);
    auto* rdb = reinterpret_cast<ReparseDataBuffer*>(buf.data());
    rdb->ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
    rdb->ReparseDataLength = USHORT(data_len);
    rdb->Reserved = 0;
    rdb->SubstituteNameOffset = 0;
    rdb->SubstituteNameLength = USHORT(subst_bytes);
    rdb->PrintNameOffset = USHORT(subst_bytes + sizeof(WCHAR));
    rdb->PrintNameLength = USHORT(print_bytes);
    std::memcpy(rdb->PathBuffer, subst.c_str(), subst_bytes + sizeof(WCHAR));
    std::memcpy(reinterpret_cast<uint8_t*>(rdb->PathBuffer) + subst_bytes + sizeof(WCHAR),
                print.c_str(), print_bytes + sizeof(WCHAR));

    DWORD returned = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, buf.data(), DWORD(buf.size()),
                              nullptr, 0, &returned, nullptr);
    CloseHandle(h);
    if (!ok) {
        RemoveDirectoryW(link_dir.wstring().c_str());
        return false;
    }
    return true;
}

bool win_link_or_copy_file(const std::filesystem::path& dst, const std::filesystem::path& src,
                           OverlayStats& stats, std::string& err) {
    // 1. Try 0-byte NTFS hardlink (works without admin on same volume)
    if (CreateHardLinkW(dst.wstring().c_str(), src.wstring().c_str(), nullptr)) {
        stats.linked_files++;
        return true;
    }
    // 2. Try unprivileged symlink (Windows 10+ Developer Mode)
    constexpr DWORD kUnprivFlag = 0x2; // SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
    if (CreateSymbolicLinkW(dst.wstring().c_str(), src.wstring().c_str(), kUnprivFlag)) {
        stats.linked_files++;
        return true;
    }
    // 3. Safe fallback: copy file
    if (CopyFileW(src.wstring().c_str(), dst.wstring().c_str(), FALSE)) {
        stats.copied_files++;
        return true;
    }
    err = "Failed to link or copy file: " + src.filename().string();
    return false;
}
#endif

// Synthesize a merged param.sfo preserving base game keys (CATEGORY=gd, USER_DEFINED_PARAM_*, etc.)
// while updating APP_VER (and VERSION when supplied) from enabled update patches.
bool build_merged_sfo_bytes(const std::filesystem::path& base_sfo_path,
                            const std::string& new_app_ver,
                            const std::string& new_version,
                            Bytes& out_bytes) {
    std::ifstream f(base_sfo_path, std::ios::binary | std::ios::ate);
    if (!f) return false;
    auto sz = f.tellg();
    if (sz < 20 || sz > 4 * 1024 * 1024) return false;
    Bytes raw(static_cast<size_t>(sz));
    f.seekg(0, std::ios::beg);
    if (!f.read(reinterpret_cast<char*>(raw.data()), sz)) return false;
    if (std::memcmp(raw.data(), "\0PSF", 4) != 0) return false;

    uint32_t psf_ver = read_le32(raw.data() + 4);
    uint32_t keys_off = read_le32(raw.data() + 8);
    uint32_t vals_off = read_le32(raw.data() + 12);
    uint32_t count = read_le32(raw.data() + 16);
    if (count > 4096 || 20 + size_t(count) * 16 > raw.size()) return false;

    struct RawEntry {
        std::string key;
        uint16_t fmt = 0x0204;
        uint32_t data_len = 0;
        uint32_t max_len = 0;
        Bytes data;
    };
    std::map<std::string, RawEntry> entries;
    for (uint32_t i = 0; i < count; ++i) {
        size_t e = 20 + size_t(i) * 16;
        uint16_t k_off = read_le16(raw.data() + e);
        uint16_t fmt = read_le16(raw.data() + e + 2);
        uint32_t len = read_le32(raw.data() + e + 4);
        uint32_t max_len = read_le32(raw.data() + e + 8);
        uint32_t v_off = read_le32(raw.data() + e + 12);
        size_t ks = size_t(keys_off) + k_off;
        size_t vs = size_t(vals_off) + v_off;
        if (ks >= raw.size() || vs + len > raw.size()) continue;
        size_t ke = ks;
        while (ke < raw.size() && raw[ke] != 0) ++ke;
        std::string key(reinterpret_cast<const char*>(raw.data() + ks), ke - ks);
        RawEntry re;
        re.key = key;
        re.fmt = fmt;
        re.data_len = len;
        re.max_len = std::max(max_len, len);
        re.data.assign(raw.begin() + static_cast<std::ptrdiff_t>(vs),
                       raw.begin() + static_cast<std::ptrdiff_t>(vs + len));
        entries[key] = std::move(re);
    }

    auto set_utf8 = [&](const std::string& key, const std::string& val, uint32_t default_max) {
        if (val.empty()) return;
        auto& re = entries[key];
        re.key = key;
        re.fmt = 0x0204;
        re.data.assign(val.begin(), val.end());
        re.data.push_back(0);
        re.data_len = uint32_t(re.data.size());
        uint32_t min_max = std::max(default_max, ((re.data_len + 3u) & ~3u));
        re.max_len = std::max(re.max_len, min_max);
    };
    set_utf8("APP_VER", new_app_ver, 8);
    set_utf8("VERSION", new_version, 8);

    Bytes key_table;
    std::vector<uint16_t> key_offsets;
    key_offsets.reserve(entries.size());
    for (const auto& [k, _] : entries) {
        key_offsets.push_back(uint16_t(key_table.size()));
        key_table.insert(key_table.end(), k.begin(), k.end());
        key_table.push_back(0);
    }
    while (key_table.size() % 4 != 0) key_table.push_back(0);

    Bytes data_table;
    std::vector<uint32_t> data_offsets;
    data_offsets.reserve(entries.size());
    for (const auto& [_, re] : entries) {
        while (data_table.size() % 4 != 0) data_table.push_back(0);
        data_offsets.push_back(uint32_t(data_table.size()));
        data_table.insert(data_table.end(), re.data.begin(), re.data.end());
        uint32_t pad_to = std::max<uint32_t>(re.max_len, uint32_t(re.data.size()));
        if (pad_to > re.data.size()) {
            data_table.insert(data_table.end(), pad_to - re.data.size(), 0);
        }
    }

    auto append_le16 = [](Bytes& b, uint16_t v) {
        b.push_back(uint8_t(v & 0xFF));
        b.push_back(uint8_t((v >> 8) & 0xFF));
    };
    auto append_le32 = [](Bytes& b, uint32_t v) {
        b.push_back(uint8_t(v & 0xFF));
        b.push_back(uint8_t((v >> 8) & 0xFF));
        b.push_back(uint8_t((v >> 16) & 0xFF));
        b.push_back(uint8_t((v >> 24) & 0xFF));
    };

    uint32_t n = uint32_t(entries.size());
    uint32_t out_keys_off = 20u + n * 16u;
    uint32_t out_vals_off = out_keys_off + uint32_t(key_table.size());
    out_bytes.clear();
    out_bytes.reserve(out_vals_off + data_table.size());
    out_bytes.insert(out_bytes.end(), {'\0', 'P', 'S', 'F'});
    append_le32(out_bytes, psf_ver ? psf_ver : 0x00000101u);
    append_le32(out_bytes, out_keys_off);
    append_le32(out_bytes, out_vals_off);
    append_le32(out_bytes, n);

    size_t idx = 0;
    for (const auto& [_, re] : entries) {
        append_le16(out_bytes, key_offsets[idx]);
        append_le16(out_bytes, re.fmt);
        append_le32(out_bytes, re.data_len);
        append_le32(out_bytes, std::max<uint32_t>(re.max_len, re.data_len));
        append_le32(out_bytes, data_offsets[idx]);
        ++idx;
    }
    out_bytes.insert(out_bytes.end(), key_table.begin(), key_table.end());
    out_bytes.insert(out_bytes.end(), data_table.begin(), data_table.end());
    return true;
}

} // namespace

// ============================================================================
// Public API implementations
// ============================================================================

bool parse_sfo_bytes(const uint8_t* data, size_t size, SfoMeta& out, std::string& err) {
    out = SfoMeta{};
    if (!data || size < 20 || std::memcmp(data, "\0PSF", 4) != 0) {
        err = "Invalid param.sfo signature";
        return false;
    }
    uint32_t keys_off = read_le32(data + 8);
    uint32_t vals_off = read_le32(data + 12);
    uint32_t count = read_le32(data + 16);
    if (count > 4096 || 20 + size_t(count) * 16 > size) {
        err = "Invalid param.sfo header";
        return false;
    }
    for (uint32_t i = 0; i < count; ++i) {
        size_t e = 20 + size_t(i) * 16;
        uint16_t k_off = read_le16(data + e);
        uint16_t fmt = read_le16(data + e + 2);
        uint32_t len = read_le32(data + e + 4);
        uint32_t v_off = read_le32(data + e + 12);
        size_t ks = size_t(keys_off) + k_off;
        size_t vs = size_t(vals_off) + v_off;
        if (ks >= size || vs + len > size) continue;
        size_t ke = ks;
        while (ke < size && data[ke] != 0) ++ke;
        std::string key(reinterpret_cast<const char*>(data + ks), ke - ks);
        if (fmt != 0x0404) {
            size_t slen = len;
            while (slen > 0 && data[vs + slen - 1] == 0) --slen;
            std::string val(reinterpret_cast<const char*>(data + vs), slen);
            if (key == "TITLE") out.title = val;
            else if (key == "TITLE_ID") out.title_id = val;
            else if (key == "APP_VER") out.app_ver = val;
            else if (key == "VERSION") out.version = val;
            else if (key == "CONTENT_ID") out.content_id = val;
            else if (key == "CATEGORY") out.category = val;
        }
    }
    return true;
}

bool read_sfo_file(const std::filesystem::path& sfo_path, SfoMeta& out, std::string& err) {
    std::ifstream f(sfo_path, std::ios::binary | std::ios::ate);
    if (!f) { err = "Cannot open param.sfo"; return false; }
    auto sz = f.tellg();
    if (sz <= 0 || sz > 4 * 1024 * 1024) { err = "Invalid param.sfo size"; return false; }
    Bytes buf(static_cast<size_t>(sz));
    f.seekg(0, std::ios::beg);
    if (!f.read(reinterpret_cast<char*>(buf.data()), sz)) { err = "Failed reading param.sfo"; return false; }
    return parse_sfo_bytes(buf.data(), buf.size(), out, err);
}

bool file_sha256_hex(const std::filesystem::path& path, std::string& out_hex, std::string& err) {
    std::ifstream f(path, std::ios::binary);
    if (!f) { err = "Cannot open file for hashing"; return false; }
    Sha256 ctx;
    uint8_t buf[65536];
    while (f) {
        f.read(reinterpret_cast<char*>(buf), sizeof(buf));
        std::streamsize n = f.gcount();
        if (n > 0) ctx.update(buf, size_t(n));
    }
    uint8_t digest[32];
    ctx.finish(digest);
    char hex[65];
    for (int i = 0; i < 32; ++i) std::snprintf(hex + i * 2, 3, "%02x", digest[i]);
    out_hex.assign(hex, 64);
    return true;
}

bool inspect_pkg(const std::filesystem::path& pkg_path, PkgSummary& out, std::string& err) {
    out = PkgSummary{};
    std::ifstream f(pkg_path, std::ios::binary | std::ios::ate);
    if (!f) { err = "Cannot open PKG file"; out.error = err; return false; }
    auto fsz = f.tellg();
    if (fsz < 0x1000) { err = "File is too small to be a PS4 PKG"; out.error = err; return false; }
    out.pkg_size = uint64_t(fsz);

    uint8_t hdr[0x480];
    if (!read_at(f, 0, hdr, sizeof(hdr))) { err = "Failed reading PKG header"; out.error = err; return false; }
    if (read_be32(hdr + 0x00) != 0x7F434E54u) {
        err = "Invalid PS4 PKG magic (expected \\x7FCNT)";
        out.error = err;
        return false;
    }

    uint32_t entry_count = read_be32(hdr + 0x10);
    uint32_t table_off = read_be32(hdr + 0x18);
    out.content_id.assign(reinterpret_cast<const char*>(hdr + 0x40), 0x24);
    while (!out.content_id.empty() && out.content_id.back() == '\0') out.content_id.pop_back();
    if (out.content_id.size() >= 16) {
        out.title_id = out.content_id.substr(7, 9);
    }
    out.content_type = read_be32(hdr + 0x74);
    out.content_flags = read_be32(hdr + 0x78);

    // Scan entry table for param.sfo (id == 0x1000)
    if (entry_count > 65536) entry_count = 65536;
    for (uint32_t i = 0; i < entry_count; ++i) {
        uint8_t ent[32];
        if (!read_at(f, uint64_t(table_off) + uint64_t(i) * 32, ent, 32)) break;
        uint32_t id = read_be32(ent + 0);
        uint32_t off = read_be32(ent + 16);
        uint32_t sz = read_be32(ent + 20);
        if (id == 0x1000 && sz >= 20 && sz <= 4 * 1024 * 1024 && uint64_t(off) + sz <= out.pkg_size) {
            Bytes sfo_bytes(sz);
            if (read_at(f, off, sfo_bytes.data(), sz)) {
                SfoMeta sfo;
                std::string serr;
                if (parse_sfo_bytes(sfo_bytes.data(), sfo_bytes.size(), sfo, serr)) {
                    out.title = sfo.title;
                    if (!sfo.title_id.empty()) out.title_id = sfo.title_id;
                    out.app_ver = sfo.app_ver;
                    out.category = sfo.category;
                    if (!sfo.content_id.empty()) out.content_id = sfo.content_id;
                }
            }
            break;
        }
    }

    constexpr uint32_t kPatchFlagMask = 0x100000u | 0x200000u | 0x40000000u | 0x41000000u | 0x60000000u;
    out.is_patch = (out.category == "gp") || ((out.content_flags & kPatchFlagMask) != 0);
    out.is_dlc = (out.category == "ac");
    out.valid = true;
    return true;
}

bool extract_pkg(const std::filesystem::path& pkg_path,
                 const std::filesystem::path& dest_dir,
                 const std::function<void(const std::string&, double)>& progress_cb,
                 std::string& err) {
    namespace fs = std::filesystem;
    if (progress_cb) progress_cb("Reading PKG header...", 0.02);

    std::ifstream f(pkg_path, std::ios::binary | std::ios::ate);
    if (!f) { err = "Cannot open PKG file"; return false; }
    uint64_t file_size = uint64_t(f.tellg());
    if (file_size < 0x1000) { err = "PKG file is too small"; return false; }

    uint8_t hdr[0x480];
    if (!read_at(f, 0, hdr, sizeof(hdr))) { err = "Cannot read PKG header"; return false; }
    if (read_be32(hdr + 0x00) != 0x7F434E54u) { err = "Not a valid PS4 PKG (\\x7FCNT magic mismatch)"; return false; }

    uint32_t entry_count = read_be32(hdr + 0x10);
    uint32_t table_off = read_be32(hdr + 0x18);
    uint64_t pfs_image_flags = read_be64(hdr + 0x408);
    uint64_t pfs_image_offset = read_be64(hdr + 0x410);
    uint64_t pfs_image_size = read_be64(hdr + 0x418);
    uint64_t pkg_declared_size = read_be64(hdr + 0x430);
    if (pkg_declared_size > file_size) {
        err = "PKG file appears truncated (file size < header pkg_size)";
        return false;
    }

    std::error_code ec;
    fs::create_directories(dest_dir / "sce_sys", ec);
    if (ec) { err = "Cannot create destination directory"; return false; }

    uint8_t dk3[32] = {};
    uint8_t ekpfs[32] = {};
    bool have_dk3 = false;
    bool have_ekpfs = false;

    const Rsa2048CrtKey dk3_key{kDk3P, kDk3Q, kDk3Dp, kDk3Dq, kDk3Qinv};
    const Rsa2048CrtKey fake_key{kFakeP, kFakeQ, kFakeDp, kFakeDq, kFakeQinv};

    // Pass 1: Locate keys (0x10 ENTRY_KEYS and 0x20 IMAGE_KEY) & extract sce_sys metadata
    struct RawEntry {
        uint8_t raw[32];
        uint32_t id;
        uint32_t offset;
        uint32_t size;
    };
    std::vector<RawEntry> entries;
    entries.reserve(std::min<uint32_t>(entry_count, 4096));
    for (uint32_t i = 0; i < entry_count && i < 65536; ++i) {
        RawEntry re{};
        if (!read_at(f, uint64_t(table_off) + uint64_t(i) * 32, re.raw, 32)) {
            err = "Truncated PKG entry table";
            return false;
        }
        re.id = read_be32(re.raw + 0);
        re.offset = read_be32(re.raw + 16);
        re.size = read_be32(re.raw + 20);
        if (uint64_t(re.offset) + re.size <= file_size) {
            entries.push_back(re);
        }
    }

    // Decrypt DK3 first (entry 0x10)
    for (const auto& e : entries) {
        if (e.id == 0x10 && e.size >= 32 + 7 * 32 + 4 * 256) {
            // seed_digest (32) + digest1[7] (7*32) + key1[0..6] (7*256); key1[3] is at +256 + 3*256
            uint8_t key1_3[256];
            if (read_at(f, uint64_t(e.offset) + 32 + 7 * 32 + 3 * 256, key1_3, 256)) {
                have_dk3 = rsa2048_pkcs1v15_decrypt_32(key1_3, dk3_key, dk3);
            }
        }
    }

    // Decrypt IMAGE_KEY -> EKPFS (entry 0x20)
    for (const auto& e : entries) {
        if (e.id == 0x20 && e.size >= 256 && have_dk3) {
            uint8_t imgkey_ct[256];
            if (read_at(f, e.offset, imgkey_ct, 256)) {
                uint8_t concat[64];
                std::memcpy(concat, e.raw, 32);
                std::memcpy(concat + 32, dk3, 32);
                uint8_t ivkey[32];
                sha256_bytes(concat, 64, ivkey);
                uint8_t imgkey_dec[256];
                aes128_cbc_decrypt_ivkey(ivkey, imgkey_ct, imgkey_dec, 256);
                have_ekpfs = rsa2048_pkcs1v15_decrypt_32(imgkey_dec, fake_key, ekpfs);
            }
        }
    }

    // Extract sce_sys entries (param.sfo, icon0.png, pic1.png, playgo-chunk.dat, etc.)
    for (const auto& e : entries) {
        std::string name = pkg_entry_name(e.id);
        if (name.empty() || e.size == 0) continue;
        fs::path out_p = dest_dir / "sce_sys" / name;
        fs::create_directories(out_p.parent_path(), ec);
        Bytes buf(e.size);
        if (!read_at(f, e.offset, buf.data(), e.size)) continue;
        if ((e.id == 0x0400 || e.id == 0x0401 || e.id == 0x0402 || e.id == 0x0403) && have_dk3 && (e.size % 16 == 0)) {
            uint8_t concat[64];
            std::memcpy(concat, e.raw, 32);
            std::memcpy(concat + 32, dk3, 32);
            uint8_t ivkey[32];
            sha256_bytes(concat, 64, ivkey);
            Bytes dec(e.size);
            aes128_cbc_decrypt_ivkey(ivkey, buf.data(), dec.data(), e.size);
            buf.swap(dec);
        }
        std::ofstream of(out_p, std::ios::binary | std::ios::trunc);
        if (of) of.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
    }

    // If no PFS image (e.g. unlock-only DLC PKG), we are done!
    if (pfs_image_size == 0 || pfs_image_offset == 0 || pfs_image_offset + pfs_image_size > file_size) {
        if (progress_cb) progress_cb("Done", 1.0);
        return true;
    }

    if (progress_cb) progress_cb("Decrypting PFS container...", 0.08);

    // Read outer PFS superblock (plaintext, offset 0 of pfs_image)
    uint8_t outer_sb[0x400];
    if (!read_at(f, pfs_image_offset, outer_sb, sizeof(outer_sb))) {
        err = "Failed reading outer PFS superblock";
        return false;
    }
    uint64_t outer_magic = read_le64(outer_sb + 0x08);
    if (outer_magic != 20130315ULL) {
        err = "Invalid outer PFS superblock magic";
        return false;
    }
    uint16_t outer_mode = read_le16(outer_sb + 0x1C);
    bool pfs_encrypted = (outer_mode & 0x4u) != 0;

    Aes128 data_aes{}, tweak_aes{};
    if (pfs_encrypted) {
        if (!have_ekpfs) {
            err = "Cannot decrypt PKG: only Fake PKG (FPKG) packages are supported (retail encrypted PKG keys are unavailable)";
            return false;
        }
        uint8_t seed[16];
        std::memcpy(seed, outer_sb + 0x370, 16);
        uint8_t pfs_key[32];
        if ((pfs_image_flags & 0x2000000000000000ULL) != 0) {
            hmac_sha256(ekpfs, 32, seed, 16, pfs_key);
        } else {
            std::memcpy(pfs_key, ekpfs, 32);
        }
        uint8_t hmac_in[20];
        hmac_in[0] = 1; hmac_in[1] = 0; hmac_in[2] = 0; hmac_in[3] = 0;
        std::memcpy(hmac_in + 4, seed, 16);
        uint8_t derived[32];
        hmac_sha256(pfs_key, 32, hmac_in, 20, derived);
        // PS4 convention: tweakKey = derived[0..15], dataKey = derived[16..31]
        tweak_aes.init(derived);
        data_aes.init(derived + 16);
    }

    // Helper: read arbitrary range [pfs_off, pfs_off + len) from decrypted outer PFS image
    auto read_outer_pfs = [&](uint64_t pfs_off, uint8_t* dst, size_t len) -> bool {
        if (pfs_off + len > pfs_image_size) return false;
        if (!pfs_encrypted) {
            return read_at(f, pfs_image_offset + pfs_off, dst, len);
        }
        uint64_t aligned_start = pfs_off & ~0xFFFULL;
        uint64_t aligned_end = (pfs_off + len + 0xFFFULL) & ~0xFFFULL;
        if (aligned_end > pfs_image_size) aligned_end = pfs_image_size;
        size_t total = size_t(aligned_end - aligned_start);
        Bytes enc(total), dec(total);
        if (!read_at(f, pfs_image_offset + aligned_start, enc.data(), total)) return false;
        // Sectors below 0x10 (offset < 0x10000) are plaintext in outer PFS; >= 0x10 are AES-XTS encrypted
        if (aligned_start < 0x10000) {
            size_t plain_len = size_t(std::min<uint64_t>(0x10000 - aligned_start, total));
            std::memcpy(dec.data(), enc.data(), plain_len);
            if (total > plain_len) {
                pfs_xts_decrypt(data_aes, tweak_aes, enc.data() + plain_len, dec.data() + plain_len,
                                total - plain_len, (aligned_start + plain_len) / 0x1000);
            }
        } else {
            pfs_xts_decrypt(data_aes, tweak_aes, enc.data(), dec.data(), total, aligned_start / 0x1000);
        }
        std::memcpy(dst, dec.data() + (pfs_off - aligned_start), len);
        return true;
    };

    // Locate inner PFS image (either PFSC-compressed or raw uncompressed inner PFS superblock)
    bool is_pfsc = false;
    uint64_t inner_base_off = 0;
    uint64_t scan_limit = std::min<uint64_t>(pfs_image_size, 64ULL * 1024 * 1024);
    for (uint64_t probe = 0x20000; probe + 0x1000 <= scan_limit; probe += 0x10000) {
        uint8_t head[16];
        if (!read_outer_pfs(probe, head, 16)) break;
        if (read_le32(head) == 0x43534650u) { // "PFSC"
            is_pfsc = true;
            inner_base_off = probe;
            break;
        }
        if (read_le64(head) == 1ULL && read_le64(head + 8) == 20130315ULL) {
            is_pfsc = false;
            inner_base_off = probe;
            break;
        }
    }
    if (inner_base_off == 0) {
        err = "Could not locate inner PFS/PFSC filesystem inside PKG (wrong key or unsupported retail PKG)";
        return false;
    }

    // PFSC header + block offset table (if compressed)
    uint64_t pfsc_block_sz = 0x10000;
    std::vector<uint64_t> pfsc_offsets;
    if (is_pfsc) {
        uint8_t ph[0x30];
        if (!read_outer_pfs(inner_base_off, ph, sizeof(ph))) {
            err = "Failed reading PFSC header";
            return false;
        }
        pfsc_block_sz = read_le64(ph + 0x10);
        uint64_t block_offsets_pos = read_le64(ph + 0x18);
        uint64_t data_length = read_le64(ph + 0x28);
        if (pfsc_block_sz == 0 || pfsc_block_sz > 0x100000 || data_length == 0) {
            err = "Invalid PFSC header parameters";
            return false;
        }
        uint64_t num_blocks = (data_length + pfsc_block_sz - 1) / pfsc_block_sz;
        if (num_blocks > 8 * 1024 * 1024) { err = "PFSC block count out of bounds"; return false; }
        Bytes raw_table(size_t((num_blocks + 1) * 8));
        if (!read_outer_pfs(inner_base_off + block_offsets_pos, raw_table.data(), raw_table.size())) {
            err = "Failed reading PFSC sector offset table";
            return false;
        }
        pfsc_offsets.resize(size_t(num_blocks + 1));
        for (size_t i = 0; i <= num_blocks; ++i) {
            pfsc_offsets[i] = read_le64(raw_table.data() + i * 8);
        }
    }

    // Helper: read 1 logical block of inner PFS (size = inner_block_size)
    uint32_t inner_block_size = 0x10000;
    Bytes comp_scratch;
    auto read_inner_block = [&](uint64_t blk_idx, uint8_t* dst) -> bool {
        if (is_pfsc) {
            if (pfsc_block_sz == inner_block_size) {
                if (blk_idx + 1 >= pfsc_offsets.size()) return false;
                uint64_t boff = pfsc_offsets[size_t(blk_idx)];
                uint64_t bend = pfsc_offsets[size_t(blk_idx + 1)];
                if (bend < boff) return false;
                uint64_t bsz = bend - boff;
                if (bsz == 0 || bsz > pfsc_block_sz) {
                    std::memset(dst, 0, inner_block_size);
                    return true;
                }
                if (bsz == pfsc_block_sz) {
                    return read_outer_pfs(inner_base_off + boff, dst, size_t(bsz));
                }
                comp_scratch.resize(size_t(bsz));
                if (!read_outer_pfs(inner_base_off + boff, comp_scratch.data(), size_t(bsz))) return false;
                size_t written = 0;
                if (!zlib_inflate(comp_scratch.data(), comp_scratch.size(), dst, size_t(pfsc_block_sz), written)) {
                    return false;
                }
                if (written < pfsc_block_sz) std::memset(dst + written, 0, size_t(pfsc_block_sz - written));
                return true;
            } else {
                // General byte-range read across PFSC blocks if inner_block_size != pfsc_block_sz
                uint64_t byte_start = blk_idx * inner_block_size;
                uint64_t remaining = inner_block_size;
                uint8_t* outp = dst;
                Bytes pblk(static_cast<size_t>(pfsc_block_sz));
                while (remaining > 0) {
                    uint64_t pb = byte_start / pfsc_block_sz;
                    uint64_t in_off = byte_start % pfsc_block_sz;
                    if (pb + 1 >= pfsc_offsets.size()) return false;
                    uint64_t boff = pfsc_offsets[size_t(pb)];
                    uint64_t bsz = pfsc_offsets[size_t(pb + 1)] - boff;
                    if (bsz == 0 || bsz > pfsc_block_sz) {
                        std::memset(pblk.data(), 0, size_t(pfsc_block_sz));
                    } else if (bsz == pfsc_block_sz) {
                        if (!read_outer_pfs(inner_base_off + boff, pblk.data(), size_t(bsz))) return false;
                    } else {
                        comp_scratch.resize(size_t(bsz));
                        if (!read_outer_pfs(inner_base_off + boff, comp_scratch.data(), size_t(bsz))) return false;
                        size_t written = 0;
                        if (!zlib_inflate(comp_scratch.data(), comp_scratch.size(), pblk.data(), size_t(pfsc_block_sz), written)) return false;
                        if (written < pfsc_block_sz) std::memset(pblk.data() + written, 0, size_t(pfsc_block_sz - written));
                    }
                    uint64_t take = std::min<uint64_t>(remaining, pfsc_block_sz - in_off);
                    std::memcpy(outp, pblk.data() + in_off, size_t(take));
                    outp += take;
                    byte_start += take;
                    remaining -= take;
                }
                return true;
            }
        } else {
            return read_outer_pfs(inner_base_off + blk_idx * inner_block_size, dst, inner_block_size);
        }
    };

    // Read inner PFS superblock (block 0)
    Bytes sb_blk(0x10000);
    if (!read_inner_block(0, sb_blk.data())) {
        err = "Failed reading inner PFS superblock";
        return false;
    }
    if (read_le64(sb_blk.data() + 0x08) != 20130315ULL) {
        err = "Invalid inner PFS superblock magic";
        return false;
    }
    uint16_t inner_mode = read_le16(sb_blk.data() + 0x1C);
    inner_block_size = read_le32(sb_blk.data() + 0x20);
    uint64_t dinode_count = read_le64(sb_blk.data() + 0x30);
    uint64_t dinode_block_count = read_le64(sb_blk.data() + 0x40);
    uint64_t superroot_ino = read_le64(sb_blk.data() + 0x48);
    if (inner_block_size == 0 || inner_block_size > 0x100000 || (inner_block_size & (inner_block_size - 1)) != 0) {
        err = "Unsupported inner PFS block size";
        return false;
    }
    if (dinode_count == 0 || dinode_count > 1000000) {
        err = "Invalid inner PFS dinode count";
        return false;
    }

    // Parse all inner dinodes (unsigned dinode_d32 = 0xA8 bytes; signed dinode_s32 = 0x2C8 bytes)
    struct PfsInode {
        uint16_t mode = 0;
        uint32_t flags = 0;
        uint64_t size = 0;
        uint32_t blocks = 0;
        int32_t db[12] = {};
        int32_t ib[5] = {};
    };
    const bool inner_signed = (inner_mode & 0x1u) != 0;
    const size_t inode_stride = inner_signed ? 0x2C8u : 0xA8u;
    const size_t inodes_per_block = inner_block_size / inode_stride;

    std::vector<PfsInode> inodes;
    inodes.reserve(size_t(dinode_count));
    Bytes blk_buf(inner_block_size);
    for (uint64_t b = 0; b < dinode_block_count && inodes.size() < dinode_count; ++b) {
        if (!read_inner_block(1 + b, blk_buf.data())) {
            err = "Failed reading inner PFS inode table";
            return false;
        }
        for (size_t k = 0; k < inodes_per_block && inodes.size() < dinode_count; ++k) {
            const uint8_t* p = blk_buf.data() + k * inode_stride;
            PfsInode node{};
            node.mode = read_le16(p + 0x00);
            node.flags = read_le32(p + 0x04);
            node.size = read_le64(p + 0x08);
            node.blocks = read_le32(p + 0x60);
            if (!inner_signed) {
                for (int i = 0; i < 12; ++i) node.db[i] = int32_t(read_le32(p + 0x64 + i * 4));
                for (int i = 0; i < 5; ++i) node.ib[i] = int32_t(read_le32(p + 0x94 + i * 4));
            } else {
                // dinode_s32: each direct/indirect pointer is preceded by a 32-byte SHA-256 hash (36 bytes each)
                for (int i = 0; i < 12; ++i) node.db[i] = int32_t(read_le32(p + 0x64 + i * 36 + 32));
                for (int i = 0; i < 5; ++i) node.ib[i] = int32_t(read_le32(p + 0x64 + 12 * 36 + i * 36 + 32));
            }
            inodes.push_back(node);
        }
    }

    // Resolve logical block index j -> physical inner block number (contiguous, direct, single/double indirect)
    std::unordered_map<uint64_t, std::vector<int32_t>> indirect_cache;
    auto load_indirect_ptrs = [&](int32_t phys_blk) -> const std::vector<int32_t>* {
        if (phys_blk <= 0) return nullptr;
        auto it = indirect_cache.find(uint64_t(phys_blk));
        if (it != indirect_cache.end()) return &it->second;
        Bytes ibuf(inner_block_size);
        if (!read_inner_block(uint64_t(phys_blk), ibuf.data())) return nullptr;
        std::vector<int32_t> ptrs;
        if (!inner_signed) {
            size_t cnt = inner_block_size / 4;
            ptrs.resize(cnt);
            for (size_t i = 0; i < cnt; ++i) ptrs[i] = int32_t(read_le32(ibuf.data() + i * 4));
        } else {
            size_t cnt = inner_block_size / 36;
            ptrs.resize(cnt);
            for (size_t i = 0; i < cnt; ++i) ptrs[i] = int32_t(read_le32(ibuf.data() + i * 36 + 32));
        }
        auto [ins, _] = indirect_cache.emplace(uint64_t(phys_blk), std::move(ptrs));
        return &ins->second;
    };

    auto resolve_block = [&](const PfsInode& node, uint32_t j, uint64_t& out_phys) -> bool {
        // Contiguous fast-path used by orbis-pub-gen (db[0] > 0 && db[1] == -1)
        if (node.db[0] > 0 && node.db[1] == -1) {
            out_phys = uint64_t(node.db[0]) + j;
            return true;
        }
        if (j < 12) {
            if (node.db[j] == -1 && node.db[0] > 0) {
                out_phys = uint64_t(node.db[0]) + j;
                return true;
            }
            if (node.db[j] <= 0) return false;
            out_phys = uint64_t(node.db[j]);
            return true;
        }
        uint32_t rem = j - 12;
        const size_t per_ind = inner_signed ? (inner_block_size / 36) : (inner_block_size / 4);
        if (rem < per_ind) {
            const auto* p1 = load_indirect_ptrs(node.ib[0]);
            if (!p1 || rem >= p1->size() || (*p1)[rem] <= 0) return false;
            out_phys = uint64_t((*p1)[rem]);
            return true;
        }
        rem -= uint32_t(per_ind);
        if (rem < per_ind * per_ind) {
            const auto* p1 = load_indirect_ptrs(node.ib[1]);
            size_t idx1 = rem / per_ind;
            size_t idx2 = rem % per_ind;
            if (!p1 || idx1 >= p1->size() || (*p1)[idx1] <= 0) return false;
            const auto* p2 = load_indirect_ptrs((*p1)[idx1]);
            if (!p2 || idx2 >= p2->size() || (*p2)[idx2] <= 0) return false;
            out_phys = uint64_t((*p2)[idx2]);
            return true;
        }
        return false;
    };

    struct DirItem {
        uint32_t ino;
        uint32_t type; // 2=file, 3=dir, 4=., 5=..
        std::string name;
    };
    auto read_dir_items = [&](uint32_t dir_ino, std::vector<DirItem>& out_items) -> bool {
        out_items.clear();
        if (dir_ino >= inodes.size()) return false;
        const auto& node = inodes[dir_ino];
        uint32_t nblks = node.blocks;
        if (nblks == 0 && node.size > 0) nblks = uint32_t((node.size + inner_block_size - 1) / inner_block_size);
        Bytes dbuf(inner_block_size);
        for (uint32_t b = 0; b < nblks; ++b) {
            uint64_t phys = 0;
            if (!resolve_block(node, b, phys)) return false;
            if (!read_inner_block(phys, dbuf.data())) return false;
            size_t pos = 0;
            while (pos + 16 <= inner_block_size) {
                uint32_t ino = read_le32(dbuf.data() + pos + 0);
                uint32_t type = read_le32(dbuf.data() + pos + 4);
                uint32_t namelen = read_le32(dbuf.data() + pos + 8);
                uint32_t entsize = read_le32(dbuf.data() + pos + 12);
                if (entsize < 16 || pos + entsize > inner_block_size) break;
                if (type == 0 && namelen == 0) break;
                if (16 + namelen <= entsize) {
                    DirItem di;
                    di.ino = ino;
                    di.type = type;
                    di.name.assign(reinterpret_cast<const char*>(dbuf.data() + pos + 16), namelen);
                    out_items.push_back(std::move(di));
                }
                pos += entsize;
            }
        }
        return true;
    };

    // Find "uroot" under superroot_ino
    std::vector<DirItem> super_items;
    if (superroot_ino >= inodes.size() || !read_dir_items(uint32_t(superroot_ino), super_items)) {
        err = "Failed reading inner PFS superroot";
        return false;
    }
    uint32_t uroot_ino = UINT32_MAX;
    for (const auto& it : super_items) {
        if (it.name == "uroot" && it.type == 3) {
            uroot_ino = it.ino;
            break;
        }
    }
    if (uroot_ino == UINT32_MAX) {
        err = "Could not find uroot directory inside PFS image";
        return false;
    }

    // Traverse uroot to build full list of directories and files to extract
    struct ExtractJob {
        uint32_t ino;
        fs::path out_path;
        std::string rel_display;
        uint64_t size;
    };
    std::vector<ExtractJob> jobs;
    uint64_t total_extract_bytes = 0;
    std::set<uint32_t> visited_dirs;

    std::function<bool(uint32_t, const fs::path&, const std::string&)> walk_dir =
        [&](uint32_t dir_ino, const fs::path& host_dir, const std::string& rel_prefix) -> bool {
        if (!visited_dirs.insert(dir_ino).second) return true;
        fs::create_directories(host_dir, ec);
        std::vector<DirItem> items;
        if (!read_dir_items(dir_ino, items)) return false;
        for (const auto& it : items) {
            if (it.type == 4 || it.type == 5) continue; // . or ..
            if (!is_safe_component(it.name)) continue;
            if (it.ino >= inodes.size()) continue;
            fs::path child_path = host_dir / it.name;
            std::string child_rel = rel_prefix.empty() ? it.name : (rel_prefix + "/" + it.name);
            if (it.type == 3) {
                if (!walk_dir(it.ino, child_path, child_rel)) return false;
            } else if (it.type == 2) {
                uint64_t fsize = inodes[it.ino].size;
                jobs.push_back({it.ino, child_path, child_rel, fsize});
                total_extract_bytes += fsize;
            }
        }
        return true;
    };

    if (!walk_dir(uroot_ino, dest_dir, "")) {
        err = "Failed traversing PFS directory tree";
        return false;
    }

    // Extract all files with progress reporting
    uint64_t done_bytes = 0;
    Bytes file_blk(inner_block_size);
    for (size_t ji = 0; ji < jobs.size(); ++ji) {
        const auto& job = jobs[ji];
        const auto& node = inodes[job.ino];
        fs::create_directories(job.out_path.parent_path(), ec);
        std::ofstream of(job.out_path, std::ios::binary | std::ios::trunc);
        if (!of) {
            err = "Cannot create output file: " + job.rel_display;
            return false;
        }
        uint64_t remaining = job.size;
        uint32_t nblks = uint32_t((job.size + inner_block_size - 1) / inner_block_size);
        for (uint32_t b = 0; b < nblks; ++b) {
            uint64_t phys = 0;
            if (!resolve_block(node, b, phys)) {
                err = "Corrupt PFS block map for: " + job.rel_display;
                return false;
            }
            if (!read_inner_block(phys, file_blk.data())) {
                err = "Failed reading PFS block for: " + job.rel_display;
                return false;
            }
            size_t to_write = size_t(std::min<uint64_t>(remaining, inner_block_size));
            if (!of.write(reinterpret_cast<const char*>(file_blk.data()), static_cast<std::streamsize>(to_write))) {
                err = "Disk write failed for: " + job.rel_display;
                return false;
            }
            remaining -= to_write;
            done_bytes += to_write;
        }
        of.close();
        if (progress_cb) {
            double frac = (total_extract_bytes > 0)
                              ? (0.10 + 0.90 * double(done_bytes) / double(total_extract_bytes))
                              : (0.10 + 0.90 * double(ji + 1) / double(std::max<size_t>(1, jobs.size())));
            progress_cb(job.rel_display, std::min(1.0, frac));
        }
    }

    if (progress_cb) progress_cb("Done", 1.0);
    return true;
}

std::vector<PatchEntry> scan_patches_dir(const std::filesystem::path& patches_tid_dir,
                                         const std::string& expected_title_id) {
    namespace fs = std::filesystem;
    std::vector<PatchEntry> result;
    std::error_code ec;
    if (patches_tid_dir.empty() || !fs::is_directory(patches_tid_dir, ec)) return result;

    std::vector<fs::path> dirs;
    for (const auto& ent : fs::directory_iterator(patches_tid_dir, ec)) {
        if (ent.is_directory(ec)) dirs.push_back(ent.path());
    }
    std::sort(dirs.begin(), dirs.end(), [](const fs::path& a, const fs::path& b) {
        return a.filename().string() < b.filename().string();
    });

    for (const auto& p : dirs) {
        PatchEntry pe;
        pe.folder_name = p.filename().string();
        pe.folder_path = p;
        pe.has_eboot = fs::is_regular_file(p / "eboot.bin", ec);

        // Count effective overlay files
        size_t cnt = 0;
        for (const auto& it : fs::recursive_directory_iterator(p, ec)) {
            if (it.is_regular_file(ec)) {
                auto rel = fs::relative(it.path(), p, ec).generic_string();
                if (!should_skip_overlay_rel(rel)) ++cnt;
            }
        }
        pe.file_count = cnt;

        fs::path sfo_path = p / "sce_sys" / "param.sfo";
        if (fs::is_regular_file(sfo_path, ec)) {
            SfoMeta sfo;
            std::string serr;
            if (!read_sfo_file(sfo_path, sfo, serr)) {
                pe.title = pe.folder_name;
                pe.error = "param.sfo: " + serr;
                result.push_back(std::move(pe));
                continue;
            }
            pe.title = sfo.title.empty() ? pe.folder_name : sfo.title;
            pe.title_id = sfo.title_id;
            pe.app_ver = sfo.app_ver.empty() ? sfo.version : sfo.app_ver;
            pe.content_id = sfo.content_id;
            pe.category = sfo.category;

            if (sfo.category == "ac") {
                pe.error = "DLC package (CATEGORY=ac); use DLC Manager instead";
            } else if (!expected_title_id.empty() && !sfo.title_id.empty() && sfo.title_id != expected_title_id) {
                pe.error = "TITLE_ID " + sfo.title_id + " != " + expected_title_id;
            } else if (pe.file_count == 0) {
                pe.error = "Empty patch folder";
            } else {
                pe.valid = true;
            }
        } else if (fs::is_directory(p / "dvdroot_ps4", ec) ||
                   fs::is_directory(p / "nativePS4", ec) ||
                   fs::is_directory(p / "sce_module", ec) ||
                   pe.has_eboot) {
            // Allow loose asset/update mods without param.sfo
            pe.title = pe.folder_name;
            pe.title_id = expected_title_id;
            pe.app_ver = "mod";
            pe.category = "mod";
            pe.is_loose_mod = true;
            pe.valid = (pe.file_count > 0);
            if (!pe.valid) pe.error = "Empty mod folder";
        } else {
            pe.title = pe.folder_name;
            pe.error = "Missing sce_sys/param.sfo or dvdroot_ps4/";
        }
        result.push_back(std::move(pe));
    }
    return result;
}

bool import_patch_folder(const std::filesystem::path& src_dir,
                         const std::filesystem::path& dest_dir,
                         std::string& err) {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (!fs::is_directory(src_dir, ec)) {
        err = "Source folder does not exist";
        return false;
    }
    fs::create_directories(dest_dir, ec);
    if (ec) { err = "Cannot create destination patch folder"; return false; }
    fs::copy(src_dir, dest_dir, fs::copy_options::recursive | fs::copy_options::overwrite_existing, ec);
    if (ec) {
        err = "Failed copying patch folder: " + ec.message();
        return false;
    }
    return true;
}

bool safe_remove_overlay_dir(const std::filesystem::path& dir, std::string& err) {
    namespace fs = std::filesystem;
    std::error_code ec;
#ifdef _WIN32
    std::wstring wdir = dir.wstring();
    DWORD attr = GetFileAttributesW(wdir.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return true;
    if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
        if (attr & FILE_ATTRIBUTE_DIRECTORY) {
            if (!RemoveDirectoryW(wdir.c_str())) { err = "Failed removing junction"; return false; }
        } else {
            if (!DeleteFileW(wdir.c_str())) { err = "Failed removing symlink"; return false; }
        }
        return true;
    }
    if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        if (!DeleteFileW(wdir.c_str())) { err = "Failed removing file"; return false; }
        return true;
    }
    WIN32_FIND_DATAW fd{};
    HANDLE fh = FindFirstFileW((wdir + L"\\*").c_str(), &fd);
    if (fh != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            fs::path child = dir / fd.cFileName;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) RemoveDirectoryW(child.wstring().c_str());
                else DeleteFileW(child.wstring().c_str());
            } else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (!safe_remove_overlay_dir(child, err)) { FindClose(fh); return false; }
            } else {
                SetFileAttributesW(child.wstring().c_str(), FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(child.wstring().c_str());
            }
        } while (FindNextFileW(fh, &fd));
        FindClose(fh);
    }
    if (!RemoveDirectoryW(wdir.c_str())) {
        err = "Failed removing overlay directory";
        return false;
    }
    return true;
#else
    struct stat st{};
    if (lstat(dir.c_str(), &st) != 0) return true;
    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
        if (unlink(dir.c_str()) != 0) { err = "Failed unlinking entry"; return false; }
        return true;
    }
    for (const auto& ent : fs::directory_iterator(dir, ec)) {
        struct stat cst{};
        if (lstat(ent.path().c_str(), &cst) == 0) {
            if (S_ISLNK(cst.st_mode) || !S_ISDIR(cst.st_mode)) {
                unlink(ent.path().c_str());
            } else {
                if (!safe_remove_overlay_dir(ent.path(), err)) return false;
            }
        }
    }
    if (rmdir(dir.c_str()) != 0) {
        err = "Failed removing overlay directory";
        return false;
    }
    return true;
#endif
}

bool build_merged_overlay(const std::filesystem::path& base_dir,
                          const std::vector<std::filesystem::path>& enabled_patch_dirs,
                          const std::filesystem::path& merged_dir,
                          OverlayStats& stats,
                          std::string& err) {
    namespace fs = std::filesystem;
    stats = OverlayStats{};
    stats.effective_eboot = base_dir / "eboot.bin";
    stats.effective_libc_prx = base_dir / "sce_module" / "libc.prx";
    stats.effective_fios2_prx = base_dir / "sce_module" / "libSceFios2.prx";

    std::error_code ec;
    if (!fs::is_directory(base_dir, ec)) {
        err = "Base game directory does not exist";
        return false;
    }

    // Collect all patched files (later patches override earlier ones) and all ancestor directories touched.
    // Key: lowercase POSIX relative path -> (actual relative path, source absolute path)
    struct PatchTarget {
        std::string rel_posix;
        fs::path src_path;
        uint64_t size = 0;
        int64_t mtime = 0;
    };
    std::map<std::string, PatchTarget> patched_files;
    std::set<std::string> touched_dirs_lower;
    touched_dirs_lower.insert(""); // root is always touched

    std::string base_app_ver;
    {
        SfoMeta base_sfo;
        std::string serr;
        if (read_sfo_file(base_dir / "sce_sys" / "param.sfo", base_sfo, serr)) {
            base_app_ver = base_sfo.app_ver.empty() ? base_sfo.version : base_sfo.app_ver;
        }
    }
    std::string patch_app_ver;
    std::string patch_version;

    for (const auto& pdir : enabled_patch_dirs) {
        if (!fs::is_directory(pdir, ec)) continue;
        {
            SfoMeta psfo;
            std::string serr;
            if (read_sfo_file(pdir / "sce_sys" / "param.sfo", psfo, serr)) {
                if (!psfo.app_ver.empty()) patch_app_ver = psfo.app_ver;
                if (!psfo.version.empty()) patch_version = psfo.version;
            }
        }
        for (const auto& it : fs::recursive_directory_iterator(pdir, ec)) {
            if (!it.is_regular_file(ec)) continue;
            fs::path rel_p = fs::relative(it.path(), pdir, ec);
            if (ec) continue;
            std::string rel_str = rel_p.generic_string();
            if (should_skip_overlay_rel(rel_str)) continue;
            std::string rel_lo = to_lower_ascii(rel_str);
            auto fsz = it.file_size(ec);
            auto ftime = it.last_write_time(ec).time_since_epoch().count();
            patched_files[rel_lo] = {rel_str, fs::absolute(it.path(), ec), uint64_t(fsz), int64_t(ftime)};

            // Mark all parent directories as touched
            fs::path par = rel_p.parent_path();
            while (!par.empty()) {
                touched_dirs_lower.insert(to_lower_ascii(par.generic_string()));
                par = par.parent_path();
            }
        }
    }

    stats.effective_app_ver = !patch_app_ver.empty() ? patch_app_ver : base_app_ver;
    bool need_merged_sfo = !patch_app_ver.empty() && fs::is_regular_file(base_dir / "sce_sys" / "param.sfo", ec);
    if (need_merged_sfo) {
        touched_dirs_lower.insert("sce_sys");
    }

    // Determine effective eboot / PRX paths
    if (auto it = patched_files.find("eboot.bin"); it != patched_files.end()) {
        stats.effective_eboot = it->second.src_path;
        stats.uses_patched_eboot = true;
    }
    if (auto it = patched_files.find("sce_module/libc.prx"); it != patched_files.end()) {
        stats.effective_libc_prx = it->second.src_path;
    }
    if (auto it = patched_files.find("sce_module/libscefios2.prx"); it != patched_files.end()) {
        stats.effective_fios2_prx = it->second.src_path;
    }
    stats.patched_files = patched_files.size();

    // Compute overlay fingerprint to skip rebuild when unchanged
    std::ostringstream fp_ss;
    fp_ss << "v2|" << fs::absolute(base_dir, ec).generic_string()
          << "|app_ver=" << stats.effective_app_ver
          << "|ver=" << patch_version << "\n";
    for (const auto& [k, pt] : patched_files) {
        fp_ss << k << "|" << pt.src_path.generic_string() << "|" << pt.size << "|" << pt.mtime << "\n";
    }
    std::string fp_str = fp_ss.str();
    uint8_t fp_digest[32];
    sha256_bytes(reinterpret_cast<const uint8_t*>(fp_str.data()), fp_str.size(), fp_digest);
    char fp_hex[65];
    for (int i = 0; i < 32; ++i) std::snprintf(fp_hex + i * 2, 3, "%02x", fp_digest[i]);
    std::string fingerprint(fp_hex, 64);

    fs::path stamp_file = merged_dir.parent_path() / (merged_dir.filename().string() + ".overlay.sha256");
    if (fs::is_directory(merged_dir, ec) && fs::is_regular_file(stamp_file, ec)) {
        std::ifstream sf(stamp_file);
        std::string cached;
        if (sf && std::getline(sf, cached) && cached == fingerprint) {
            stats.reused_cache = true;
            return true;
        }
    }

    // Safely clean previous overlay directory (never following junctions/symlinks)
    if (!safe_remove_overlay_dir(merged_dir, err)) return false;
    fs::create_directories(merged_dir, ec);
    if (ec) { err = "Cannot create merged overlay directory"; return false; }

    // Recursive minimal tree builder:
    // - Untouched base directories -> 0-byte NTFS Junction (Win) / symlink (macOS)
    // - Touched directories -> real directory containing patched files + linked base siblings
    std::set<std::string> emitted_patched;

    std::function<bool(const fs::path&, const fs::path&, const std::string&)> build_dir =
        [&](const fs::path& cur_base, const fs::path& cur_out, const std::string& cur_rel_posix) -> bool {
        fs::create_directories(cur_out, ec);
        if (ec) { err = "Cannot create overlay dir: " + cur_rel_posix; return false; }

        std::set<std::string> seen_children_lower;
        if (fs::is_directory(cur_base, ec)) {
            for (const auto& ent : fs::directory_iterator(cur_base, ec)) {
                std::string name = ent.path().filename().string();
                if (name == ".DS_Store" || name == "Thumbs.db") continue;
                std::string child_rel = cur_rel_posix.empty() ? name : (cur_rel_posix + "/" + name);
                std::string child_lo = to_lower_ascii(child_rel);
                seen_children_lower.insert(child_lo);
                fs::path dst_child = cur_out / name;

                if (ent.is_directory(ec)) {
                    if (touched_dirs_lower.count(child_lo)) {
                        if (!build_dir(ent.path(), dst_child, child_rel)) return false;
                    } else {
                        // Untouched subtree -> link entire directory in O(1)!
#ifdef _WIN32
                        if (win_create_junction(dst_child, ent.path())) {
                            stats.linked_dirs++;
                        } else {
                            // Fallback (e.g. exFAT): materialize subtree via copy
                            fs::copy(ent.path(), dst_child, fs::copy_options::recursive, ec);
                            if (ec) { err = "Failed linking/copying directory: " + child_rel; return false; }
                        }
#else
                        fs::create_directory_symlink(fs::absolute(ent.path(), ec), dst_child, ec);
                        if (ec) { err = "Failed creating symlink for: " + child_rel; return false; }
                        stats.linked_dirs++;
#endif
                    }
                } else if (ent.is_regular_file(ec)) {
                    if (need_merged_sfo && child_lo == "sce_sys/param.sfo") {
                        Bytes sfo_bytes;
                        if (build_merged_sfo_bytes(ent.path(), patch_app_ver, patch_version, sfo_bytes)) {
                            std::ofstream out_sfo(dst_child, std::ios::binary | std::ios::trunc);
                            if (!out_sfo.write(reinterpret_cast<const char*>(sfo_bytes.data()),
                                               static_cast<std::streamsize>(sfo_bytes.size()))) {
                                err = "Failed writing merged sce_sys/param.sfo";
                                return false;
                            }
                            stats.copied_files++;
                            continue;
                        }
                    }
                    auto pit = patched_files.find(child_lo);
                    fs::path src_file = (pit != patched_files.end()) ? pit->second.src_path : fs::absolute(ent.path(), ec);
                    if (pit != patched_files.end()) emitted_patched.insert(child_lo);
#ifdef _WIN32
                    if (!win_link_or_copy_file(dst_child, src_file, stats, err)) return false;
#else
                    fs::create_symlink(src_file, dst_child, ec);
                    if (ec) { err = "Failed creating file symlink: " + child_rel; return false; }
                    stats.linked_files++;
#endif
                }
            }
        }

        // Also add any NEW files or subdirectories that exist ONLY in the patch(es) inside this directory
        std::string cur_lo = to_lower_ascii(cur_rel_posix);
        std::string prefix = cur_lo.empty() ? "" : (cur_lo + "/");
        std::set<std::string> new_subdirs;
        for (const auto& [k, pt] : patched_files) {
            if (!prefix.empty() && k.rfind(prefix, 0) != 0) continue;
            std::string tail = pt.rel_posix.substr(prefix.size());
            auto slash = tail.find('/');
            if (slash == std::string::npos) {
                if (!emitted_patched.count(k)) {
                    fs::path dst_child = cur_out / tail;
                    emitted_patched.insert(k);
#ifdef _WIN32
                    if (!win_link_or_copy_file(dst_child, pt.src_path, stats, err)) return false;
#else
                    fs::create_symlink(pt.src_path, dst_child, ec);
                    if (ec) { err = "Failed creating patch file symlink: " + pt.rel_posix; return false; }
                    stats.linked_files++;
#endif
                }
            } else {
                std::string sub_name = tail.substr(0, slash);
                std::string sub_rel = cur_rel_posix.empty() ? sub_name : (cur_rel_posix + "/" + sub_name);
                std::string sub_lo = to_lower_ascii(sub_rel);
                if (!seen_children_lower.count(sub_lo) && new_subdirs.insert(sub_lo).second) {
                    if (!build_dir(cur_base / sub_name, cur_out / sub_name, sub_rel)) return false;
                }
            }
        }
        return true;
    };

    if (!build_dir(base_dir, merged_dir, "")) return false;

    fs::create_directories(stamp_file.parent_path(), ec);
    std::ofstream sf(stamp_file, std::ios::trunc);
    if (sf) sf << fingerprint << "\n";
    return true;
}

std::string sanitize_folder_name(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (unsigned char c : raw) {
        if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            c == '_' || c == '-' || c == '.') {
            out.push_back(char(c));
        } else if (c == ' ') {
            out.push_back('_');
        }
    }
    while (!out.empty() && (out.front() == '.' || out.front() == '_')) out.erase(out.begin());
    while (!out.empty() && (out.back() == '.' || out.back() == '_')) out.pop_back();
    if (out.empty()) out = "patch";
    if (out.size() > 64) out.resize(64);
    return out;
}

} // namespace ps4patch
