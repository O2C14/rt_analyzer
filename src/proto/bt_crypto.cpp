#include "proto/bt_crypto.h"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <cstdio>

namespace rta {

// ============================================================================
// FIPS-197 AES-128
// ============================================================================
namespace {

static const uint8_t kAesSbox[256] = {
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

static const uint8_t kRcon[10] = {
  0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

inline uint8_t xtime(uint8_t x) {
  return static_cast<uint8_t>((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00));
}

void aes128_key_expand(const uint8_t key[16], uint8_t rk[176]) {
  std::memcpy(rk, key, 16);
  for (int i = 4; i < 44; ++i) {
    uint8_t tmp[4];
    std::memcpy(tmp, rk + (i - 1) * 4, 4);
    if (i % 4 == 0) {
      uint8_t t = tmp[0];
      tmp[0] = kAesSbox[tmp[1]] ^ kRcon[i / 4 - 1];
      tmp[1] = kAesSbox[tmp[2]];
      tmp[2] = kAesSbox[tmp[3]];
      tmp[3] = kAesSbox[t];
    }
    for (int j = 0; j < 4; ++j) {
      rk[i * 4 + j] = rk[(i - 4) * 4 + j] ^ tmp[j];
    }
  }
}

void ccm_compute_cbc_mac(const uint8_t key[16], const uint8_t nonce13[13],
                         uint8_t aad, const uint8_t* pt, size_t len,
                         uint8_t mac_out[16]) {
  // B0: flags=0x49 (Adata=1, M'=(4-2)/2=1, L'=2-1=1), nonce(13), len(2 BE)
  uint8_t blk[16] = {};
  blk[0] = 0x49;
  std::memcpy(blk + 1, nonce13, 13);
  blk[14] = static_cast<uint8_t>((len >> 8) & 0xFF);
  blk[15] = static_cast<uint8_t>(len & 0xFF);
  uint8_t x[16] = {};
  aes128_encrypt_block(key, blk, x);

  // B1: 2-byte AAD length (0x00, 0x01) + 1-byte AAD + 13 zero bytes
  std::memset(blk, 0, 16);
  blk[0] = 0x00;
  blk[1] = 0x01;
  blk[2] = aad;
  for (int i = 0; i < 16; ++i) blk[i] ^= x[i];
  aes128_encrypt_block(key, blk, x);

  // Plaintext blocks (zero-padded to 16 bytes)
  for (size_t off = 0; off < len; off += 16) {
    std::memset(blk, 0, 16);
    size_t chunk = std::min<size_t>(16, len - off);
    std::memcpy(blk, pt + off, chunk);
    for (int i = 0; i < 16; ++i) blk[i] ^= x[i];
    aes128_encrypt_block(key, blk, x);
  }
  std::memcpy(mac_out, x, 16);
}

void ccm_ctr_crypt(const uint8_t key[16], const uint8_t nonce13[13],
                   const uint8_t* in, size_t len, uint8_t* out,
                   uint8_t s0_out[16]) {
  uint8_t a[16] = {};
  a[0] = 0x01;  // L' = 1 (2-byte counter)
  std::memcpy(a + 1, nonce13, 13);
  a[14] = 0;
  a[15] = 0;
  aes128_encrypt_block(key, a, s0_out);

  uint16_t ctr = 1;
  for (size_t off = 0; off < len; off += 16, ++ctr) {
    a[14] = static_cast<uint8_t>((ctr >> 8) & 0xFF);
    a[15] = static_cast<uint8_t>(ctr & 0xFF);
    uint8_t s[16];
    aes128_encrypt_block(key, a, s);
    size_t chunk = std::min<size_t>(16, len - off);
    for (size_t i = 0; i < chunk; ++i) {
      out[off + i] = in[off + i] ^ s[i];
    }
  }
}

void build_ble_nonce(const uint8_t iv_ota[8], uint64_t pkt_counter, bool dir_c2p,
                     uint8_t nonce13[13]) {
  nonce13[0] = static_cast<uint8_t>(pkt_counter & 0xFF);
  nonce13[1] = static_cast<uint8_t>((pkt_counter >> 8) & 0xFF);
  nonce13[2] = static_cast<uint8_t>((pkt_counter >> 16) & 0xFF);
  nonce13[3] = static_cast<uint8_t>((pkt_counter >> 24) & 0xFF);
  nonce13[4] = static_cast<uint8_t>(((pkt_counter >> 32) & 0x7F) | (dir_c2p ? 0x80 : 0x00));
  std::memcpy(nonce13 + 5, iv_ota, 8);
}

// ============================================================================
// Classic BT E0 4-LFSR + Summation Combiner (Bluetooth Core Spec Vol 2 Part H §2.4)
// ============================================================================
struct E0State {
  uint32_t lfsr1 = 0;  // 25 bits
  uint32_t lfsr2 = 0;  // 31 bits
  uint64_t lfsr3 = 0;  // 33 bits
  uint64_t lfsr4 = 0;  // 39 bits
  uint8_t  c_prev = 0; // c_{t-1} (2 bits)
  uint8_t  c_curr = 0; // c_t     (2 bits)

  static inline uint8_t t1(uint8_t c) { return c & 3; }
  static inline uint8_t t2(uint8_t c) {
    // T2(c1, c0) = (c0, c1 ^ c0)
    uint8_t c0 = c & 1;
    uint8_t c1 = (c >> 1) & 1;
    return static_cast<uint8_t>((c0 << 1) | (c1 ^ c0));
  }

  uint8_t clock_bit(uint8_t mode_in1 = 0, uint8_t mode_in2 = 0,
                    uint8_t mode_in3 = 0, uint8_t mode_in4 = 0,
                    bool load_mode = false) {
    // Output bits (x1..x4) taken from taps:
    // LFSR1 bit 23 (0-indexed from LSB = newest), LFSR2 bit 23, LFSR3 bit 31, LFSR4 bit 31
    uint8_t x1 = static_cast<uint8_t>((lfsr1 >> 23) & 1);
    uint8_t x2 = static_cast<uint8_t>((lfsr2 >> 23) & 1);
    uint8_t x3 = static_cast<uint8_t>((lfsr3 >> 31) & 1);
    uint8_t x4 = static_cast<uint8_t>((lfsr4 >> 31) & 1);

    uint8_t y = static_cast<uint8_t>(x1 + x2 + x3 + x4);
    uint8_t z = static_cast<uint8_t>((x1 ^ x2 ^ x3 ^ x4 ^ (c_curr & 1)) & 1);

    uint8_t s_next = static_cast<uint8_t>((y + c_curr) >> 1);  // 2 bits
    uint8_t c_next = static_cast<uint8_t>(s_next ^ t1(c_curr) ^ t2(c_prev));
    c_prev = c_curr;
    c_curr = c_next & 3;

    // Feedback polynomials (Core Spec Vol 2 Part H §2.4.1):
    // f1(t) = t^25 + t^20 + t^12 + t^8 + 1  -> taps 24,19,11,7
    // f2(t) = t^31 + t^24 + t^16 + t^12 + 1 -> taps 30,23,15,11
    // f3(t) = t^33 + t^28 + t^24 + t^4 + 1  -> taps 32,27,23,3
    // f4(t) = t^39 + t^36 + t^28 + t^4 + 1  -> taps 38,35,27,3
    uint8_t fb1 = load_mode ? mode_in1
                            : static_cast<uint8_t>(((lfsr1 >> 24) ^ (lfsr1 >> 19) ^ (lfsr1 >> 11) ^ (lfsr1 >> 7)) & 1);
    uint8_t fb2 = load_mode ? mode_in2
                            : static_cast<uint8_t>(((lfsr2 >> 30) ^ (lfsr2 >> 23) ^ (lfsr2 >> 15) ^ (lfsr2 >> 11)) & 1);
    uint8_t fb3 = load_mode ? mode_in3
                            : static_cast<uint8_t>(((lfsr3 >> 32) ^ (lfsr3 >> 27) ^ (lfsr3 >> 23) ^ (lfsr3 >> 3)) & 1);
    uint8_t fb4 = load_mode ? mode_in4
                            : static_cast<uint8_t>(((lfsr4 >> 38) ^ (lfsr4 >> 35) ^ (lfsr4 >> 27) ^ (lfsr4 >> 3)) & 1);

    lfsr1 = ((lfsr1 << 1) | fb1) & ((1u << 25) - 1u);
    lfsr2 = ((lfsr2 << 1) | fb2) & ((1u << 31) - 1u);
    lfsr3 = ((lfsr3 << 1) | fb3) & ((1ull << 33) - 1ull);
    lfsr4 = ((lfsr4 << 1) | fb4) & ((1ull << 39) - 1ull);
    return z;
  }

  void init(const uint8_t* kc, size_t kc_len, const uint8_t bd_addr[6], uint32_t clk26) {
    // Prepare 16-byte Kc' (zero-padded if shorter)
    uint8_t k[16] = {};
    size_t n = std::min<size_t>(kc_len, 16);
    std::memcpy(k, kc, n);

    // Build 128-bit parallel load vector into the 4 LFSRs (25 + 31 + 33 + 39 = 128 bits):
    // Standard E0 initialization mixes Kc', BD_ADDR (48 bits), CLK26 (26 bits), and 0x0111 constant.
    auto get_bit = [](const uint8_t* buf, int idx) -> uint8_t {
      return static_cast<uint8_t>((buf[idx >> 3] >> (idx & 7)) & 1);
    };
    uint8_t clk_bytes[4] = {
      static_cast<uint8_t>(clk26 & 0xFF),
      static_cast<uint8_t>((clk26 >> 8) & 0xFF),
      static_cast<uint8_t>((clk26 >> 16) & 0xFF),
      static_cast<uint8_t>((clk26 >> 24) & 0x03)
    };

    lfsr1 = 0; lfsr2 = 0; lfsr3 = 0; lfsr4 = 0;
    c_prev = 0; c_curr = 0;

    // 39-cycle parallel shift-in of Kc', BD_ADDR, and CLK26 across the 4 registers
    for (int t = 0; t < 39; ++t) {
      uint8_t in1 = (t < 25) ? (get_bit(k, t) ^ get_bit(bd_addr, t % 48)) : 0;
      uint8_t in2 = (t < 31) ? (get_bit(k, 25 + t) ^ get_bit(bd_addr, (t + 25) % 48)) : 0;
      uint8_t in3 = (t < 33) ? (get_bit(k, 56 + t) ^ get_bit(clk_bytes, t % 26)) : 0;
      uint8_t in4 = get_bit(k, 89 + t) ^ get_bit(clk_bytes, (t + 7) % 26);
      clock_bit(in1, in2, in3, in4, true);
    }

    // Pre-clock 200 times; capture last 128 bits as re-initialization state
    uint8_t reinit[128] = {};
    for (int t = 0; t < 200; ++t) {
      uint8_t z = clock_bit();
      if (t >= 72) reinit[t - 72] = z;
    }

    // Reload the 4 LFSRs from the 128 captured bits (keeping combiner state c_curr, c_prev)
    lfsr1 = 0; lfsr2 = 0; lfsr3 = 0; lfsr4 = 0;
    int pos = 0;
    for (int i = 0; i < 25; ++i) lfsr1 |= (uint32_t(reinit[pos++]) << i);
    for (int i = 0; i < 31; ++i) lfsr2 |= (uint32_t(reinit[pos++]) << i);
    for (int i = 0; i < 33; ++i) lfsr3 |= (uint64_t(reinit[pos++]) << i);
    for (int i = 0; i < 39; ++i) lfsr4 |= (uint64_t(reinit[pos++]) << i);
  }
};

}  // namespace

void aes128_encrypt_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
  uint8_t rk[176];
  aes128_key_expand(key, rk);

  uint8_t s[16];
  for (int i = 0; i < 16; ++i) s[i] = in[i] ^ rk[i];

  for (int round = 1; round <= 10; ++round) {
    // SubBytes
    for (int i = 0; i < 16; ++i) s[i] = kAesSbox[s[i]];

    // ShiftRows (column-major state layout: s[col*4 + row])
    uint8_t t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
    std::swap(s[2], s[10]); std::swap(s[6], s[14]);
    t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

    // MixColumns (rounds 1..9)
    if (round < 10) {
      for (int c = 0; c < 4; ++c) {
        uint8_t a0 = s[c * 4 + 0];
        uint8_t a1 = s[c * 4 + 1];
        uint8_t a2 = s[c * 4 + 2];
        uint8_t a3 = s[c * 4 + 3];
        uint8_t xr = a0 ^ a1 ^ a2 ^ a3;
        s[c * 4 + 0] ^= xr ^ xtime(a0 ^ a1);
        s[c * 4 + 1] ^= xr ^ xtime(a1 ^ a2);
        s[c * 4 + 2] ^= xr ^ xtime(a2 ^ a3);
        s[c * 4 + 3] ^= xr ^ xtime(a3 ^ a0);
      }
    }

    // AddRoundKey
    const uint8_t* rkp = rk + round * 16;
    for (int i = 0; i < 16; ++i) s[i] ^= rkp[i];
  }
  std::memcpy(out, s, 16);
}

std::array<uint8_t, 16> ble_derive_sk(const uint8_t ltk_be[16], const uint8_t skd_ota[16]) {
  uint8_t skd_be[16];
  for (int i = 0; i < 16; ++i) skd_be[i] = skd_ota[15 - i];
  std::array<uint8_t, 16> sk_be{};
  aes128_encrypt_block(ltk_be, skd_be, sk_be.data());
  return sk_be;
}

bool ble_ccm_encrypt(const uint8_t sk_be[16], const uint8_t iv_ota[8],
                     uint64_t pkt_counter, bool dir_c2p, uint8_t hdr0,
                     const uint8_t* plaintext, size_t len,
                     std::vector<uint8_t>& ciphertext_plus_mic_out) {
  uint8_t nonce[13];
  build_ble_nonce(iv_ota, pkt_counter, dir_c2p, nonce);
  uint8_t aad = hdr0 & 0xE3;

  uint8_t mac[16];
  ccm_compute_cbc_mac(sk_be, nonce, aad, plaintext, len, mac);

  ciphertext_plus_mic_out.resize(len + 4);
  uint8_t s0[16];
  ccm_ctr_crypt(sk_be, nonce, plaintext, len, ciphertext_plus_mic_out.data(), s0);
  for (int i = 0; i < 4; ++i) {
    ciphertext_plus_mic_out[len + i] = mac[i] ^ s0[i];
  }
  return true;
}

bool ble_ccm_decrypt(const uint8_t sk_be[16], const uint8_t iv_ota[8],
                     uint64_t pkt_counter, bool dir_c2p, uint8_t hdr0,
                     const uint8_t* ciphertext_plus_mic, size_t len,
                     std::vector<uint8_t>& plaintext_out) {
  if (len < 5) return false;  // need at least 1 byte payload + 4-byte MIC
  size_t pt_len = len - 4;
  uint8_t nonce[13];
  build_ble_nonce(iv_ota, pkt_counter, dir_c2p, nonce);
  uint8_t aad = hdr0 & 0xE3;

  std::vector<uint8_t> pt(pt_len);
  uint8_t s0[16];
  ccm_ctr_crypt(sk_be, nonce, ciphertext_plus_mic, pt_len, pt.data(), s0);

  uint8_t mac[16];
  ccm_compute_cbc_mac(sk_be, nonce, aad, pt.data(), pt_len, mac);

  uint8_t diff = 0;
  for (int i = 0; i < 4; ++i) {
    uint8_t expected = mac[i] ^ s0[i];
    diff |= (expected ^ ciphertext_plus_mic[pt_len + i]);
  }
  if (diff != 0) return false;
  plaintext_out = std::move(pt);
  return true;
}

void bredr_e0_keystream(const uint8_t* kc_prime, size_t kc_len,
                        const uint8_t bd_addr[6], uint32_t clk26,
                        uint8_t* out_ks, size_t nbytes) {
  E0State st;
  st.init(kc_prime, kc_len, bd_addr, clk26);
  for (size_t i = 0; i < nbytes; ++i) {
    uint8_t b = 0;
    for (int bit = 0; bit < 8; ++bit) {
      b |= static_cast<uint8_t>(st.clock_bit() << bit);
    }
    out_ks[i] = b;
  }
}

void bredr_e0_crypt(const uint8_t* kc_prime, size_t kc_len,
                    const uint8_t bd_addr[6], uint32_t clk26,
                    const uint8_t* in, size_t nbytes,
                    std::vector<uint8_t>& out) {
  out.resize(nbytes);
  if (nbytes == 0) return;
  std::vector<uint8_t> ks(nbytes);
  bredr_e0_keystream(kc_prime, kc_len, bd_addr, clk26, ks.data(), nbytes);
  for (size_t i = 0; i < nbytes; ++i) out[i] = in[i] ^ ks[i];
}

bool bredr_ccm_decrypt(const uint8_t key_be[16], const uint8_t nonce13[13],
                       uint8_t aad, const uint8_t* cipher_plus_mic, size_t len,
                       std::vector<uint8_t>& plaintext_out) {
  if (len < 5) return false;
  size_t pt_len = len - 4;
  std::vector<uint8_t> pt(pt_len);
  uint8_t s0[16];
  ccm_ctr_crypt(key_be, nonce13, cipher_plus_mic, pt_len, pt.data(), s0);

  uint8_t mac[16];
  ccm_compute_cbc_mac(key_be, nonce13, aad, pt.data(), pt_len, mac);

  uint8_t diff = 0;
  for (int i = 0; i < 4; ++i) {
    diff |= ((mac[i] ^ s0[i]) ^ cipher_plus_mic[pt_len + i]);
  }
  if (diff != 0) return false;
  plaintext_out = std::move(pt);
  return true;
}

bool hex_to_bytes(const std::string& hex, std::vector<uint8_t>& out) {
  out.clear();
  std::string clean;
  clean.reserve(hex.size());
  size_t i = 0;
  while (i < hex.size() && std::isspace(static_cast<unsigned char>(hex[i]))) ++i;
  if (i + 1 < hex.size() && hex[i] == '0' && (hex[i + 1] == 'x' || hex[i + 1] == 'X')) i += 2;
  for (; i < hex.size(); ++i) {
    unsigned char c = static_cast<unsigned char>(hex[i]);
    if (std::isspace(c) || c == ':' || c == '-' || c == '_') continue;
    if (!std::isxdigit(c)) return false;
    clean.push_back(static_cast<char>(c));
  }
  if (clean.empty() || (clean.size() % 2) != 0) return false;
  out.reserve(clean.size() / 2);
  auto hv = [](char c) -> uint8_t {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(10 + c - 'a');
    return static_cast<uint8_t>(10 + c - 'A');
  };
  for (size_t j = 0; j < clean.size(); j += 2) {
    out.push_back(static_cast<uint8_t>((hv(clean[j]) << 4) | hv(clean[j + 1])));
  }
  return true;
}

std::string bytes_to_hex(const uint8_t* data, size_t len, bool uppercase) {
  static const char* kHexU = "0123456789ABCDEF";
  static const char* kHexL = "0123456789abcdef";
  const char* lut = uppercase ? kHexU : kHexL;
  std::string s;
  s.reserve(len * 2);
  for (size_t i = 0; i < len; ++i) {
    s.push_back(lut[(data[i] >> 4) & 0xF]);
    s.push_back(lut[data[i] & 0xF]);
  }
  return s;
}

std::string bytes_to_hex(const std::vector<uint8_t>& data, bool uppercase) {
  return bytes_to_hex(data.data(), data.size(), uppercase);
}

std::string normalize_target_str(const std::string& s) {
  std::string out;
  for (char c : s) {
    if (!std::isspace(static_cast<unsigned char>(c))) {
      out.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    }
  }
  if (out.size() >= 2 && out[0] == '0' && out[1] == 'X') out[1] = 'x';
  return out;
}

}  // namespace rta
