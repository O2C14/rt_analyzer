#include "proto/bt_crc_whiten.h"
#include <algorithm>
#include <cstdio>
#include <unordered_map>

namespace rta {

namespace {

struct Tables {
  std::array<uint8_t, 256> bitrev8{};
  std::array<std::array<uint8_t, 2160>, 40> ble_whiten{};
  std::array<std::array<uint8_t, 1280>, 64> bt_whiten{};
  std::unordered_map<uint64_t, std::vector<int>> bch_err1;
  std::array<int8_t, 32> hamming_syn{};

  Tables() {
    for (int i = 0; i < 256; ++i) {
      uint8_t r = 0;
      for (int b = 0; b < 8; ++b) {
        if (i & (1 << b)) r |= uint8_t(1u << (7 - b));
      }
      bitrev8[size_t(i)] = r;
    }

    // BLE whitening tables (Core Spec Vol 6B §3.2)
    for (int ch = 0; ch < 40; ++ch) {
      uint8_t lfsr[7];
      lfsr[0] = 1;
      for (int i = 0; i < 6; ++i) lfsr[1 + i] = uint8_t((ch >> (5 - i)) & 1);
      for (int k = 0; k < 2160; ++k) {
        uint8_t fb = lfsr[6];
        ble_whiten[size_t(ch)][size_t(k)] = fb;
        uint8_t n4 = lfsr[3] ^ fb;
        lfsr[6] = lfsr[5];
        lfsr[5] = lfsr[4];
        lfsr[4] = n4;
        lfsr[3] = lfsr[2];
        lfsr[2] = lfsr[1];
        lfsr[1] = lfsr[0];
        lfsr[0] = fb;
      }
    }

    // Classic BT whitening tables (Core Spec Vol 2B §7.2)
    for (int clk6 = 0; clk6 < 64; ++clk6) {
      uint8_t lfsr = uint8_t(0x40 | (clk6 & 0x3F));
      for (int by = 0; by < 1280; ++by) {
        uint8_t acc = 0;
        for (int b = 0; b < 8; ++b) {
          uint8_t w = (lfsr >> 6) & 1u;
          acc |= uint8_t(w << b);
          lfsr = uint8_t(((lfsr << 1) & 0x7Fu) | w);
          if (w) lfsr ^= 0x10u;
        }
        bt_whiten[size_t(clk6)][size_t(by)] = acc;
      }
    }

    // BCH(64,30) 1-bit error syndrome table
    for (int pos = 0; pos < 64; ++pos) {
      uint64_t r = 1ULL << pos;
      for (int i = 63; i >= 34; --i) {
        if ((r >> i) & 1ULL) r ^= kBtBchPoly << (i - 34);
      }
      bch_err1[r & ((1ULL << 34) - 1ULL)].push_back(pos);
    }

    // Hamming(15,10) syndrome table
    hamming_syn.fill(-1);
    auto parity = [](uint16_t d10) -> uint8_t {
      uint8_t lfsr = 0;
      for (int i = 0; i < 10; ++i) {
        uint8_t fb = uint8_t(((lfsr >> 4) ^ ((d10 >> i) & 1u)) & 1u);
        lfsr = uint8_t((lfsr << 1) & 0x1Fu);
        if (fb) lfsr ^= 0x15u;
      }
      uint8_t rev = 0;
      for (int b = 0; b < 5; ++b) if (lfsr & (1u << b)) rev |= uint8_t(1u << (4 - b));
      return rev;
    };
    for (int bit = 0; bit < 15; ++bit) {
      uint16_t cw = uint16_t(1u << bit);
      uint8_t syn = uint8_t(parity(cw & 0x3FFu) ^ ((cw >> 10) & 0x1Fu));
      hamming_syn[syn] = int8_t(bit);
    }
  }
};

const Tables& T() {
  static const Tables t;
  return t;
}

uint8_t hamming15_10_parity(uint16_t d10) {
  uint8_t lfsr = 0;
  for (int i = 0; i < 10; ++i) {
    uint8_t fb = uint8_t(((lfsr >> 4) ^ ((d10 >> i) & 1u)) & 1u);
    lfsr = uint8_t((lfsr << 1) & 0x1Fu);
    if (fb) lfsr ^= 0x15u;
  }
  uint8_t rev = 0;
  for (int b = 0; b < 5; ++b) if (lfsr & (1u << b)) rev |= uint8_t(1u << (4 - b));
  return rev;
}

}  // namespace

const uint8_t* ble_whiten_bits(int ble_ch) {
  if (ble_ch < 0 || ble_ch >= 40) ble_ch = 0;
  return T().ble_whiten[size_t(ble_ch)].data();
}

std::vector<uint8_t> pack_lsb_bytes(const uint8_t* bits, size_t nbits) {
  size_t n = nbits / 8;
  std::vector<uint8_t> out(n, 0);
  for (size_t i = 0; i < n; ++i) {
    uint8_t b = 0;
    const uint8_t* p = bits + i * 8;
    for (int k = 0; k < 8; ++k) b |= uint8_t((p[k] & 1u) << k);
    out[i] = b;
  }
  return out;
}

void ble_dewhiten_to_bytes(const uint8_t* bits, size_t nbits, int ble_ch, std::vector<uint8_t>& out) {
  const uint8_t* w = ble_whiten_bits(ble_ch);
  size_t n = std::min(nbits, size_t(2160)) / 8;
  out.resize(n);
  for (size_t i = 0; i < n; ++i) {
    uint8_t b = 0;
    const uint8_t* bp = bits + i * 8;
    const uint8_t* wp = w + i * 8;
    for (int k = 0; k < 8; ++k) b |= uint8_t(((bp[k] ^ wp[k]) & 1u) << k);
    out[i] = b;
  }
}

std::array<uint8_t, 3> ble_crc24_bytes(const uint8_t* pdu, size_t pdu_len, uint32_t crc_init) {
  uint32_t crc = crc_init & 0xFFFFFFu;
  for (size_t i = 0; i < pdu_len; ++i) {
    uint8_t by = pdu[i];
    for (int b = 0; b < 8; ++b) {
      uint32_t fb = ((crc >> 23) ^ ((by >> b) & 1u)) & 1u;
      crc = (crc << 1) & 0xFFFFFFu;
      if (fb) crc ^= 0x00065Bu;
    }
  }
  const auto& rev = T().bitrev8;
  return {rev[(crc >> 16) & 0xFFu], rev[(crc >> 8) & 0xFFu], rev[crc & 0xFFu]};
}

bool ble_crc24_check(const uint8_t* pdu_with_crc, size_t total_len, uint32_t crc_init) {
  if (total_len < 5) return false;
  auto calc = ble_crc24_bytes(pdu_with_crc, total_len - 3, crc_init);
  return calc[0] == pdu_with_crc[total_len - 3] &&
         calc[1] == pdu_with_crc[total_len - 2] &&
         calc[2] == pdu_with_crc[total_len - 1];
}

uint32_t ble_crc24_reverse_init(const uint8_t* pdu_with_crc, size_t total_len) {
  if (total_len < 5) return 0;
  const auto& rev = T().bitrev8;
  uint32_t crc = (uint32_t(rev[pdu_with_crc[total_len - 3]]) << 16) |
                 (uint32_t(rev[pdu_with_crc[total_len - 2]]) << 8) |
                 uint32_t(rev[pdu_with_crc[total_len - 1]]);
  for (size_t i = total_len - 3; i-- > 0;) {
    uint8_t by = pdu_with_crc[i];
    for (int b = 7; b >= 0; --b) {
      uint32_t d = (by >> b) & 1u;
      uint32_t fb = crc & 1u;
      if (fb) crc ^= 0x00065Bu;
      uint32_t old_b23 = fb ^ d;
      crc = (crc >> 1) | (old_b23 << 23);
    }
  }
  return crc & 0xFFFFFFu;
}

bool ble_aa_is_valid_data(uint32_t aa) {
  if (aa == 0x8E89BED6u || aa == 0u || aa == 0xFFFFFFFFu) return false;
  // Hamming distance from ADV AA must be >= 2
  if (__builtin_popcount(aa ^ 0x8E89BED6u) < 2) return false;
  // All four octets cannot be equal
  uint8_t b0 = aa & 0xFFu, b1 = (aa >> 8) & 0xFFu, b2 = (aa >> 16) & 0xFFu, b3 = (aa >> 24) & 0xFFu;
  if (b0 == b1 && b1 == b2 && b2 == b3) return false;
  // No more than 6 consecutive 0s or 1s; <= 24 transitions total; >= 2 transitions in MSB 6 bits
  int run = 1, trans = 0, top6_trans = 0;
  for (int i = 1; i < 32; ++i) {
    int cur = (aa >> i) & 1u;
    int prv = (aa >> (i - 1)) & 1u;
    if (cur == prv) {
      if (++run > 6) return false;
    } else {
      run = 1;
      ++trans;
      if (i >= 27) ++top6_trans;
    }
  }
  return trans <= 24 && top6_trans >= 2;
}

// ---------------------------------------------------------------------------
// Classic BCH(64,30)
// ---------------------------------------------------------------------------
uint64_t bt_lap_to_sync_word(uint32_t lap) {
  lap &= 0xFFFFFFu;
  uint64_t barker = ((lap >> 23) & 1u) ? 0x13ULL : 0x2CULL;
  uint64_t p = (barker << 24) | uint64_t(lap);
  uint64_t p_tilde = p ^ (kBtPn64 >> 34);
  uint64_t reg = p_tilde << 34;
  for (int i = 63; i >= 34; --i) {
    if ((reg >> i) & 1ULL) reg ^= kBtBchPoly << (i - 34);
  }
  return ((p_tilde << 34) | reg) ^ kBtPn64;
}

uint64_t bt_bch_syndrome64(uint64_t sw64) {
  uint64_t reg = sw64 ^ kBtPn64;
  for (int i = 63; i >= 34; --i) {
    if ((reg >> i) & 1ULL) reg ^= kBtBchPoly << (i - 34);
  }
  return reg & ((1ULL << 34) - 1ULL);
}

bool bt_validate_sync_word(uint64_t sw64, bool allow_1bit, uint32_t& lap_out,
                           uint64_t& corrected_sw, uint8_t& err_bits) {
  uint64_t syn = bt_bch_syndrome64(sw64);
  auto check_cand = [&](uint64_t csw, uint8_t errs) -> bool {
    uint32_t top30 = uint32_t((csw >> 34) & 0x3FFFFFFFULL);
    uint32_t lap = top30 & 0xFFFFFFu;
    uint32_t barker = (top30 >> 24) & 0x3Fu;
    uint32_t exp_barker = ((lap >> 23) & 1u) ? 0x13u : 0x2Cu;
    if (barker == exp_barker) {
      lap_out = lap;
      corrected_sw = csw;
      err_bits = errs;
      return true;
    }
    return false;
  };
  if (syn == 0) return check_cand(sw64, 0);
  if (allow_1bit) {
    auto it = T().bch_err1.find(syn);
    if (it != T().bch_err1.end()) {
      for (int pos : it->second) {
        if (check_cand(sw64 ^ (1ULL << pos), 1)) return true;
      }
    }
  }
  return false;
}

std::vector<BchHit> bt_blind_find_laps(const uint8_t* bits, size_t nbits, bool allow_1bit) {
  std::vector<BchHit> hits;
  if (nbits < 64) return hits;
  const int max_d = allow_1bit ? 1 : 0;
  uint64_t sr = 0;
  for (int i = 0; i < 63; ++i) sr |= uint64_t(bits[i] & 1u) << i;

  for (size_t i = 63; i < nbits; ++i) {
    if (i == 63) sr |= uint64_t(bits[i] & 1u) << 63;
    else         sr = (sr >> 1) | (uint64_t(bits[i] & 1u) << 63);
    uint32_t top6 = uint32_t((sr >> 58) & 0x3Fu);
    if (__builtin_popcount(top6 ^ 0x2Cu) <= max_d || __builtin_popcount(top6 ^ 0x13u) <= max_d) {
      uint32_t lap = 0;
      uint64_t csw = 0;
      uint8_t errs = 0;
      if (bt_validate_sync_word(sr, allow_1bit, lap, csw, errs)) {
        hits.push_back({i - 63, i, lap, csw, errs});
      }
    }
  }
  return hits;
}

// ---------------------------------------------------------------------------
// Classic Whitening, HEC, CRC-16, FEC 2/3, FHS, Hop Kernel
// ---------------------------------------------------------------------------
uint32_t bt_dewhiten_hdr18(uint32_t hdr18_raw, int clk6) {
  const auto& tbl = T().bt_whiten[size_t(clk6 & 0x3F)];
  uint32_t w18 = uint32_t(tbl[0]) | (uint32_t(tbl[1]) << 8) | (uint32_t(tbl[2] & 0x03u) << 16);
  return (hdr18_raw ^ w18) & 0x3FFFFu;
}

std::vector<uint8_t> bt_dewhiten_payload(const uint8_t* raw, size_t n, int clk6, int bit_offset) {
  std::vector<uint8_t> out(n);
  if (n == 0) return out;
  const auto& tbl = T().bt_whiten[size_t(clk6 & 0x3F)];
  size_t byte_off = size_t(bit_offset >> 3);
  int bit_sh = bit_offset & 7;
  size_t max_t = tbl.size() - 2;
  if (bit_sh == 0) {
    for (size_t i = 0; i < n; ++i) {
      size_t ti = std::min(byte_off + i, max_t);
      out[i] = raw[i] ^ tbl[ti];
    }
  } else {
    int rsh = 8 - bit_sh;
    for (size_t i = 0; i < n; ++i) {
      size_t ti = std::min(byte_off + i, max_t);
      uint8_t w = uint8_t(((tbl[ti] >> bit_sh) | (tbl[ti + 1] << rsh)) & 0xFFu);
      out[i] = raw[i] ^ w;
    }
  }
  return out;
}

uint8_t bt_compute_hec(uint16_t hdr10, uint8_t uap) {
  uint8_t lfsr = uap;
  for (int i = 0; i < 10; ++i) {
    uint8_t d = uint8_t((hdr10 >> i) & 1u);
    uint8_t fb = uint8_t(((lfsr >> 7) & 1u) ^ d);
    lfsr = uint8_t(lfsr << 1);
    if (fb) lfsr ^= 0xA7u;
  }
  return T().bitrev8[lfsr];
}

uint8_t bt_reverse_uap_from_hec(uint16_t hdr10, uint8_t hec8_ota) {
  uint8_t lfsr = T().bitrev8[hec8_ota];
  for (int i = 9; i >= 0; --i) {
    uint8_t d = uint8_t((hdr10 >> i) & 1u);
    uint8_t fb = lfsr & 1u;
    if (fb) lfsr ^= 0xA7u;
    uint8_t old_b7 = fb ^ d;
    lfsr = uint8_t((lfsr >> 1) | (old_b7 << 7));
  }
  return lfsr;
}

std::array<uint8_t, 2> bt_compute_crc16(const uint8_t* data, size_t len, uint8_t uap) {
  uint16_t crc = uap;
  for (size_t i = 0; i < len; ++i) {
    uint8_t by = data[i];
    for (int b = 0; b < 8; ++b) {
      uint16_t fb = ((crc >> 15) ^ ((by >> b) & 1u)) & 1u;
      crc = uint16_t(crc << 1);
      if (fb) crc ^= 0x1021u;
    }
  }
  const auto& rev = T().bitrev8;
  return {rev[(crc >> 8) & 0xFFu], rev[crc & 0xFFu]};
}

std::optional<uint8_t> bt_reverse_uap_from_crc16(const uint8_t* data_with_crc, size_t len) {
  if (len < 3) return std::nullopt;
  const auto& rev = T().bitrev8;
  uint16_t crc = uint16_t((uint16_t(rev[data_with_crc[len - 2]]) << 8) | rev[data_with_crc[len - 1]]);
  for (size_t i = len - 2; i-- > 0;) {
    uint8_t by = data_with_crc[i];
    for (int b = 7; b >= 0; --b) {
      uint16_t d = (by >> b) & 1u;
      uint16_t fb = crc & 1u;
      if (fb) crc ^= 0x1021u;
      uint16_t old_b15 = fb ^ d;
      crc = uint16_t((crc >> 1) | (old_b15 << 15));
    }
  }
  if ((crc >> 8) != 0) return std::nullopt;
  return uint8_t(crc & 0xFFu);
}

std::vector<uint8_t> bt_encode_fec23(const uint8_t* data, size_t len) {
  std::vector<uint8_t> in_bits;
  in_bits.reserve(len * 8 + 10);
  for (size_t i = 0; i < len; ++i)
    for (int b = 0; b < 8; ++b) in_bits.push_back((data[i] >> b) & 1u);
  while (in_bits.size() % 10 != 0) in_bits.push_back(0);
  std::vector<uint8_t> out_bits;
  out_bits.reserve((in_bits.size() / 10) * 15);
  for (size_t pos = 0; pos < in_bits.size(); pos += 10) {
    uint16_t d10 = 0;
    for (int k = 0; k < 10; ++k) d10 |= uint16_t(in_bits[pos + k] << k);
    uint16_t cw = uint16_t(d10 | (uint16_t(hamming15_10_parity(d10)) << 10));
    for (int k = 0; k < 15; ++k) out_bits.push_back((cw >> k) & 1u);
  }
  std::vector<uint8_t> out((out_bits.size() + 7) / 8, 0);
  for (size_t i = 0; i < out_bits.size(); ++i)
    if (out_bits[i]) out[i >> 3] |= uint8_t(1u << (i & 7));
  return out;
}

std::vector<uint8_t> bt_decode_fec23(const uint8_t* raw, size_t len, int& corrected_out, size_t max_out_bytes) {
  corrected_out = 0;
  size_t n_blocks = (len * 8) / 15;
  std::vector<uint8_t> out_bits;
  out_bits.reserve(std::min(n_blocks * 10, max_out_bytes * 8));
  const auto& hsyn = T().hamming_syn;
  for (size_t blk = 0; blk < n_blocks && out_bits.size() < max_out_bytes * 8; ++blk) {
    size_t base = blk * 15;
    uint16_t cw = 0;
    for (int k = 0; k < 15; ++k) {
      size_t idx = base + size_t(k);
      uint8_t bit = (raw[idx >> 3] >> (idx & 7)) & 1u;
      cw |= uint16_t(bit << k);
    }
    uint16_t d10 = cw & 0x3FFu;
    uint8_t p5 = uint8_t((cw >> 10) & 0x1Fu);
    uint8_t syn = uint8_t(hamming15_10_parity(d10) ^ p5);
    int8_t flip = hsyn[syn];
    if (flip >= 0) {
      cw ^= uint16_t(1u << flip);
      d10 = cw & 0x3FFu;
      ++corrected_out;
    }
    for (int k = 0; k < 10; ++k) out_bits.push_back((d10 >> k) & 1u);
  }
  return pack_lsb_bytes(out_bits.data(), out_bits.size());
}

BrTypeInfo bt_get_type_info(uint8_t ptype) {
  static constexpr BrTypeInfo kTbl[16] = {
    {"NULL", "NULL",  false, false, false},
    {"POLL", "POLL",  false, false, false},
    {"FHS",  "FHS",   true,  false, true},
    {"DM1",  "DM1",   true,  false, true},
    {"DH1",  "2-DH1", false, false, true},
    {"HV1",  "HV1",   false, false, false},
    {"HV2",  "2-EV3", false, false, false},
    {"HV3",  "3-EV3", false, false, false},
    {"DV",   "3-DH1", false, false, true},
    {"AUX1", "AUX1",  false, false, true},
    {"DM3",  "2-DH3", true,  true,  true},
    {"DH3",  "3-DH3", false, true,  true},
    {"EV4",  "2-EV5", true,  false, false},
    {"EV5",  "3-EV5", false, false, false},
    {"DM5",  "2-DH5", true,  true,  true},
    {"DH5",  "3-DH5", false, true,  true},
  };
  return kTbl[ptype & 0x0Fu];
}

std::optional<FhsInfo> bt_parse_fhs(const uint8_t* pay18, size_t len) {
  if (len < 18) return std::nullopt;
  auto get_bits = [&](int bit_pos, int count) -> uint32_t {
    uint32_t v = 0;
    for (int i = 0; i < count; ++i) {
      int p = bit_pos + i;
      uint8_t b = (pay18[p >> 3] >> (p & 7)) & 1u;
      v |= uint32_t(b) << i;
    }
    return v;
  };
  FhsInfo f;
  f.lap     = get_bits(34, 24);
  f.uap     = uint8_t(get_bits(64, 8));
  f.nap     = uint16_t(get_bits(72, 16));
  f.cod     = get_bits(88, 24);
  f.lt_addr = uint8_t(get_bits(112, 3));
  f.clk27   = get_bits(115, 26) << 1;
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
                (f.nap >> 8) & 0xFF, f.nap & 0xFF, f.uap,
                (f.lap >> 16) & 0xFF, (f.lap >> 8) & 0xFF, f.lap & 0xFF);
  f.bd_addr = buf;
  return f;
}

int bt_hop_channel(uint32_t clk27, uint8_t uap, uint32_t lap, const std::vector<int>* afh_channels) {
  static constexpr int kBf[14][2] = {
    {0,1},{2,3},{1,2},{3,4},{0,4},{1,3},{0,2},{3,4},{1,4},{0,3},{2,4},{1,3},{0,3},{1,2}
  };
  uint32_t addr28 = (uint32_t(uap & 0x0Fu) << 24) | (lap & 0xFFFFFFu);
  uint32_t x  = (clk27 >> 1) & 0x1Fu;
  uint32_t y1 = clk27 & 1u;
  uint32_t y2 = y1 << 5;
  uint32_t a  = ((addr28 >> 23) & 0x1Fu) ^ ((clk27 >> 20) & 0x1Fu);
  uint32_t b  = (addr28 >> 19) & 0x0Fu;
  uint32_t c  = ((((addr28 >> 8) & 1u) << 4) | (((addr28 >> 6) & 1u) << 3) |
                 (((addr28 >> 4) & 1u) << 2) | (((addr28 >> 2) & 1u) << 1) | (addr28 & 1u))
                ^ ((clk27 >> 15) & 0x1Fu);
  uint32_t d  = ((addr28 >> 10) & 0x1FFu) ^ ((clk27 >> 6) & 0x1FFu);
  uint32_t e  = (((addr28 >> 13) & 1u) << 6) | (((addr28 >> 11) & 1u) << 5) |
                (((addr28 >> 9)  & 1u) << 4) | (((addr28 >> 7)  & 1u) << 3) |
                (((addr28 >> 5)  & 1u) << 2) | (((addr28 >> 3)  & 1u) << 1) | ((addr28 >> 1) & 1u);
  uint32_t f  = (16u * ((clk27 >> 6) & 0x1FFFFFu)) % 79u;

  uint32_t z = ((x + a) & 0x1Fu) ^ b;
  uint32_t p = ((c ^ (y1 ? 0x1Fu : 0u)) << 9) | (d & 0x1FFu);
  uint32_t v = z;
  for (int idx = 0; idx < 14; ++idx) {
    if ((p >> idx) & 1u) {
      int ba = kBf[idx][0], bb = kBf[idx][1];
      if (((v >> ba) & 1u) != ((v >> bb) & 1u)) v ^= (1u << ba) | (1u << bb);
    }
  }
  int basic_idx = int((v + e + f + y2) % 79u);
  int basic_ch = (basic_idx < 40) ? (basic_idx * 2) : ((basic_idx - 40) * 2 + 1);
  if (afh_channels && !afh_channels->empty() && afh_channels->size() < 79) {
    if (std::find(afh_channels->begin(), afh_channels->end(), basic_ch) != afh_channels->end())
      return basic_ch;
    uint32_t n = uint32_t(afh_channels->size());
    uint32_t fp = (16u * ((clk27 >> 6) & 0x1FFFFFu)) % n;
    return (*afh_channels)[(v + e + fp + y2) % n];
  }
  return basic_ch;
}

}  // namespace rta
