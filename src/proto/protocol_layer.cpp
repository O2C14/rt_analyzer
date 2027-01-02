#include "proto/proto.h"
#include "proto/bt_crc_whiten.h"
#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <unordered_map>

namespace rta {

namespace {

std::string fmt_mac_le(const uint8_t* p) {
  char buf[24];
  std::snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
                p[5], p[4], p[3], p[2], p[1], p[0]);
  return buf;
}

const char* ble_adv_type_name(uint8_t t) {
  switch (t & 0x0F) {
    case 0: return "ADV_IND";
    case 1: return "ADV_DIRECT_IND";
    case 2: return "ADV_NONCONN_IND";
    case 3: return "SCAN_REQ";
    case 4: return "SCAN_RSP";
    case 5: return "CONNECT_IND";
    case 6: return "ADV_SCAN_IND";
    case 7: return "ADV_EXT_IND";
    case 8: return "AUX_CONNECT_RSP";
    default: return "ADV_UNK";
  }
}

std::string extract_ad_name(const uint8_t* data, size_t len) {
  size_t pos = 0;
  while (pos + 2 <= len) {
    uint8_t alen = data[pos];
    if (alen == 0 || pos + 1 + alen > len) break;
    uint8_t atype = data[pos + 1];
    if (atype == 0x08 || atype == 0x09) {
      std::string s;
      for (size_t k = 0; k + 1 < alen; ++k) {
        char c = char(data[pos + 2 + k]);
        if (c >= 32 && c < 127) s.push_back(c);
      }
      if (!s.empty()) return s;
    }
    pos += 1 + alen;
  }
  return {};
}

}  // namespace

// Build Wireshark DLT 256 (LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR) frame
std::vector<uint8_t> build_dlt256(int rf_ch, float rssi_dbm, Phy phy, uint32_t aa,
                                  uint8_t aa_errs, const std::vector<uint8_t>& pdu_with_crc,
                                  bool crc_checked, bool crc_ok,
                                  bool decrypted, bool mic_ok) {
  std::vector<uint8_t> fr;
  fr.reserve(10 + 4 + pdu_with_crc.size());
  uint8_t ch_idx = (rf_ch >= 0 && rf_ch <= 78) ? uint8_t(rf_ch / 2) : 0;
  int8_t sig_pwr = int8_t(std::max(-127, std::min(20, int(std::lround(rssi_dbm)))));
  int8_t noise_pwr = -95;
  uint16_t flags = 0x0001u | 0x0002u;  // dewhitened | signal_power valid
  if (decrypted) {
    flags |= 0x0008u;                  // btle_rf.flags.decrypted
    if (mic_ok) flags |= 0x1000u | 0x2000u;  // mic_checked | mic_valid
  }
  if (crc_checked) {
    flags |= 0x0400u;
    if (crc_ok) flags |= 0x0800u;
  }
  if (phy == Phy::LE2M) flags |= uint16_t(1u << 14);
  else if (phy == Phy::LECodedS2 || phy == Phy::LECodedS8) flags |= uint16_t(2u << 14);

  fr.push_back(ch_idx);
  fr.push_back(uint8_t(sig_pwr));
  fr.push_back(uint8_t(noise_pwr));
  fr.push_back(aa_errs);
  for (int i = 0; i < 4; ++i) fr.push_back(uint8_t((aa >> (8 * i)) & 0xFFu));
  fr.push_back(uint8_t(flags & 0xFFu));
  fr.push_back(uint8_t((flags >> 8) & 0xFFu));
  for (int i = 0; i < 4; ++i) fr.push_back(uint8_t((aa >> (8 * i)) & 0xFFu));
  fr.insert(fr.end(), pdu_with_crc.begin(), pdu_with_crc.end());
  return fr;
}

// Build Wireshark DLT 255 (LINKTYPE_BLUETOOTH_BREDR_BB) frame
std::vector<uint8_t> build_dlt255(int rf_ch, float rssi_dbm, Phy phy, uint32_t lap,
                                  int uap, uint32_t hdr18, bool has_hdr, bool hec_ok,
                                  bool crc_checked, bool crc_ok, bool is_acl,
                                  int fec_corrected, const std::vector<uint8_t>& bb_pay,
                                  bool payload_plaintext, bool mic_ok) {
  std::vector<uint8_t> fr;
  fr.reserve(22 + bb_pay.size());
  auto put16 = [&](uint16_t x) { fr.push_back(uint8_t(x & 0xFF)); fr.push_back(uint8_t(x >> 8)); };
  auto put32 = [&](uint32_t x) {
    fr.push_back(uint8_t(x & 0xFF)); fr.push_back(uint8_t((x >> 8) & 0xFF));
    fr.push_back(uint8_t((x >> 16) & 0xFF)); fr.push_back(uint8_t((x >> 24) & 0xFF));
  };

  uint8_t ch = (rf_ch >= 0 && rf_ch <= 78) ? uint8_t(rf_ch) : 0;
  int8_t sig_pwr = int8_t(std::max(-127, std::min(20, int(std::lround(rssi_dbm)))));
  int8_t noise_pwr = -95;
  uint8_t rate_nib = (phy == Phy::EDR3M) ? 2u : ((phy == Phy::EDR2M) ? 1u : 0u);
  uint8_t trans_nib = is_acl ? 0x30u : 0x00u;
  uint8_t tr_byte = trans_nib | rate_nib;
  int16_t corr_pay = int16_t(std::max(-32768, std::min(32767, fec_corrected)));
  uint32_t ref_lap_uap = (uap >= 0) ? ((uint32_t(uap & 0xFF) << 24) | (lap & 0xFFFFFFu))
                                    : (lap & 0xFFFFFFu);
  uint16_t flags = 0x0002u | 0x0004u | 0x0010u;  // sig_pwr | noise_pwr | ref_lap
  if (has_hdr) flags |= 0x0001u;                 // dewhitened
  if (payload_plaintext) flags |= 0x0008u;       // btbredr_rf.flags.bredr_payload_decrypted
  if (uap >= 0) flags |= 0x0080u;                // ref_uap valid
  if (!bb_pay.empty()) flags |= 0x0020u;         // data present
  if (hec_ok) flags |= 0x0100u | 0x0200u;
  if (crc_checked) {
    flags |= 0x0400u;
    if (crc_ok) flags |= 0x0800u;
  }
  if (mic_ok) flags |= 0x1000u | 0x2000u;        // mic_check | mic_pass

  fr.push_back(ch);
  fr.push_back(uint8_t(sig_pwr));
  fr.push_back(uint8_t(noise_pwr));
  fr.push_back(0);                // ac_offenses
  fr.push_back(tr_byte);
  fr.push_back(0);                // corr_hdr
  put16(uint16_t(corr_pay));
  put32(lap & 0xFFFFFFu);
  put32(ref_lap_uap);
  put32(hdr18 & 0x3FFFFu);
  put16(flags);
  fr.insert(fr.end(), bb_pay.begin(), bb_pay.end());
  return fr;
}

namespace {

bool looks_like_ble_l2cap_plaintext(const uint8_t* pay, size_t len) {
  if (len < 4) return false;
  uint16_t l2_len = uint16_t(pay[0] | (uint16_t(pay[1]) << 8));
  uint16_t cid    = uint16_t(pay[2] | (uint16_t(pay[3]) << 8));
  bool valid_cid = (cid == 0x0004 || cid == 0x0005 || cid == 0x0006 || (cid >= 0x0040 && cid <= 0x007F));
  return valid_cid && l2_len >= 1 && l2_len <= 1024;
}

bool looks_like_bredr_l2cap_plaintext(const uint8_t* pay, size_t len) {
  if (len < 4) return false;
  uint16_t l2_len = uint16_t(pay[0] | (uint16_t(pay[1]) << 8));
  uint16_t cid    = uint16_t(pay[2] | (uint16_t(pay[3]) << 8));
  bool valid_cid = (cid == 0x0001 || cid == 0x0002 || cid == 0x0007 || cid >= 0x0040);
  return valid_cid && l2_len >= 1 && l2_len <= 4096;
}

// ---------------------------------------------------------------------------
// Classic Piconet State (port of libbtbb-compatible baseband tracking)
// ---------------------------------------------------------------------------
struct BrDecoded {
  uint32_t hdr18 = 0;
  uint16_t hdr10 = 0;
  uint8_t  hec8 = 0;
  int      clk6 = -1;
  uint8_t  uap = 0;
  uint8_t  lt_addr = 0;
  uint8_t  ptype = 0;
  const char* pkt_name = "UNK";
  bool     is_edr = false;
  bool     is_acl = false;
  bool     hec_ok = false;
  bool     crc_checked = false;
  bool     crc_ok = false;
  bool     has_aes_mic = false;
  int      fec_corrected = 0;
  uint8_t  llid = 0;
  int      pay_len = 0;
  std::vector<uint8_t> payload;
  std::vector<uint8_t> bb_payload;
  std::optional<FhsInfo> fhs;
};

struct PiconetState {
  uint32_t link_id = 0;
  uint32_t lap = 0;
  double   t0_us = 0.0;
  int      uap = -1;
  int      nap = -1;
  int      clk6_offset = -1;
  bool     uap_locked = false;
  bool     uap_crc_verified = false;
  bool     clk_locked = false;
  std::array<uint32_t, 79> afh_hits{};
  std::map<std::pair<uint8_t, int>, int> votes;  // (uap, clk6_off) -> count
  uint64_t pkts = 0, pkts_ok = 0;
  int64_t  first_seen = 0, last_seen = 0;
  std::string last_phy = "BR 1M";
  EncState enc_state = EncState::Unknown;
  bool     enc_started = false;
  int      crc_fail_streak = 0;
  bool     has_au_m = false, has_au_s = false, has_en_rand = false;
  int      sres_count = 0;
  int      enc_key_size = 16;
  bool     has_clk27 = false;
  uint32_t clk27_base = 0;
  double   clk27_t0_us = 0.0;
  std::array<uint8_t, 16> au_rand_m{};
  std::array<uint8_t, 16> au_rand_s{};
  std::array<uint8_t, 16> en_rand{};
  std::array<std::array<uint8_t, 4>, 2> sres_ota{};

  int slot_index(double ts_us) const {
    return int(std::llround((ts_us - t0_us) / 625.0));
  }
};

std::optional<BrDecoded> try_decode_classic(uint32_t hdr18_raw, const std::vector<uint8_t>& pay_raw,
                                            Phy phy, int clk6, uint8_t uap) {
  uint32_t hdr18 = bt_dewhiten_hdr18(hdr18_raw, clk6);
  uint16_t hdr10 = uint16_t(hdr18 & 0x3FFu);
  uint8_t  hec8  = uint8_t((hdr18 >> 10) & 0xFFu);
  if (bt_compute_hec(hdr10, uap) != hec8) return std::nullopt;

  uint8_t lt_addr = uint8_t(hdr10 & 0x07u);
  uint8_t ptype   = uint8_t((hdr10 >> 3) & 0x0Fu);
  bool is_edr = (phy == Phy::EDR2M || phy == Phy::EDR3M);
  auto ti = bt_get_type_info(ptype);

  BrDecoded d;
  d.hdr18 = hdr18;
  d.hdr10 = hdr10;
  d.hec8 = hec8;
  d.clk6 = clk6;
  d.uap = uap;
  d.lt_addr = lt_addr;
  d.ptype = ptype;
  d.pkt_name = is_edr ? ti.edr_name : ti.br_name;
  d.is_edr = is_edr;
  d.is_acl = ti.is_acl_or_fhs;
  d.hec_ok = true;

  if (pay_raw.empty() || ptype == 0x0 || ptype == 0x1) return d;

  std::vector<uint8_t> dewh;
  if (!is_edr && ti.br_fec23) {
    // BT Core Spec Vol 2 Part B §7.2: TX does Whitening -> FEC 2/3, so RX MUST do FEC 2/3 -> Dewhiten!
    auto fec_dec = bt_decode_fec23(pay_raw.data(), pay_raw.size(), d.fec_corrected);
    dewh = bt_dewhiten_payload(fec_dec.data(), fec_dec.size(), clk6, 18);
  } else {
    dewh = bt_dewhiten_payload(pay_raw.data(), pay_raw.size(), clk6, 18);
  }
  if (is_edr) {
    if ((ptype == 0x4 || ptype == 0x8 || ptype == 0xA || ptype == 0xB || ptype == 0xE || ptype == 0xF) &&
        dewh.size() >= 4) {
      uint16_t ph = uint16_t(dewh[0] | (uint16_t(dewh[1]) << 8));
      d.llid = uint8_t(ph & 0x03u);
      int plen = int((ph >> 3) & 0x3FFu);
      d.pay_len = plen;
      if (size_t(2 + plen + 2) <= dewh.size()) {
        auto cc = bt_compute_crc16(dewh.data(), size_t(2 + plen), uap);
        d.crc_checked = true;
        d.crc_ok = (cc[0] == dewh[size_t(2 + plen)] && cc[1] == dewh[size_t(3 + plen)]);
        if (!d.crc_ok && size_t(2 + plen + 6) <= dewh.size()) {
          // BR/EDR SC AES-CCM: LENGTH excludes 4-byte MIC; CRC-16 covers hdr + ciphertext + 4B MIC
          auto cc_mic = bt_compute_crc16(dewh.data(), size_t(2 + plen + 4), uap);
          if (cc_mic[0] == dewh[size_t(2 + plen + 4)] && cc_mic[1] == dewh[size_t(2 + plen + 5)]) {
            d.crc_ok = true;
            d.has_aes_mic = true;
            d.payload.assign(dewh.begin() + 2, dewh.begin() + 2 + plen + 4);
            d.bb_payload.assign(dewh.begin(), dewh.begin() + 2 + plen + 6);
          }
        }
        if (!d.has_aes_mic) {
          if (d.crc_ok) {
            d.payload.assign(dewh.begin() + 2, dewh.begin() + 2 + plen);
            d.bb_payload.assign(dewh.begin(), dewh.begin() + 4 + plen);
          } else {
            // Preserve full dewhitened buffer for Legacy E0 (Payload Header itself is encrypted!)
            d.payload.assign(dewh.begin() + 2, dewh.end());
            d.bb_payload = std::move(dewh);
          }
        }
      } else {
        d.crc_checked = true;
        d.crc_ok = false;
        d.payload.assign(dewh.begin() + 2, dewh.end());
        d.bb_payload = std::move(dewh);
      }
    } else {
      d.payload = dewh;
      d.bb_payload = std::move(dewh);
    }
  } else {
    if (ptype == 0x2 && dewh.size() >= 20) {  // FHS
      auto cc = bt_compute_crc16(dewh.data(), 18, uap);
      d.crc_checked = true;
      d.crc_ok = (cc[0] == dewh[18] && cc[1] == dewh[19]);
      d.payload.assign(dewh.begin(), dewh.begin() + 18);
      d.bb_payload.assign(dewh.begin(), dewh.begin() + 20);
      d.pay_len = 18;
      if (d.crc_ok) d.fhs = bt_parse_fhs(dewh.data(), 18);
    } else if (ptype == 0x3 || ptype == 0x4 || ptype == 0x8 || ptype == 0xA ||
               ptype == 0xB || ptype == 0xE || ptype == 0xF) {
      size_t hsz = 0;
      int plen = 0;
      if (ti.br_2b_hdr && dewh.size() >= 4) {
        uint16_t ph = uint16_t(dewh[0] | (uint16_t(dewh[1]) << 8));
        d.llid = uint8_t(ph & 0x03u);
        plen = int((ph >> 3) & 0x3FFu);
        hsz = 2;
      } else if (!ti.br_2b_hdr && dewh.size() >= 3) {
        uint8_t ph = dewh[0];
        d.llid = uint8_t(ph & 0x03u);
        plen = int((ph >> 3) & 0x1Fu);
        hsz = 1;
      } else {
        return d;
      }
      d.pay_len = plen;
      if (hsz + size_t(plen) + 2 <= dewh.size()) {
        auto cc = bt_compute_crc16(dewh.data(), hsz + size_t(plen), uap);
        d.crc_checked = true;
        d.crc_ok = (cc[0] == dewh[hsz + size_t(plen)] && cc[1] == dewh[hsz + size_t(plen) + 1]);
        if (!d.crc_ok && hsz + size_t(plen) + 6 <= dewh.size()) {
          // BR/EDR SC AES-CCM: LENGTH excludes 4-byte MIC; CRC-16 covers hdr + ciphertext + 4B MIC
          auto cc_mic = bt_compute_crc16(dewh.data(), hsz + size_t(plen) + 4, uap);
          if (cc_mic[0] == dewh[hsz + size_t(plen) + 4] && cc_mic[1] == dewh[hsz + size_t(plen) + 5]) {
            d.crc_ok = true;
            d.has_aes_mic = true;
            d.payload.assign(dewh.begin() + ptrdiff_t(hsz), dewh.begin() + ptrdiff_t(hsz + size_t(plen) + 4));
            d.bb_payload.assign(dewh.begin(), dewh.begin() + ptrdiff_t(hsz + size_t(plen) + 6));
          }
        }
        if (!d.crc_ok && !d.has_aes_mic && ptype == 0x3 && hsz == 1) {
          // Single-bit CRC-16 repair for DM1 LMP packets (plen 1..17)
          if ((dewh[0] & 0x03u) == 0x03u && plen >= 1 && plen <= 17 &&
              hsz + size_t(plen) + 2 <= dewh.size()) {
            size_t tot_bytes = hsz + size_t(plen) + 2;
            int hit_bit = -1;
            int hit_cnt = 0;
            for (size_t bit_i = 0; bit_i < tot_bytes * 8; ++bit_i) {
              dewh[bit_i >> 3] ^= uint8_t(1u << (bit_i & 7));
              auto cc1 = bt_compute_crc16(dewh.data(), hsz + size_t(plen), uap);
              bool ok1 = (cc1[0] == dewh[hsz + size_t(plen)] && cc1[1] == dewh[hsz + size_t(plen) + 1]);
              dewh[bit_i >> 3] ^= uint8_t(1u << (bit_i & 7));
              if (ok1) {
                hit_bit = int(bit_i);
                if (++hit_cnt > 1) break;
              }
            }
            if (hit_cnt == 1 && hit_bit >= 0) {
              dewh[size_t(hit_bit) >> 3] ^= uint8_t(1u << (hit_bit & 7));
              d.llid = uint8_t(dewh[0] & 0x03u);
              plen = int((dewh[0] >> 3) & 0x1Fu);
              d.pay_len = plen;
              d.crc_ok = true;
            }
          }
          // Block-0 byte-0 header repair for 17-byte LMP auth/enc DM1 (op 11/17)
          if (!d.crc_ok && dewh.size() >= 20 &&
              ((dewh[1] >> 1) == 11 || (dewh[1] >> 1) == 17) && dewh[0] != 0x8Fu) {
            uint8_t saved = dewh[0];
            dewh[0] = 0x8Fu;
            auto cc0 = bt_compute_crc16(dewh.data(), 18, uap);
            if (cc0[0] == dewh[18] && cc0[1] == dewh[19]) {
              d.llid = 3;
              plen = 17;
              d.pay_len = 17;
              d.crc_ok = true;
            } else {
              dewh[0] = saved;
            }
          }
        }
        if (!d.has_aes_mic) {
          if (d.crc_ok) {
            d.payload.assign(dewh.begin() + ptrdiff_t(hsz), dewh.begin() + ptrdiff_t(hsz + size_t(plen)));
            d.bb_payload.assign(dewh.begin(), dewh.begin() + ptrdiff_t(hsz + size_t(plen) + 2));
          } else {
            // Preserve full dewhitened buffer for Legacy E0 (Payload Header itself is encrypted!)
            d.payload.assign(dewh.begin() + ptrdiff_t(hsz), dewh.end());
            d.bb_payload = std::move(dewh);
          }
        }
      } else {
        d.crc_checked = true;
        d.crc_ok = false;
        // Block-0 byte-0 header repair when corrupted byte 0 gave plen > available bytes
        if (ptype == 0x3 && hsz == 1 && dewh.size() >= 20 &&
            ((dewh[1] >> 1) == 11 || (dewh[1] >> 1) == 17) && dewh[0] != 0x8Fu) {
          uint8_t saved = dewh[0];
          dewh[0] = 0x8Fu;
          auto cc0 = bt_compute_crc16(dewh.data(), 18, uap);
          if (cc0[0] == dewh[18] && cc0[1] == dewh[19]) {
            d.llid = 3;
            plen = 17;
            d.pay_len = 17;
            d.crc_ok = true;
            d.payload.assign(dewh.begin() + 1, dewh.begin() + 18);
            d.bb_payload.assign(dewh.begin(), dewh.begin() + 20);
          } else {
            dewh[0] = saved;
            d.payload.assign(dewh.begin() + ptrdiff_t(hsz), dewh.end());
            d.bb_payload = std::move(dewh);
          }
        } else {
          d.payload.assign(dewh.begin() + ptrdiff_t(hsz), dewh.end());
          d.bb_payload = std::move(dewh);
        }
      }
    } else {
      d.payload = dewh;
      d.bb_payload = std::move(dewh);
    }
  }
  return d;
}

// ---------------------------------------------------------------------------
// BLE Connection State
// ---------------------------------------------------------------------------
struct LeConnState {
  uint32_t link_id = 0;
  uint32_t aa = 0;
  uint32_t crc_init = 0;
  bool     crc_known = false;
  bool     blind = false;
  std::string central, peripheral;
  double   interval_ms = 0.0;
  Phy      last_phy = Phy::LE1M;
  uint64_t pkts = 0, pkts_ok = 0;
  int64_t  first_seen = 0, last_seen = 0;
  EncState enc_state = EncState::Unknown;
  bool     enc_started = false;
  bool     has_skdm = false, has_skds = false;
  std::array<uint8_t, 16> skd{};
  std::array<uint8_t, 8>  iv{};
  bool     has_smp_r1 = false, has_smp_r2 = false;
  std::array<uint8_t, 16> smp_r1{};
  std::array<uint8_t, 16> smp_r2{};
  uint16_t enc_ediv = 0;
  std::array<uint8_t, 8>  enc_rand{};
};

class ProtocolLayerImpl : public ProtocolLayer {
 public:
  explicit ProtocolLayerImpl(PacketCb cb) : cb_(std::move(cb)) {
    publish_targets();
  }

  void set_time_base(double fs_hz, double t0_wall) override {
    fs_hz_ = fs_hz;
    t0_wall_ = t0_wall;
  }

  std::shared_ptr<const KnownTargets> targets() const override {
    return std::atomic_load(&targets_);
  }

  void add_le_aa(uint32_t aa, int64_t crc_init) override {
    std::lock_guard<std::mutex> lk(mtx_);
    auto& c = le_conns_[aa];
    if (c.link_id == 0) {
      c.link_id = next_link_id_++;
      c.aa = aa;
    }
    if (crc_init >= 0) {
      c.crc_init = uint32_t(crc_init) & 0xFFFFFFu;
      c.crc_known = true;
    }
    publish_targets_locked();
  }

  void add_bredr_lap(uint32_t lap, int uap) override {
    std::lock_guard<std::mutex> lk(mtx_);
    lap &= 0xFFFFFFu;
    auto& st = piconets_[lap];
    if (st.link_id == 0) {
      st.link_id = next_link_id_++;
      st.lap = lap;
    }
    if (uap >= 0) {
      st.uap = uap & 0xFF;
      st.uap_locked = true;
      st.uap_crc_verified = true;
    }
    publish_targets_locked();
  }

  bool get_le_enc_params(uint32_t aa, std::array<uint8_t, 16>& skd_out,
                         std::array<uint8_t, 8>& iv_out) const override {
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = le_conns_.find(aa);
    if (it == le_conns_.end() || !(it->second.has_skdm && it->second.has_skds)) return false;
    skd_out = it->second.skd;
    iv_out = it->second.iv;
    return true;
  }

  bool get_bredr_enc_params(uint32_t lap, BredrEncParams& out) const override {
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = piconets_.find(lap & 0xFFFFFFu);
    if (it == piconets_.end()) return false;
    const auto& st = it->second;
    if (!(st.has_au_m && st.has_au_s) && !st.has_en_rand) return false;
    out.has_au_1 = st.has_au_m;
    out.has_au_2 = st.has_au_s;
    out.has_en_rand = st.has_en_rand;
    out.sres_count = st.sres_count;
    out.key_size = st.enc_key_size;
    out.has_clk26 = st.has_clk27;
    out.au_rand_1 = st.au_rand_m;
    out.au_rand_2 = st.au_rand_s;
    out.en_rand = st.en_rand;
    out.sres_ota = st.sres_ota;
    return true;
  }

  bool get_le_smp_rands(uint32_t aa, std::array<uint8_t, 16>& r1_out,
                        std::array<uint8_t, 16>& r2_out,
                        uint16_t& ediv_out,
                        std::array<uint8_t, 8>& rand_out) const override {
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = le_conns_.find(aa);
    if (it == le_conns_.end() || !(it->second.has_smp_r1 && it->second.has_smp_r2)) return false;
    r1_out = it->second.smp_r1;
    r2_out = it->second.smp_r2;
    ediv_out = it->second.enc_ediv;
    rand_out = it->second.enc_rand;
    return true;
  }

  void reset() override {
    std::lock_guard<std::mutex> lk(mtx_);
    le_conns_.clear();
    blind_le_votes_.clear();
    piconets_.clear();
    devices_.clear();
    next_link_id_ = 1;
    publish_targets_locked();
  }

  std::vector<LinkInfo> links() const override {
    std::lock_guard<std::mutex> lk(mtx_);
    std::vector<LinkInfo> out;
    for (const auto& kv : le_conns_) {
      const auto& c = kv.second;
      LinkInfo li;
      li.link_id = c.link_id;
      li.kind = PktKind::LE;
      char buf[64];
      std::snprintf(buf, sizeof(buf), "LE 0x%08X%s", c.aa, c.blind ? " [blind]" : "");
      li.name = buf;
      li.central = c.central;
      li.peripheral = c.peripheral;
      li.aa = c.aa;
      li.crc_init = c.crc_init;
      li.interval_ms = c.interval_ms;
      li.phy = phy_name(c.last_phy);
      li.pkts = c.pkts;
      li.pkts_ok = c.pkts_ok;
      li.first_seen = c.first_seen;
      li.last_seen = c.last_seen;
      li.blind = c.blind;
      li.enc_state = c.enc_state;
      li.has_enc_params = (c.has_skdm && c.has_skds);
      li.skd = c.skd;
      li.iv = c.iv;
      out.push_back(std::move(li));
    }
    for (const auto& kv : piconets_) {
      const auto& st = kv.second;
      LinkInfo li;
      li.link_id = st.link_id;
      li.kind = PktKind::BREDR;
      char buf[64];
      if (st.uap >= 0) std::snprintf(buf, sizeof(buf), "BR LAP 0x%06X UAP 0x%02X", st.lap, st.uap);
      else             std::snprintf(buf, sizeof(buf), "BR LAP 0x%06X (scan)", st.lap);
      li.name = buf;
      li.lap = st.lap;
      li.uap = st.uap;
      li.phy = st.last_phy;
      li.pkts = st.pkts;
      li.pkts_ok = st.pkts_ok;
      li.first_seen = st.first_seen;
      li.last_seen = st.last_seen;
      li.enc_state = st.enc_state;
      out.push_back(std::move(li));
    }
    return out;
  }

  std::vector<DeviceInfo> devices() const override {
    std::lock_guard<std::mutex> lk(mtx_);
    std::vector<DeviceInfo> out;
    out.reserve(devices_.size());
    for (const auto& kv : devices_) out.push_back(kv.second);
    return out;
  }

  void push(PhyPacket&& p) override {
    if (phy_is_le(p.phy)) handle_le(std::move(p));
    else if (phy_is_bredr(p.phy)) handle_bredr(std::move(p));
  }

 private:
  void publish_targets() {
    std::lock_guard<std::mutex> lk(mtx_);
    publish_targets_locked();
  }

  void publish_targets_locked() {
    auto kt = std::make_shared<KnownTargets>();
    kt->version = ++targets_ver_;
    for (const auto& kv : le_conns_) {
      const auto& c = kv.second;
      kt->le.push_back({c.aa, c.crc_init, c.crc_known, c.last_phy});
    }
    for (const auto& kv : piconets_) {
      const auto& st = kv.second;
      if (st.lap == kGiacLap || st.lap == kLiacLap) continue;
      kt->bredr.push_back({st.lap, st.uap});
    }
    std::atomic_store(&targets_, std::shared_ptr<const KnownTargets>(kt));
  }

  void touch_device_locked(const std::string& addr, const char* type, const std::string& name,
                           float rssi, int64_t ts) {
    auto& d = devices_[addr];
    d.addr = addr;
    if (d.addr_type.empty()) d.addr_type = type;
    if (!name.empty()) d.name = name;
    d.rssi_dbm = int(std::lround(rssi));
    d.pkts++;
    d.last_seen = ts;
  }

  void handle_le(PhyPacket&& p) {
    double ts_s = double(p.t_start) / fs_hz_;
    double wall = t0_wall_ + ts_s;

    // 1. Handle blind BLE AA discovery via reverse CRC-24 voting!
    if (p.aa_blind && !p.le_resolved) {
      if (p.raw_bits.size() < 40) return;
      std::vector<int> cand_chs;
      if (p.rf_ch >= 0 && (p.rf_ch % 2) == 0) cand_chs.push_back(p.rf_ch);
      if (p.rf_ch_alias >= 0 && (p.rf_ch_alias % 2) == 0) cand_chs.push_back(p.rf_ch_alias);

      bool promoted = false;
      int chosen_rf = p.rf_ch;
      std::vector<uint8_t> chosen_pdu;
      uint32_t chosen_ci = 0;

      {
        std::lock_guard<std::mutex> lk(mtx_);
        auto existing = le_conns_.find(p.aa);
        if (existing != le_conns_.end() && existing->second.crc_known) {
          // Already learned! Just verify CRC-24
          for (int rf : cand_chs) {
            int bi = ble_rf_to_idx(rf);
            if (bi < 0 || bi >= 37) continue;
            std::vector<uint8_t> hdr;
            ble_dewhiten_to_bytes(p.raw_bits.data(), 16, bi, hdr);
            if (hdr.size() < 2) continue;
            size_t plen = hdr[1];
            size_t tot = 2 + plen + 3;
            if (tot * 8 > p.raw_bits.size()) continue;
            std::vector<uint8_t> pdu;
            ble_dewhiten_to_bytes(p.raw_bits.data(), tot * 8, bi, pdu);
            if (ble_crc24_check(pdu.data(), pdu.size(), existing->second.crc_init)) {
              chosen_rf = rf;
              chosen_pdu = std::move(pdu);
              chosen_ci = existing->second.crc_init;
              promoted = true;
              break;
            }
          }
        } else {
          // Reject 1-bit shifted preamble ghosts of an already-discovered AA!
          bool is_shift_ghost = false;
          for (const auto& kv : le_conns_) {
            uint32_t ka = kv.first;
            if (((p.aa << 1) & 0xFFFFFFFEu) == (ka & 0xFFFFFFFEu) ||
                ((ka << 1) & 0xFFFFFFFEu) == (p.aa & 0xFFFFFFFEu)) {
              is_shift_ghost = true;
              break;
            }
          }
          if (is_shift_ghost) {
            return;
          }
          // Vote on (AA, reverse_crc_init) across candidate channels
          for (int rf : cand_chs) {
            int bi = ble_rf_to_idx(rf);
            if (bi < 0 || bi >= 37) continue;
            std::vector<uint8_t> hdr;
            ble_dewhiten_to_bytes(p.raw_bits.data(), 16, bi, hdr);
            if (hdr.size() < 2) continue;
            uint8_t llid = hdr[0] & 0x03u;
            if (llid == 0) continue;  // RFU LLID=0 invalid
            size_t plen = hdr[1];
            if (plen > 251) continue;
            size_t tot = 2 + plen + 3;
            if (tot * 8 > p.raw_bits.size()) continue;
            // Empty PDU (plen==0) must have LLID==1
            if (plen == 0 && llid != 1) continue;
            std::vector<uint8_t> pdu;
            ble_dewhiten_to_bytes(p.raw_bits.data(), tot * 8, bi, pdu);
            uint32_t ci = ble_crc24_reverse_init(pdu.data(), pdu.size());
            uint64_t key = (uint64_t(p.aa) << 24) | uint64_t(ci);
            int v = ++blind_le_votes_[key];
            if (v >= 3 || (v >= 2 && plen > 0)) {
              // Two independent packets recovered the exact same 24-bit CRCInit -> 2^-24 false positive!
              auto& c = le_conns_[p.aa];
              if (c.link_id == 0) c.link_id = next_link_id_++;
              c.aa = p.aa;
              c.crc_init = ci;
              c.crc_known = true;
              c.blind = true;
              c.last_phy = p.phy;
              c.first_seen = p.t_start;
              c.last_seen = p.t_start;
              publish_targets_locked();
              chosen_rf = rf;
              chosen_pdu = std::move(pdu);
              chosen_ci = ci;
              promoted = true;
              break;
            }
          }
          // Bound blind vote map size
          if (blind_le_votes_.size() > 8192) blind_le_votes_.clear();
        }
      }
      if (!promoted) return;  // wait until AA+CRCInit confirmed
      p.rf_ch = chosen_rf;
      p.le_pdu = std::move(chosen_pdu);
      p.le_resolved = true;
      p.crc_checked = true;
      p.crc_ok = true;
      (void)chosen_ci;
    }

    if (!p.le_resolved || p.le_pdu.size() < 5) return;

    Packet pkt;
    pkt.kind = PktKind::LE;
    pkt.phy = p.phy;
    pkt.t_start = p.t_start;
    pkt.t_end = p.t_end;
    pkt.t_wall = wall;
    pkt.rf_ch = p.rf_ch;
    pkt.rssi_dbm = p.rssi_dbm;
    pkt.snr_db = p.snr_db;
    pkt.cfo_hz = p.cfo_hz;
    pkt.timing_ppm = p.timing_ppm;
    pkt.aa = p.aa;
    pkt.crc_ok = p.crc_ok;
    pkt.status = p.crc_ok ? PktStatus::Ok : PktStatus::CrcError;
    pkt.dlt = 256;
    pkt.diag = std::move(p.diag);

    // Bytes = AA(4) + PDU + CRC(3)
    pkt.bytes.reserve(4 + p.le_pdu.size());
    for (int i = 0; i < 4; ++i) pkt.bytes.push_back(uint8_t((p.aa >> (8 * i)) & 0xFFu));
    pkt.bytes.insert(pkt.bytes.end(), p.le_pdu.begin(), p.le_pdu.end());

    pkt.pcap_data = build_dlt256(p.rf_ch, p.rssi_dbm, p.phy, p.aa, p.aa_errs,
                                 p.le_pdu, p.crc_checked, p.crc_ok);

    if (p.aa == uint32_t(kBleAdvAA)) {
      pkt.enc_state = EncState::Plaintext;
      uint8_t ptype = p.le_pdu[0] & 0x0Fu;
      uint8_t plen = p.le_pdu[1] & 0x3Fu;
      pkt.type_name = ble_adv_type_name(ptype);
      if (p.crc_ok && p.le_pdu.size() >= size_t(2 + plen + 3)) {
        const uint8_t* pay = p.le_pdu.data() + 2;
        if ((ptype == 0 || ptype == 2 || ptype == 4 || ptype == 6) && plen >= 6) {
          std::string addr = fmt_mac_le(pay);
          std::string name = (plen > 6) ? extract_ad_name(pay + 6, plen - 6) : "";
          pkt.src = addr;
          pkt.summary = std::string(pkt.type_name) + " " + addr + (name.empty() ? "" : (" \"" + name + "\""));
          std::lock_guard<std::mutex> lk(mtx_);
          touch_device_locked(addr, (p.le_pdu[0] & 0x40) ? "random" : "public", name, p.rssi_dbm, p.t_start);
        } else if (ptype == 5 && plen >= 34) {
          // CONNECT_IND! Extract AA, CRCInit, interval, central, peripheral
          std::string inita = fmt_mac_le(pay);
          std::string adva  = fmt_mac_le(pay + 6);
          uint32_t new_aa = uint32_t(pay[12]) | (uint32_t(pay[13]) << 8) |
                            (uint32_t(pay[14]) << 16) | (uint32_t(pay[15]) << 24);
          uint32_t crc_init = uint32_t(pay[16]) | (uint32_t(pay[17]) << 8) | (uint32_t(pay[18]) << 16);
          uint16_t interval = uint16_t(pay[22] | (uint16_t(pay[23]) << 8));
          pkt.src = inita;
          pkt.dst = adva;
          char sbuf[128];
          std::snprintf(sbuf, sizeof(sbuf), "CONNECT_IND %s -> %s AA=0x%08X CRCInit=0x%06X Int=%.2fms",
                        inita.c_str(), adva.c_str(), new_aa, crc_init, interval * 1.25);
          pkt.summary = sbuf;
          std::lock_guard<std::mutex> lk(mtx_);
          auto& c = le_conns_[new_aa];
          if (c.link_id == 0) c.link_id = next_link_id_++;
          c.aa = new_aa;
          c.crc_init = crc_init;
          c.crc_known = true;
          c.blind = false;
          c.central = inita;
          c.peripheral = adva;
          c.interval_ms = interval * 1.25;
          c.first_seen = p.t_start;
          c.last_seen = p.t_start;
          pkt.link_id = c.link_id;
          publish_targets_locked();
        } else {
          pkt.summary = pkt.type_name;
        }
      } else {
        pkt.summary = std::string(pkt.type_name) + " (CRC Err)";
      }
    } else {
      uint8_t llid = p.le_pdu[0] & 0x03u;
      uint8_t plen = p.le_pdu[1];
      pkt.llid = llid;
      if (plen == 0 && llid == 1) {
        pkt.type_name = "LL_EMPTY";
        pkt.enc_state = EncState::Plaintext;
      } else if (llid == 3) {
        pkt.type_name = "LL_CTRL";
      } else {
        pkt.type_name = "LL_DATA";
      }

      const uint8_t* pay = (p.le_pdu.size() >= size_t(2 + plen)) ? (p.le_pdu.data() + 2) : nullptr;
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = le_conns_.find(p.aa);
      if (it != le_conns_.end()) {
        auto& c = it->second;
        c.pkts++;
        if (p.crc_ok) c.pkts_ok++;
        c.last_phy = p.phy;
        c.last_seen = p.t_start;
        pkt.link_id = c.link_id;
        pkt.src = c.central;
        pkt.dst = c.peripheral;

        if (p.crc_ok && pay && plen > 0) {
          if (llid == 3 && !c.enc_started) {
            uint8_t op = pay[0];
            if (op == 0x03 && plen >= 23) {
              // LL_ENC_REQ: Rand(8) @ [1..8], EDIV(2) @ [9..10], SKDm(8) @ [11..18], IVm(4) @ [19..22]
              std::memcpy(c.enc_rand.data(), pay + 1, 8);
              c.enc_ediv = uint16_t(pay[9] | (uint16_t(pay[10]) << 8));
              std::memcpy(c.skd.data(), pay + 11, 8);
              std::memcpy(c.iv.data(), pay + 19, 4);
              c.has_skdm = true;
              pkt.enc_state = EncState::Plaintext;
            } else if (op == 0x04 && plen >= 13) {
              // LL_ENC_RSP: SKDs(8) @ [1..8], IVs(4) @ [9..12]
              std::memcpy(c.skd.data() + 8, pay + 1, 8);
              std::memcpy(c.iv.data() + 4, pay + 9, 4);
              c.has_skds = true;
              pkt.enc_state = EncState::Plaintext;
            } else if (op == 0x05 && plen == 1) {
              // LL_START_ENC_REQ itself is 1-byte plaintext; subsequent packets are encrypted
              c.enc_started = true;
              c.enc_state = EncState::Encrypted;
              pkt.enc_state = EncState::Plaintext;
            } else if (c.has_skdm && c.has_skds && plen == 5) {
              // Encrypted LL_START_ENC_RSP (1B op + 4B MIC) even if 1B LL_START_ENC_REQ was missed
              c.enc_started = true;
              c.enc_state = EncState::Encrypted;
              pkt.enc_state = EncState::Encrypted;
            } else if (op == 0x0B) {
              // LL_PAUSE_ENC_RSP -> encryption paused
              c.enc_started = false;
              pkt.enc_state = EncState::Plaintext;
            } else if (op <= 0x2F) {
              pkt.enc_state = EncState::Plaintext;
              if (c.enc_state == EncState::Unknown) c.enc_state = EncState::Plaintext;
            } else if (plen >= 5) {
              pkt.enc_state = EncState::Encrypted;
              c.enc_state = EncState::Encrypted;
            }
          } else if (c.enc_started) {
            pkt.enc_state = EncState::Encrypted;
            c.enc_state = EncState::Encrypted;
          } else if (llid == 2) {
            if (looks_like_ble_l2cap_plaintext(pay, plen)) {
              pkt.enc_state = EncState::Plaintext;
              if (c.enc_state == EncState::Unknown) c.enc_state = EncState::Plaintext;
              // Capture SMP Pairing Random (CID=0x0006, opcode=0x04, 16B random) for Legacy STK
              uint16_t cid = uint16_t(pay[2] | (uint16_t(pay[3]) << 8));
              if (cid == 0x0006 && plen >= 21 && pay[4] == 0x04) {
                if (!c.has_smp_r1) {
                  std::memcpy(c.smp_r1.data(), pay + 5, 16);
                  c.has_smp_r1 = true;
                } else {
                  std::memcpy(c.smp_r2.data(), pay + 5, 16);
                  c.has_smp_r2 = true;
                }
              }
            } else if (plen >= 5) {
              pkt.enc_state = EncState::Encrypted;
              c.enc_state = EncState::Encrypted;
            }
          } else if (llid == 1 && plen > 0) {
            pkt.enc_state = (c.enc_state == EncState::Encrypted) ? EncState::Encrypted : EncState::Plaintext;
          }
          if (pkt.enc_state == EncState::Encrypted) {
            pkt.raw_cipher.assign(pay, pay + plen);
          }
        }
      }
      char sbuf[112];
      std::snprintf(sbuf, sizeof(sbuf), "%s len=%u%s%s", pkt.type_name.c_str(), plen,
                    (pkt.enc_state == EncState::Encrypted) ? " [Enc]" : "",
                    p.crc_ok ? "" : " [CRC ERR]");
      pkt.summary = sbuf;
    }

    if (cb_) cb_(std::move(pkt));
  }

  void handle_bredr(PhyPacket&& p) {
    double ts_us = samples_to_us(p.t_start, fs_hz_);
    double wall = t0_wall_ + ts_us * 1e-6;

    if (phy_is_qhs(p.phy)) {
      Packet pkt;
      pkt.kind = PktKind::BREDR;
      pkt.phy = p.phy;
      pkt.t_start = p.t_start;
      pkt.t_end = p.t_end;
      pkt.t_wall = wall;
      pkt.rf_ch = p.rf_ch;
      pkt.rssi_dbm = p.rssi_dbm;
      pkt.snr_db = p.snr_db;
      pkt.cfo_hz = p.cfo_hz;
      pkt.evm_pct = p.evm_pct;
      pkt.dlt = 255;
      pkt.diag = std::move(p.diag);
      pkt.type_name = phy_name(p.phy);
      pkt.crc_ok = p.crc_ok;
      pkt.status = p.crc_ok ? PktStatus::Ok : PktStatus::CrcError;
      pkt.enc_state = EncState::Encrypted;
      pkt.bytes = std::move(p.edr_bits);
      pkt.raw_cipher = pkt.bytes;
      char sbuf[128];
      std::snprintf(sbuf, sizeof(sbuf), "%s %zuB EVM=%.1f%% CFO=%.1fkHz [%s]",
                    pkt.type_name.c_str(), pkt.bytes.size(), pkt.evm_pct, pkt.cfo_hz * 1e-3f,
                    p.crc_ok ? "CRC OK" : "Sync OK");
      pkt.summary = sbuf;
      pkt.pcap_data = build_dlt255(p.rf_ch, p.rssi_dbm, Phy::EDR3M, 0, -1, 0,
                                   false, true, true, p.crc_ok, true, 0, pkt.bytes, false, false);
      if (cb_) cb_(std::move(pkt));
      return;
    }

    if (phy_is_mhdt(p.phy)) {
      uint32_t lap = p.lap & 0xFFFFFFu;
      int st_uap = -1;
      uint32_t link_id = 0;
      {
        std::lock_guard<std::mutex> lk(mtx_);
        if (lap == 0) {
          uint64_t best_pkts = 0;
          for (const auto& kv : piconets_) {
            if (kv.first == kGiacLap || kv.first == kLiacLap) continue;
            if (kv.second.pkts > best_pkts) {
              best_pkts = kv.second.pkts;
              lap = kv.first;
            }
          }
        }
        if (lap != 0) {
          auto& st = piconets_[lap];
          if (st.link_id == 0) {
            st.link_id = next_link_id_++;
            st.lap = lap;
            st.t0_us = ts_us;
            st.first_seen = p.t_start;
          }
          st.pkts++;
          st.pkts_ok++;
          st.last_seen = p.t_start;
          st.last_phy = phy_name(p.phy);
          if (p.rf_ch >= 0 && p.rf_ch < 79) st.afh_hits[size_t(p.rf_ch)]++;
          st_uap = st.uap;
          link_id = st.link_id;
        }
      }
      Packet pkt;
      pkt.kind = PktKind::BREDR;
      pkt.phy = p.phy;
      pkt.t_start = p.t_start;
      pkt.t_end = p.t_end;
      pkt.t_wall = wall;
      pkt.rf_ch = p.rf_ch;
      pkt.rssi_dbm = p.rssi_dbm;
      pkt.snr_db = p.snr_db;
      pkt.cfo_hz = p.cfo_hz;
      pkt.evm_pct = p.evm_pct;
      pkt.lap = lap;
      pkt.uap = st_uap;
      pkt.link_id = link_id;
      pkt.dlt = 255;
      pkt.diag = std::move(p.diag);
      pkt.type_name = (p.phy == Phy::MHDT8M) ? "mHDT-8M" : ((p.phy == Phy::MHDT6M) ? "mHDT-6M" : "mHDT-4M");
      pkt.crc_ok = true;
      pkt.status = PktStatus::Ok;
      pkt.bytes = std::move(p.edr_bits);
      int acl_est = std::max(0, int(pkt.bytes.size()) - 4);
      char sbuf[128];
      std::snprintf(sbuf, sizeof(sbuf), "%s payload=%dB (raw=%zuB) EVM=%.1f%% [Sync+Trailer OK]",
                    pkt.type_name.c_str(), acl_est, pkt.bytes.size(), pkt.evm_pct);
      pkt.summary = sbuf;
      pkt.pcap_data = build_dlt255(p.rf_ch, p.rssi_dbm, p.phy, lap, st_uap, 0,
                                   false, true, false, true, true, 0, pkt.bytes);
      if (cb_) cb_(std::move(pkt));
      return;
    }

    // Extract 18-bit raw header from p.raw_bits (4 trailer + 54 FEC1/3 header)
    if (p.raw_bits.size() < 58) return;
    uint32_t hdr18_raw = 0;
    for (int bi = 0; bi < 18; ++bi) {
      int s3 = int(p.raw_bits[4 + bi * 3]) + int(p.raw_bits[4 + bi * 3 + 1]) + int(p.raw_bits[4 + bi * 3 + 2]);
      if (s3 >= 2) hdr18_raw |= (1u << bi);
    }

    // Payload raw bytes: EDR bits if edr_sync_found, else BR payload bits after bit 58
    std::vector<uint8_t> pay_raw;
    if (p.edr_sync_found && !p.edr_bits.empty()) {
      pay_raw = pack_lsb_bytes(p.edr_bits.data(), p.edr_bits.size());
    } else if (p.raw_bits.size() > 58 + 8) {
      pay_raw = pack_lsb_bytes(p.raw_bits.data() + 58, p.raw_bits.size() - 58);
    }

    uint32_t lap = p.lap & 0xFFFFFFu;
    std::optional<BrDecoded> decoded;
    uint32_t link_id = 0;
    int st_uap = -1;

    {
      std::lock_guard<std::mutex> lk(mtx_);
      bool new_lap = (piconets_.find(lap) == piconets_.end());
      auto& st = piconets_[lap];
      if (new_lap) {
        st.link_id = next_link_id_++;
        st.lap = lap;
        st.t0_us = ts_us;
        st.first_seen = p.t_start;
        if (lap != kGiacLap && lap != kLiacLap) publish_targets_locked();
      }
      st.pkts++;
      st.last_seen = p.t_start;
      if (p.phy == Phy::EDR3M) st.last_phy = "EDR 3M";
      else if (p.phy == Phy::EDR2M && st.last_phy != "EDR 3M") st.last_phy = "EDR 2M";
      if (p.rf_ch >= 0 && p.rf_ch < 79) st.afh_hits[size_t(p.rf_ch)]++;
      link_id = st.link_id;

      int slot = st.slot_index(ts_us);

      // Fast path if already locked
      if (st.uap_locked && st.uap >= 0 && st.clk6_offset >= 0) {
        int pred = (slot + st.clk6_offset) & 0x3F;
        static constexpr int kDeltas[5] = {0, 1, -1, 2, -2};
        for (int ds : kDeltas) {
          int c6 = (pred + ds) & 0x3F;
          auto cand = try_decode_classic(hdr18_raw, pay_raw, p.phy, c6, uint8_t(st.uap));
          if (cand) {
            decoded = std::move(cand);
            if (ds != 0) st.clk6_offset = (c6 - slot) & 0x3F;
            if (decoded->crc_ok) st.uap_crc_verified = true;
            break;
          }
        }
      }

      bool allow_crc_override = !pay_raw.empty() && !st.uap_crc_verified && (!decoded || !decoded->crc_ok);

      if (!decoded || allow_crc_override) {
        std::optional<BrDecoded> best_crc;
        std::vector<std::pair<int, int>> known_uap_matches;
        bool has_pay = !pay_raw.empty();
        bool is_edr = (p.phy == Phy::EDR2M || p.phy == Phy::EDR3M);

        for (int off = 0; off < 64; ++off) {
          int c6 = (slot + off) & 0x3F;
          uint32_t h18 = bt_dewhiten_hdr18(hdr18_raw, c6);
          uint16_t h10 = uint16_t(h18 & 0x3FFu);
          uint8_t  hec8 = uint8_t((h18 >> 10) & 0xFFu);
          uint8_t  ptype = uint8_t((h10 >> 3) & 0x0Fu);
          uint8_t  lt_addr = uint8_t(h10 & 0x07u);

          if (!has_pay) {
            if ((ptype != 0x0 && ptype != 0x1) || lt_addr == 0) continue;
          } else {
            if (ptype == 0x0 || ptype == 0x1) continue;
            if (is_edr && (ptype == 0x2 || ptype == 0x3 || ptype == 0x5 || ptype == 0x9)) continue;
          }

          uint8_t uap_cand = bt_reverse_uap_from_hec(h10, hec8);
          if (st.uap_crc_verified && st.uap >= 0 && int(uap_cand) != st.uap) continue;
          if (st.uap_locked && st.uap >= 0 && int(uap_cand) == st.uap) known_uap_matches.push_back({off, c6});
          if (!st.uap_crc_verified) st.votes[{uap_cand, off}]++;

          if (has_pay && !best_crc) {
            auto cand = try_decode_classic(hdr18_raw, pay_raw, p.phy, c6, uap_cand);
            if (cand && cand->crc_ok) {
              best_crc = std::move(cand);
              st.uap = uap_cand;
              st.clk6_offset = off;
              st.uap_locked = true;
              st.uap_crc_verified = true;
              st.clk_locked = true;
              st.votes[{uap_cand, off}] += 20;
              publish_targets_locked();
              break;
            }
          }
        }

        if (best_crc) {
          decoded = std::move(best_crc);
        } else if (!decoded && st.uap_locked && st.uap >= 0 && !known_uap_matches.empty()) {
          if (st.clk6_offset >= 0 && known_uap_matches.size() > 1) {
            std::sort(known_uap_matches.begin(), known_uap_matches.end(),
                      [&](const auto& a, const auto& b) {
                        int da = std::min((a.first - st.clk6_offset) & 0x3F, (st.clk6_offset - a.first) & 0x3F);
                        int db = std::min((b.first - st.clk6_offset) & 0x3F, (st.clk6_offset - b.first) & 0x3F);
                        return da < db;
                      });
          }
          st.clk6_offset = known_uap_matches[0].first;
          st.clk_locked = true;
          decoded = try_decode_classic(hdr18_raw, pay_raw, p.phy, known_uap_matches[0].second, uint8_t(st.uap));
        } else if (!decoded && !st.votes.empty()) {
          std::pair<uint8_t, int> best_k{0, 0};
          int top_cnt = 0, sec_cnt = 0;
          for (const auto& kv : st.votes) {
            if (kv.second > top_cnt) {
              sec_cnt = top_cnt;
              top_cnt = kv.second;
              best_k = kv.first;
            } else if (kv.second > sec_cnt) {
              sec_cnt = kv.second;
            }
          }
          if (top_cnt >= 6 && top_cnt >= sec_cnt + 3) {
            st.uap = best_k.first;
            st.clk6_offset = best_k.second;
            st.uap_locked = true;
            st.clk_locked = true;
            int c6 = (slot + best_k.second) & 0x3F;
            decoded = try_decode_classic(hdr18_raw, pay_raw, p.phy, c6, best_k.first);
            publish_targets_locked();
          }
        }
      }

      if (decoded) {
        if (decoded->crc_ok || (!decoded->crc_checked && decoded->hec_ok)) st.pkts_ok++;
        if (decoded->fhs) {
          const auto& f = *decoded->fhs;
          touch_device_locked(f.bd_addr, "BR", "", p.rssi_dbm, p.t_start);
          auto& resp = piconets_[f.lap];
          if (resp.link_id == 0) {
            resp.link_id = next_link_id_++;
            resp.lap = f.lap;
            resp.t0_us = ts_us;
            resp.first_seen = p.t_start;
          }
          resp.nap = f.nap;
          resp.uap = f.uap;
          resp.uap_locked = true;
          resp.uap_crc_verified = true;
          resp.clk_locked = true;
          resp.clk27_base = f.clk27;
          resp.clk27_t0_us = ts_us;
          resp.has_clk27 = true;
          publish_targets_locked();
        }
      }
      st_uap = st.uap;
    }

    Packet pkt;
    pkt.kind = PktKind::BREDR;
    pkt.phy = p.phy;
    pkt.t_start = p.t_start;
    pkt.t_end = p.t_end;
    pkt.t_wall = wall;
    pkt.rf_ch = p.rf_ch;
    pkt.rssi_dbm = p.rssi_dbm;
    pkt.snr_db = p.snr_db;
    pkt.cfo_hz = p.cfo_hz;
    pkt.timing_ppm = p.timing_ppm;
    pkt.evm_pct = p.evm_pct;
    pkt.lap = lap;
    pkt.uap = st_uap;
    pkt.link_id = link_id;
    pkt.dlt = 255;
    pkt.diag = std::move(p.diag);

    if (decoded) {
      pkt.clk6 = decoded->clk6;
      pkt.lt_addr = decoded->lt_addr;
      pkt.llid = decoded->llid;
      pkt.bt_hdr18 = decoded->hdr18;
      pkt.bt_hec_ok = decoded->hec_ok;
      pkt.type_name = decoded->pkt_name;
      pkt.crc_ok = decoded->crc_checked ? decoded->crc_ok : decoded->hec_ok;
      pkt.status = decoded->crc_checked ? (decoded->crc_ok ? PktStatus::Ok : PktStatus::CrcError)
                                        : (decoded->hec_ok ? PktStatus::Ok : PktStatus::HecError);
      pkt.bytes.push_back(uint8_t(decoded->hdr18 & 0xFF));
      pkt.bytes.push_back(uint8_t((decoded->hdr18 >> 8) & 0xFF));
      pkt.bytes.push_back(uint8_t((decoded->hdr18 >> 16) & 0x03));
      pkt.bytes.insert(pkt.bytes.end(), decoded->bb_payload.begin(), decoded->bb_payload.end());

      // Auto-detect plaintext vs encrypted Classic BR/EDR link state
      bool payload_plaintext = false;
      {
        std::lock_guard<std::mutex> lk(mtx_);
        auto pit = piconets_.find(lap);
        PiconetState* pst = (pit != piconets_.end()) ? &pit->second : nullptr;
        if (pst && pst->has_clk27 && pkt.clk6 >= 0) {
          int64_t est = int64_t(pst->clk27_base) + std::llround((ts_us - pst->clk27_t0_us) / 625.0);
          int diff = ((pkt.clk6 - int(est & 0x3F)) & 0x3F);
          if (diff > 31) diff -= 64;
          pkt.clk26 = int32_t((est + diff) & 0x3FFFFFFu);
        }
        if (decoded->has_aes_mic) {
          // CRC-16 matched at +plen+4: unambiguously BR/EDR SC AES-CCM encrypted (with 4-byte MIC)
          pkt.enc_state = EncState::Encrypted;
          pkt.raw_cipher = decoded->payload;
          payload_plaintext = false;
          if (pst) {
            pst->crc_fail_streak = 0;
            pst->enc_started = true;
            pst->enc_state = EncState::Encrypted;
          }
        } else if (!decoded->is_acl || decoded->pay_len == 0 || decoded->fhs) {
          pkt.enc_state = EncState::Plaintext;
          payload_plaintext = true;
        } else if (decoded->crc_checked && decoded->crc_ok) {
          if (pst) pst->crc_fail_streak = 0;
          bool enc_now = (pst && pst->enc_started);
          if (decoded->llid == 3 && !decoded->payload.empty()) {
            uint8_t lmp_op = static_cast<uint8_t>(decoded->payload[0] >> 1);
            if (lmp_op == 11 && pst && decoded->payload.size() >= 17) {
              // LMP_au_rand (16B random number in OTA LSB-first order); ignore ARQ retransmissions
              const uint8_t* r16 = decoded->payload.data() + 1;
              bool dup_m = pst->has_au_m && (std::memcmp(pst->au_rand_m.data(), r16, 16) == 0);
              bool dup_s = pst->has_au_s && (std::memcmp(pst->au_rand_s.data(), r16, 16) == 0);
              if (!dup_m && !dup_s) {
                if (pst->has_au_m && pst->has_au_s && !pst->enc_started) {
                  pst->has_au_m = false;
                  pst->has_au_s = false;
                  pst->sres_count = 0;
                }
                if (!pst->has_au_m) {
                  std::memcpy(pst->au_rand_m.data(), r16, 16);
                  pst->has_au_m = true;
                } else {
                  std::memcpy(pst->au_rand_s.data(), r16, 16);
                  pst->has_au_s = true;
                }
              }
            } else if (lmp_op == 12 && pst && decoded->payload.size() >= 5) {
              // LMP_sres (4B response in OTA LSB-first order); ignore ARQ retransmissions
              const uint8_t* s4 = decoded->payload.data() + 1;
              bool dup = false;
              for (int si = 0; si < pst->sres_count; ++si) {
                if (std::memcmp(pst->sres_ota[size_t(si)].data(), s4, 4) == 0) {
                  dup = true;
                  break;
                }
              }
              if (!dup && pst->sres_count < 2) {
                std::memcpy(pst->sres_ota[size_t(pst->sres_count)].data(), s4, 4);
                pst->sres_count++;
              }
            } else if (lmp_op == 16 && pst && decoded->payload.size() >= 2) {
              // LMP_encryption_key_size_req: payload[1] = key size in octets (1..16)
              int ks = int(decoded->payload[1]);
              if (ks >= 1 && ks <= 16) pst->enc_key_size = ks;
            } else if (lmp_op == 17 && pst) {
              // LMP_start_encryption_req: next ACL/LMP packets will be encrypted
              if (decoded->payload.size() >= 17) {
                std::memcpy(pst->en_rand.data(), decoded->payload.data() + 1, 16);
                pst->has_en_rand = true;
              }
              pst->enc_started = true;
              pst->enc_state = EncState::Encrypted;
            } else if ((lmp_op == 18 || (lmp_op == 3 && decoded->payload.size() >= 2 && decoded->payload[1] == 18)) && pst) {
              // LMP_stop_encryption_req or LMP_accepted(LMP_stop_encryption_req)
              pst->enc_started = false;
              enc_now = false;
            }
            if (!enc_now) {
              pkt.enc_state = EncState::Plaintext;
              payload_plaintext = true;
              if (pst && pst->enc_state == EncState::Unknown) pst->enc_state = EncState::Plaintext;
            } else {
              pkt.enc_state = EncState::Encrypted;
              pkt.raw_cipher = decoded->payload;
            }
          } else if (decoded->llid == 2 && !enc_now &&
                     looks_like_bredr_l2cap_plaintext(decoded->payload.data(), decoded->payload.size())) {
            pkt.enc_state = EncState::Plaintext;
            payload_plaintext = true;
            if (pst && pst->enc_state == EncState::Unknown) pst->enc_state = EncState::Plaintext;
          } else if (!enc_now && (decoded->llid == 1 || decoded->llid == 2)) {
            pkt.enc_state = EncState::Plaintext;
            payload_plaintext = true;
            if (pst && pst->enc_state == EncState::Unknown) pst->enc_state = EncState::Plaintext;
          } else {
            pkt.enc_state = EncState::Encrypted;
            pkt.raw_cipher = decoded->payload;
            if (pst) pst->enc_state = EncState::Encrypted;
          }
        } else if (decoded->crc_checked && !decoded->crc_ok && decoded->hec_ok && !decoded->bb_payload.empty()) {
          // HEC valid + CRC fail on ACL payload is the signature of Legacy E0-encrypted payload.
          // Core Spec Vol 2 Part B 搂6.6: E0 encrypts [Payload Header || Payload Body || CRC-16] from byte 0!
          pkt.raw_cipher = decoded->bb_payload;
          if (pst) {
            pst->crc_fail_streak++;
            if (pst->enc_started || pst->crc_fail_streak >= 3) {
              pkt.enc_state = EncState::Encrypted;
              pst->enc_state = EncState::Encrypted;
            }
          }
        }
      }

      char sbuf[128];
      if (decoded->fhs) {
        std::snprintf(sbuf, sizeof(sbuf), "FHS %s LT=%u", decoded->fhs->bd_addr.c_str(), decoded->fhs->lt_addr);
      } else if (decoded->crc_checked) {
        std::snprintf(sbuf, sizeof(sbuf), "%s LT=%u len=%d%s%s",
                      decoded->pkt_name, decoded->lt_addr, decoded->pay_len,
                      (pkt.enc_state == EncState::Encrypted) ? " [Enc]" : "",
                      decoded->crc_ok ? "" : " [CRC ERR]");
      } else {
        std::snprintf(sbuf, sizeof(sbuf), "%s LT=%u", decoded->pkt_name, decoded->lt_addr);
      }
      pkt.summary = sbuf;
      pkt.pcap_data = build_dlt255(p.rf_ch, p.rssi_dbm, p.phy, lap, decoded->uap, decoded->hdr18,
                                   true, decoded->hec_ok, decoded->crc_checked, decoded->crc_ok,
                                   decoded->is_acl, decoded->fec_corrected, decoded->bb_payload,
                                   payload_plaintext, false);
    } else {
      pkt.type_name = (p.phy == Phy::EDR3M) ? "EDR3?" : ((p.phy == Phy::EDR2M) ? "EDR2?" : "BR?");
      pkt.status = PktStatus::Unknown;
      pkt.crc_ok = false;
      pkt.bytes.push_back(uint8_t(hdr18_raw & 0xFF));
      pkt.bytes.push_back(uint8_t((hdr18_raw >> 8) & 0xFF));
      pkt.bytes.push_back(uint8_t((hdr18_raw >> 16) & 0x03));
      pkt.bytes.insert(pkt.bytes.end(), pay_raw.begin(), pay_raw.end());
      char sbuf[96];
      std::snprintf(sbuf, sizeof(sbuf), "LAP=0x%06X (acquiring UAP/CLK6)", lap);
      pkt.summary = sbuf;
      pkt.pcap_data = build_dlt255(p.rf_ch, p.rssi_dbm, p.phy, lap, st_uap, 0,
                                   false, false, false, false, false, 0, pay_raw);
    }

    if (cb_) cb_(std::move(pkt));
  }

  PacketCb cb_;
  double fs_hz_ = kDefaultFs;
  double t0_wall_ = 0.0;

  mutable std::mutex mtx_;
  std::unordered_map<uint32_t, LeConnState> le_conns_;
  std::unordered_map<uint64_t, int> blind_le_votes_;
  std::unordered_map<uint32_t, PiconetState> piconets_;
  std::unordered_map<std::string, DeviceInfo> devices_;
  uint32_t next_link_id_ = 1;
  uint64_t targets_ver_ = 0;
  std::shared_ptr<const KnownTargets> targets_;
};

}  // namespace

std::unique_ptr<ProtocolLayer> make_protocol_layer(ProtocolLayer::PacketCb cb) {
  return std::make_unique<ProtocolLayerImpl>(std::move(cb));
}

}  // namespace rta
