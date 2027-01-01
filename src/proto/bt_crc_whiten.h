// Bluetooth BLE & Classic BR/EDR baseband primitives:
//   - BLE whitening, CRC-24 forward/check & exact reverse CRCInit recovery
//   - Classic BCH(64,30) sync word generator, 1-bit error correction & blind LAP hunter
//   - Classic 64-CLK6 whitening, HEC + reverse_uap_from_hec, CRC-16 + reverse_uap_from_crc16
//   - Classic FEC 2/3 Hamming(15,10) encoder/decoder & PERM5 hop kernel
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace rta {

// ---------------------------------------------------------------------------
// BLE Whitening & CRC-24
// ---------------------------------------------------------------------------
const uint8_t* ble_whiten_bits(int ble_ch);   // 2160 bits (0/1) for ble_ch in [0..39]
std::vector<uint8_t> pack_lsb_bytes(const uint8_t* bits, size_t nbits);
void ble_dewhiten_to_bytes(const uint8_t* bits, size_t nbits, int ble_ch, std::vector<uint8_t>& out);

// Compute 3-byte OTA BLE CRC-24 over pdu (without CRC) using 24-bit crc_init.
std::array<uint8_t, 3> ble_crc24_bytes(const uint8_t* pdu, size_t pdu_len, uint32_t crc_init);
bool ble_crc24_check(const uint8_t* pdu_with_crc, size_t total_len, uint32_t crc_init);
// Exact inverse CRC-24: recover 24-bit crc_init from a complete dewhitened PDU+CRC (>= 5 bytes).
uint32_t ble_crc24_reverse_init(const uint8_t* pdu_with_crc, size_t total_len);

// Check Core Spec Vol 6B §2.1.2 Access Address validity rules (for blind BLE AA discovery).
bool ble_aa_is_valid_data(uint32_t aa);

// ---------------------------------------------------------------------------
// Classic BR/EDR BCH(64,30) Sync Word & Blind LAP Hunter
// ---------------------------------------------------------------------------
constexpr uint64_t kBtBchPoly = 0x585713DA9ULL;
constexpr uint64_t kBtPn64    = 0x83848D96BBCC54FCULL;
constexpr uint32_t kGiacLap   = 0x9E8B33u;
constexpr uint32_t kLiacLap   = 0x9E8B00u;

uint64_t bt_lap_to_sync_word(uint32_t lap);
inline uint32_t bt_sync_hi32_to_lap(uint32_t sw_hi32) { return (sw_hi32 >> 2) & 0xFFFFFFu; }
uint64_t bt_bch_syndrome64(uint64_t sw64);

struct BchHit {
  size_t   start_bit = 0;
  size_t   end_bit = 0;
  uint32_t lap = 0;
  uint64_t sync_word = 0;
  uint8_t  err_bits = 0;
};

bool bt_validate_sync_word(uint64_t sw64, bool allow_1bit, uint32_t& lap_out,
                           uint64_t& corrected_sw, uint8_t& err_bits);
std::vector<BchHit> bt_blind_find_laps(const uint8_t* bits, size_t nbits, bool allow_1bit = true);

// ---------------------------------------------------------------------------
// Classic Whitening, HEC, CRC-16, FEC 2/3, FHS, Hop Kernel
// ---------------------------------------------------------------------------
uint32_t bt_dewhiten_hdr18(uint32_t hdr18_raw, int clk6);
std::vector<uint8_t> bt_dewhiten_payload(const uint8_t* raw, size_t n, int clk6, int bit_offset = 18);

uint8_t bt_compute_hec(uint16_t hdr10, uint8_t uap);
uint8_t bt_reverse_uap_from_hec(uint16_t hdr10, uint8_t hec8_ota);

std::array<uint8_t, 2> bt_compute_crc16(const uint8_t* data, size_t len, uint8_t uap);
std::optional<uint8_t> bt_reverse_uap_from_crc16(const uint8_t* data_with_crc, size_t len);

std::vector<uint8_t> bt_encode_fec23(const uint8_t* data, size_t len);
std::vector<uint8_t> bt_decode_fec23(const uint8_t* raw, size_t len, int& corrected_out, size_t max_out_bytes = 260);

struct BrTypeInfo {
  const char* br_name;
  const char* edr_name;
  bool br_fec23;
  bool br_2b_hdr;
  bool is_acl_or_fhs;
};
BrTypeInfo bt_get_type_info(uint8_t ptype);

struct FhsInfo {
  std::string bd_addr;
  uint16_t nap = 0;
  uint8_t  uap = 0;
  uint32_t lap = 0;
  uint32_t cod = 0;
  uint8_t  lt_addr = 0;
  uint32_t clk27 = 0;
};
std::optional<FhsInfo> bt_parse_fhs(const uint8_t* pay18, size_t len);

int bt_hop_channel(uint32_t clk27, uint8_t uap, uint32_t lap, const std::vector<int>* afh_channels = nullptr);

}  // namespace rta
