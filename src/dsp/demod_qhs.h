// Real-time Qualcomm QHS (QBHSL: QHS-P2 / P3 / P4 / P5 / P6) 2 Msps PSK demodulator.
// - Exact 20-sym preamble + 64-sym sync + 6-sym trailer (171717) + 8-sym Mode Header auto-detection
// - Coherent pi/4-QPSK (P2) / 8PSK (P3) and Differential pi/4-DQPSK (P4) / 8DPSK (P5, P6)
// - 21-tap sps=5 RRC matched filter @ 10 MSps DDC
// - K=5 Viterbi FEC (P2 rate 1/2, P3 rate 3/4, P5 rate 5/6) + BT 7-bit whitening + IEEE 802.3 CRC-32
#pragma once
#include "core/types.h"
#include <complex>
#include <cstdint>
#include <optional>
#include <vector>

namespace rta {

struct QhsResult {
  Phy      phy = Phy::QHS_P6;
  int64_t  s_start_40 = 0;      // burst start offset in 40 MSps input buffer
  int64_t  s_end_40 = 0;        // burst end offset in 40 MSps input buffer
  float    cfo_hz = 0.0f;
  float    evm_pct = 0.0f;
  bool     sync_ok = false;     // true iff trailer + 8-sym Mode Header locked
  bool     crc_ok = false;      // true iff IEEE 802.3 CRC-32 verified
  uint32_t sync_hash = 0;       // 32-bit FNV-1a hash of 64-sym sync word
  int      qhs_clk6 = -1;       // matched 6-bit whitening seed (0..63), or -1 if unwhitened/unknown
  uint32_t crc_preload = 0;     // matched 32-bit CRC-32 preload
  int      payload_len = -1;    // parsed 10-bit DataLength when CRC-32 verified
  int      sym_count = 0;
  std::vector<uint8_t> bytes;   // demodulated payload bytes
  PhyDiag  diag;
};

// K=5 rate-1/2 convolutional Viterbi decoder (g0 = 1+D^3+D^4 = 0x19, g1 = 1+D+D^2+D^4 = 0x1B).
// soft_bits: +/-1.0f soft values (2 per input bit).
std::vector<uint8_t> qhs_viterbi_k5_decode(const std::vector<float>& soft_bits);

// Exact QHS K=5 hard-decision Viterbi decoders (zero-tail flushed):
//   P2: rate 1/2 (2 coded bits per input bit, g0=1+D^3+D^4, g1=1+D+D^2+D^4)
//   P3: rate 3/4 (4 coded bits per 3 input bits, punctured at i%3==1)
//   P5: rate 5/6 (6 coded bits per 5 input bits, 3-output at i%5==0 and i%5==2)
std::vector<uint8_t> qhs_viterbi_k5_r12_hard(const std::vector<uint8_t>& coded_bits, int& out_metric);
std::vector<uint8_t> qhs_viterbi_k5_r34_hard(const std::vector<uint8_t>& coded_bits, int& out_metric);
std::vector<uint8_t> qhs_viterbi_k5_r56_hard(const std::vector<uint8_t>& coded_bits, int& out_metric);

// Standard IEEE 802.3 CRC-32 (reflected byte-wise, 0xEDB88320).
uint32_t qhs_crc32(const uint8_t* data, size_t len);

// QHS bit-wise IEEE 802.3 CRC-32 (poly 0x04C11DB7, MSB-first shift, appended MSB->LSB).
uint32_t qhs_crc32_bits(const uint8_t* bits, size_t nbits, uint32_t preload);

// Reverse-solve the 32-bit CRC-32 preload given body_bits and trailing 32-bit rx_crc32_bits.
uint32_t qhs_crc32_reverse_preload(const uint8_t* body_bits, size_t body_len,
                                   const uint8_t* rx_crc32_bits);

// Attempt to demodulate a 2 MHz wideband QHS burst from 40 MSps complex IQ.
// crc_preloads: optional list of connection-specific 32-bit CRC-32 preloads (e.g. 0x00FF0000 ^ LAP).
std::optional<QhsResult> demod_qhs_burst(const std::complex<float>* iq40, size_t n,
                                         float off_mhz, double fs_hz,
                                         bool keep_diag, int bw_bins = 2,
                                         const std::vector<uint32_t>& crc_preloads = {});

}  // namespace rta
