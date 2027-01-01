// Real-time Qualcomm QHS (QBHSL: QHS-P2 / P3 / P4 / P5 / P6) 2 Msps PSK demodulator.
// - 2.000 Msps pi/4-DQPSK (P2, P4) and 8DPSK (P3, P5, P6)
// - 21-tap sps=5 RRC matched filter @ 10 MSps DDC
// - 2nd-order decision-directed carrier tracking + constellation & RMS EVM
// - K=5 rate-1/2 Viterbi FEC decoder (g0=0x19, g1=0x1B) + IEEE 802.3 CRC-32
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
  bool     crc_ok = false;      // true if IEEE 802.3 CRC-32 verified
  int      sym_count = 0;
  std::vector<uint8_t> bytes;   // demodulated payload bytes
  PhyDiag  diag;
};

// K=5 rate-1/2 convolutional Viterbi decoder (g0 = 1+D^3+D^4 = 0x19, g1 = 1+D+D^2+D^4 = 0x1B).
// soft_bits: +/-1.0f soft values (2 per input bit).
std::vector<uint8_t> qhs_viterbi_k5_decode(const std::vector<float>& soft_bits);

// Standard IEEE 802.3 CRC-32 (0x04C11DB7, reflected 0xEDB88320).
uint32_t qhs_crc32(const uint8_t* data, size_t len);

// Attempt to demodulate a 2 MHz wideband QHS burst from 40 MSps complex IQ.
std::optional<QhsResult> demod_qhs_burst(const std::complex<float>* iq40, size_t n,
                                         float off_mhz, double fs_hz,
                                         bool keep_diag, int bw_bins = 2);

}  // namespace rta
