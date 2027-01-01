// Real-time mHDT (4M / 6M / 8M) PSK Demodulator.
// Verified over-the-air mHDT EDR8 framing (4.000 Msps pi/4-DQPSK = 8 Mbps):
//   - 8 us unmodulated CW/AGC preamble (2 Msps)
//   - 16 us invariant 2 Msps access/sync preamble + ~17 us 2 Msps control header
//   - 11-symbol 4 Msps pi/4-DQPSK Sync (1 3 1 3 1 3 3 1 1 1)
//   - 4 Msps pi/4-DQPSK payload (2 bits/sym = 8 Mbps)
//   - 18-symbol all-zero (+pi/4) trailer
#pragma once
#include "core/types.h"
#include <complex>
#include <optional>
#include <vector>

namespace rta {

struct MhdtResult {
  Phy   phy = Phy::MHDT8M;
  int   s_start_40 = 0;        // sample index (40 MSps) of packet onset (~47 us before sync)
  int   s_end_40 = 0;          // sample index (40 MSps) of trailer end
  float cfo_hz = 0.0f;
  float evm_pct = 0.0f;
  float coherence = 0.0f;      // |E[d^4]| quality metric (0..1)
  int   sym_count = 0;         // payload symbol count between sync and trailer
  int   trailer_syms = 0;      // matched all-zero trailer symbol count
  bool  cw_ok = false;         // 8 us CW preamble confirmed
  std::vector<uint8_t> bytes;  // demodulated payload bytes (LSB-first)
  PhyDiag diag;
};

// Demodulate a wideband mHDT burst directly from 40 MSps IQ (NCO + 4 Msps RRC sps=10).
std::optional<MhdtResult> demod_mhdt_burst(const std::complex<float>* iq40, size_t n,
                                           float off_mhz, double fs_hz, bool keep_diag,
                                           int bw_bins = 4);

}  // namespace rta
