// Synthesized EDR 2M (pi/4-DQPSK) / EDR 3M (8DPSK) PSK Demodulator combining:
//   - 65-tap RRC (alpha=0.4, 8 sps) matched filter
//   - Coarse GFSK CFO pre-derotation (+-150 kHz pull-in)
//   - All-8-phase 11-symbol EDR Sync search with CFO-invariant RRC envelope quality (RRC envelope eye-center sync)
//   - Coherent 10-transition Sync CFO pre-estimator + fine fractional sample-center refinement
//   - 2nd-order PI decision-directed CFO + drift loop (2nd-order PI decision-directed FOT)
//   - Envelope-gated Complex Gardner TED + Early-Late RRC safeguard (RRC envelope eye-center sync / envelope-gated CoC TED)
//   - 16-symbol blind EDR2 vs EDR3 classifier + constellation PhyDiag
#pragma once
#include "core/types.h"
#include <complex>
#include <memory>
#include <optional>
#include <vector>

namespace rta {

// Apply 65-tap RRC (alpha=0.4, sps=8) matched filter to 8 MSps wideband baseband
void apply_rrc_edr(const std::vector<std::complex<float>>& bb8_wide,
                   std::vector<std::complex<float>>& rrc_out);

struct EdrResult {
  Phy   phy = Phy::EDR2M;             // EDR2M or EDR3M
  std::vector<uint8_t> bits;          // raw whitened payload bits (OTA LSB-first order)
  float cfo_hz = 0.0f;
  float timing_ppm = 0.0f;
  float evm_pct = 0.0f;
  int   sym_count = 0;
  std::shared_ptr<PhyDiag> diag;
};

// Try to demodulate EDR 2M / EDR 3M payload following the BR Header at hdr_end_idx in rrc.
std::optional<EdrResult> demod_edr_psk(const std::vector<std::complex<float>>& rrc,
                                       int hdr_end_idx, float cfo_hint_hz, bool keep_diag);

}  // namespace rta
