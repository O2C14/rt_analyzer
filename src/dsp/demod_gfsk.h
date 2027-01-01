// Synthesized GFSK Demodulator (BLE 1M/2M + Classic BR 1M) combining:
//   - Polyphase 40 -> 8 MSps DDC (0.85 MHz 1M / 1.45 MHz 2M Kaiser LPFs) + 2x BLE 2M upsampler
//   - Amplitude-invariant atan2f FM discriminator
//   - peak/trough midpoint CFO (p90+p10)/2 coarse CFO + balanced frozen Preamble+AA / SW CFO (frozen-payload CFO estimator)
//   - All-8-phase eye-center acquisition
//   - self-normalizing Sign-Transition Gardner CDR self-normalizing Sign-Transition Gardner CDR (zero hang-up, +-250 ppm tracking)
//   - 3-tap FFF + 1-tap DFE 3-tap FFF + 1-tap DFE fallback retry on CRC failure
//   - Blind BLE AA discovery & Blind Classic BCH(64,30) LAP discovery
#pragma once
#include "core/types.h"
#include "dsp/dsp.h"
#include <complex>
#include <vector>

namespace rta {

// Polyphase NCO + 65-tap Kaiser LPF downconversion (40 MSps -> 8 MSps, decim=5)
void downconvert_40_to_8(const std::complex<float>* iq40, size_t n, float off_mhz,
                         bool wide_2m, double fs_hz, std::vector<std::complex<float>>& out8);

// 2x polyphase upsample (8 MSps -> 16 MSps) for BLE 2M (exact 8 sps)
void upsample_2x(const std::vector<std::complex<float>>& in8, std::vector<std::complex<float>>& out16);

// Self-normalizing Sign-Transition Gardner CDR (self-normalizing Sign-Transition Gardner CDR) + optional 3-tap FFF + 1-tap DFE ISI equalizer
struct GfskSampleResult {
  std::vector<uint8_t> bits;
  std::vector<float>   soft;
  float timing_ppm = 0.0f;
};
GfskSampleResult sample_gfsk_cdr(const std::vector<float>& fm, float start_pos, float sps,
                                 float cfo_rad, float fm_amp, size_t n_bits, bool use_dfe = false);

// Demodulate BLE 1M (phy=LE1M, bb8 @ 8 MSps) or BLE 2M (phy=LE2M, bb16 @ 16 MSps)
void demod_ble_burst(const std::vector<std::complex<float>>& bb, int rf_ch, int rf_ch_alias,
                     Phy phy, int64_t burst_s0, double fs_capture, float peak_snr_db,
                     const KnownTargets& targets, const DemodConfig& cfg,
                     std::vector<PhyPacket>& out);

// Classic BR hit produced by GFSK stage (passed to EDR PSK demodulator before emitting BR 1M)
struct ClassicSyncHit {
  int      s_sw0 = 0;            // sample index in 8 MSps bb8 of Sync Word bit 0
  uint32_t lap = 0;
  uint64_t sw64 = 0;
  uint8_t  sw_err = 0;
  bool     blind = false;
  float    cfo_rad_gfsk = 0.0f;
  float    cfo_hz_gfsk = 0.0f;
  float    fm_amp = 0.2f;
  float    sig_pwr = 0.0f;
};

// MATLAB-style continuous-FM matched-filter Access Code timing & data-unbiased CFO refinement
// (ideal BT=0.5 GFSK FM template xcorr + least-squares CFO/amplitude fit over all 64*sps samples)
void refine_classic_ac_sync_cfo(const std::vector<float>& fm, int s_sw0, uint64_t sw64, int sps,
                                int& best_s_sw0, float& cfo_rad, float& fm_amp);

// Find all known + blind Classic BR Sync Words in 8 MSps baseband
void find_classic_sync_hits(const std::vector<std::complex<float>>& bb8,
                            const std::vector<float>& fm, const std::vector<float>& pwr,
                            const KnownTargets& targets, const DemodConfig& cfg,
                            std::vector<ClassicSyncHit>& hits);

}  // namespace rta
