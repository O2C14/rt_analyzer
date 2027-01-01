// Real-time Multi-Rate mHDT (4M / 6M / 8M) PSK Demodulator.
// Verified over-the-air framing:
//   - mHDT 8M (EDR8): 4.000 Msps pi/4-DQPSK (8 Mbps), 8 us CW preamble (-43..-37 us),
//       11-sym 4 Msps EDR Sync (1 3 1 3 1 3 3 1 1 1), payload, 18-sym all-zero (+pi/4) trailer.
//   - mHDT 4M (EDR4): 2.000 Msps pi/4-DQPSK (4 Mbps), 10 us CW preamble (-75..-67 us),
//       11-sym 2 Msps EDR Sync (1 3 1 3 1 3 3 1 1 1), payload, 10-sym all-zero (+pi/4) trailer.
//   - mHDT 6M (EDR6): 2.000 Msps 8DPSK (6 Mbps), CW preamble, 11-sym 2 Msps pi/4-DQPSK EDR Sync,
//       3 bits/sym 8DPSK payload, >=8-sym trailer.
#include "dsp/demod_mhdt.h"
#include <algorithm>
#include <cmath>

namespace rta {

namespace {

constexpr float kPi = 3.14159265358979323846f;
constexpr float kTwoPi = 6.28318530717958647692f;

// 21-tap Root-Raised-Cosine FIR (alpha=0.4, sps=5, span=4 syms)
// Reused for BOTH 4.000 Msps (@ 20 MSps) and 2.000 Msps (@ 10 MSps)!
const std::vector<float>& rrc_taps_sps5() {
  static const std::vector<float> taps = [] {
    const double alpha = 0.4;
    const int sps = 5, span = 4;
    const int n = span * sps + 1;  // 21
    std::vector<float> h(static_cast<size_t>(n));
    double sum = 0.0;
    for (int i = 0; i < n; ++i) {
      double t = (double(i) - double(n - 1) * 0.5) / double(sps);
      double v = 0.0;
      if (std::abs(t) < 1e-12) {
        v = 1.0 - alpha + (4.0 * alpha / M_PI);
      } else if (std::abs(std::abs(4.0 * alpha * t) - 1.0) < 1e-10) {
        v = (alpha / std::sqrt(2.0)) *
            ((1.0 + 2.0 / M_PI) * std::sin(M_PI / (4.0 * alpha)) +
             (1.0 - 2.0 / M_PI) * std::cos(M_PI / (4.0 * alpha)));
      } else {
        double num = std::sin(M_PI * t * (1.0 - alpha)) +
                     4.0 * alpha * t * std::cos(M_PI * t * (1.0 + alpha));
        double den = M_PI * t * (1.0 - (4.0 * alpha * t) * (4.0 * alpha * t));
        v = num / den;
      }
      h[size_t(i)] = float(v);
      sum += v;
    }
    for (auto& x : h) x = float(double(x) / sum);
    return h;
  }();
  return taps;
}

constexpr uint8_t kCycToQuad[4] = {0, 1, 3, 2};
constexpr uint8_t kSyncCyc[10] = {1, 2, 1, 2, 1, 2, 2, 1, 1, 1};
// In 8-sector (0=0, 1=+45, 2=+90, 3=+135, 4=180, 5=-135, 6=-90, 7=-45), EDR Sync is:
constexpr uint8_t kSyncSec8[10] = {3, 5, 3, 5, 3, 5, 5, 3, 3, 3};

constexpr uint8_t kQuadToBits2[4][2] = {{0, 0}, {0, 1}, {1, 0}, {1, 1}};
constexpr uint8_t kP8ToBits3[8][3] = {
  {0, 0, 0}, {0, 0, 1}, {0, 1, 1}, {0, 1, 0},
  {1, 1, 0}, {1, 1, 1}, {1, 0, 1}, {1, 0, 0}
};

inline uint8_t quant_cyc(const std::complex<float>& z) {
  if (z.real() >= 0.0f) return (z.imag() >= 0.0f) ? 0u : 3u;
  return (z.imag() >= 0.0f) ? 1u : 2u;
}

inline uint8_t quant_sec8(const std::complex<float>& z) {
  float a = std::atan2(z.imag(), z.real());
  int s = int(std::llround(a / (kPi * 0.25f))) & 7;
  return uint8_t(s);
}

void apply_rrc_sps5(const std::vector<std::complex<float>>& in,
                    std::vector<std::complex<float>>& out) {
  const auto& h = rrc_taps_sps5();
  const int half = int(h.size()) / 2;  // 10
  const size_t n = in.size();
  out.resize(n);
  for (size_t i = 0; i < n; ++i) {
    float sr = h[size_t(half)] * in[i].real();
    float si = h[size_t(half)] * in[i].imag();
    for (int k = 1; k <= half; ++k) {
      float hk = h[size_t(half - k)];
      if (i >= size_t(k)) {
        sr += hk * in[i - size_t(k)].real();
        si += hk * in[i - size_t(k)].imag();
      }
      if (i + size_t(k) < n) {
        sr += hk * in[i + size_t(k)].real();
        si += hk * in[i + size_t(k)].imag();
      }
    }
    out[i] = {sr, si};
  }
}

bool check_cw_window(const std::vector<std::complex<float>>& rrc, int sync_samp,
                     int samps_per_us, int us_lo, int us_hi) {
  int i0 = sync_samp - us_lo * samps_per_us;
  int i1 = sync_samp - us_hi * samps_per_us;
  if (i0 < 0 || i1 <= i0 + 4 || i1 >= int(rrc.size()) - 2) return false;
  std::complex<float> cw_acc(0.0f, 0.0f);
  int fcnt = 0;
  int step = std::max(1, samps_per_us / 10);
  for (int i = i0; i < i1; i += step) {
    auto d = rrc[size_t(i + step)] * std::conj(rrc[size_t(i)]);
    float m = std::abs(d);
    if (m > 1e-6f) { cw_acc += d / m; ++fcnt; }
  }
  return (fcnt >= 6 && (std::abs(cw_acc) / float(fcnt)) > 0.85f);
}

// Generic pi/4-DQPSK mHDT demodulator for either 4.000 Msps (fs_rrc=20M, phy=MHDT8M)
// or 2.000 Msps (fs_rrc=10M, phy=MHDT4M), both with sps=5!
std::optional<MhdtResult> try_demod_pi4(const std::vector<std::complex<float>>& rrc,
                                        const std::vector<float>& env,
                                        int b0, int b1, int samps_per_us, int decim_to_40,
                                        double fs_rrc, Phy phy, int min_tr, int nom_tr,
                                        int cw_lo_us, int cw_hi_us, int pre_us,
                                        size_t n40, bool keep_diag) {
  const int sps = 5;
  const int n_rrc = int(rrc.size());
  int body0 = std::min(b1 - 20 * sps, b0 + (pre_us + 10) * samps_per_us);
  int body1 = std::max(body0 + 20 * sps, b1 - 12 * samps_per_us);
  if (body0 < sps || body1 > n_rrc || body1 - body0 < 20 * sps) return std::nullopt;

  int best_ph = 0;
  float best_c4 = -1.0f;
  std::complex<float> best_sum4(0.0f, 0.0f);
  for (int ph = 0; ph < sps; ++ph) {
    std::complex<float> acc(0.0f, 0.0f);
    int cnt = 0;
    for (int p = body0 + ph + sps; p < body1; p += sps) {
      auto d = rrc[size_t(p)] * std::conj(rrc[size_t(p - sps)]);
      float mag = std::abs(d);
      if (mag < 1e-6f) continue;
      auto u = d / mag;
      auto u2 = u * u;
      acc += u2 * u2;
      ++cnt;
    }
    if (cnt < 15) continue;
    float c4 = std::abs(acc) / float(cnt);
    if (c4 > best_c4) {
      best_c4 = c4;
      best_ph = ph;
      best_sum4 = acc;
    }
  }
  if (best_c4 < 0.50f) return std::nullopt;

  float cfo_rad_sym = std::atan2(-best_sum4.imag(), -best_sum4.real()) * 0.25f;
  std::complex<float> rot_cfo(std::cos(-cfo_rad_sym), std::sin(-cfo_rad_sym));

  int s_min = std::max(sps, b0 + 10 * samps_per_us);
  int rem = ((body0 + best_ph) - s_min) % sps;
  if (rem < 0) rem += sps;
  s_min += rem;
  int s_max = std::min(n_rrc - 1, b1 + 8 * samps_per_us);
  int n_syms = (s_max - s_min) / sps;
  if (n_syms < 40) return std::nullopt;

  std::vector<uint8_t> csyms(static_cast<size_t>(n_syms));
  std::vector<std::complex<float>> dvals(static_cast<size_t>(n_syms));
  for (int k = 0; k < n_syms; ++k) {
    int p = s_min + k * sps;
    auto z = rrc[size_t(p)] * std::conj(rrc[size_t(p - sps)]) * rot_cfo;
    dvals[size_t(k)] = z;
    csyms[size_t(k)] = quant_cyc(z);
  }

  int search_end = std::min(n_syms - 25, 360);
  int best_sync = -1;
  int best_rot = 0;
  int best_err = 99;
  for (int k = 0; k < search_end; ++k) {
    for (int rot = 0; rot < 4; ++rot) {
      int err = 0;
      for (int m = 0; m < 10; ++m) {
        if (((csyms[size_t(k + m)] - rot) & 3) != kSyncCyc[m]) {
          if (++err > 1) break;
        }
      }
      if (err < best_err) {
        best_err = err;
        best_sync = k;
        best_rot = rot;
        if (best_err == 0) break;
      }
    }
    if (best_err == 0) break;
  }
  if (best_sync < 0) return std::nullopt;

  static constexpr float kRotRad[4] = {0.0f, -kPi * 0.5f, kPi, kPi * 0.5f};
  static constexpr float kRotStep[4] = {0.0f, +1.0f, 0.0f, -1.0f};
  std::complex<float> rot_q(std::cos(kRotRad[best_rot]), std::sin(kRotRad[best_rot]));
  double sym_rate = fs_rrc / double(sps);
  float cfo_hz = float(double(cfo_rad_sym) * sym_rate / double(kTwoPi) + double(kRotStep[best_rot]) * sym_rate * 0.25);

  // CFO-invariant CW preamble verification
  int sync_samp = s_min + best_sync * sps;
  bool cw_ok = check_cw_window(rrc, sync_samp, samps_per_us, cw_lo_us, cw_hi_us);
  if (!cw_ok) return std::nullopt;

  float sync_dmag = 0.0f;
  for (int m = 0; m < 10; ++m) sync_dmag += std::abs(dvals[size_t(best_sync + m)]);
  float min_tr_mag = 0.20f * (sync_dmag * 0.1f);

  const int pay_start = best_sync + 10;
  int tr_start = -1, tr_len = 0;
  for (int k = pay_start + 16; k <= n_syms - min_tr; ++k) {
    int run = 0;
    while (k + run < n_syms) {
      auto z = dvals[size_t(k + run)] * rot_q;
      if (std::abs(z) >= min_tr_mag && quant_cyc(z) == 0u) ++run;
      else break;
    }
    if (run >= min_tr) {
      tr_start = k;
      tr_len = run;
      break;
    }
  }

  int pay_syms = (tr_start > pay_start) ? (tr_start - pay_start) : (n_syms - pay_start);
  if (tr_start > pay_start && tr_len > nom_tr) {
    int rem4 = (4 - (pay_syms & 3)) & 3;
    if (rem4 > 0 && tr_len - rem4 >= min_tr) {
      pay_syms += rem4;
      tr_len -= rem4;
    }
  }
  if (pay_syms < 16) return std::nullopt;
  if (tr_len < min_tr) return std::nullopt;
  if (phy == Phy::MHDT4M && best_err > 0) return std::nullopt;

  int n_bytes = pay_syms / 4;
  pay_syms = n_bytes * 4;

  MhdtResult res;
  res.phy = phy;
  res.s_start_40 = std::max(0, (sync_samp - pre_us * samps_per_us) * decim_to_40);
  res.s_end_40 = std::min(int(n40), (sync_samp + (10 + pay_syms + std::max(tr_len, nom_tr)) * sps) * decim_to_40);
  res.cfo_hz = cfo_hz;
  res.coherence = best_c4;
  res.sym_count = pay_syms;
  res.trailer_syms = tr_len;
  res.cw_ok = true;
  res.bytes.resize(static_cast<size_t>(n_bytes), 0);

  double mag_sum = 0.0;
  for (int k = 0; k < pay_syms; ++k) mag_sum += std::abs(dvals[size_t(pay_start + k)]);
  float inv_mag = (mag_sum > 1e-6) ? float(double(pay_syms) / mag_sum) : 1.0f;

  double evm_err_sq = 0.0, evm_ref_sq = 0.0;
  if (keep_diag) {
    res.diag.fs_hz = float(fs_rrc);
    res.diag.sps = float(sps);
    res.diag.constellation.reserve(static_cast<size_t>(std::min(pay_syms, 512)));
  }

  static constexpr float kIdealCycAng[4] = {kPi * 0.25f, kPi * 0.75f, -kPi * 0.75f, -kPi * 0.25f};
  for (int k = 0; k < pay_syms; ++k) {
    auto z = dvals[size_t(pay_start + k)] * rot_q * inv_mag;
    uint8_t cyc = quant_cyc(z);
    uint8_t quad = kCycToQuad[cyc];
    float ia = kIdealCycAng[cyc];
    float dr = z.real() - std::cos(ia);
    float di = z.imag() - std::sin(ia);
    evm_err_sq += double(dr * dr + di * di);
    evm_ref_sq += 1.0;

    if (keep_diag && k < 512) res.diag.constellation.push_back({z.real(), z.imag()});

    int bit_idx = k * 2;
    res.bytes[size_t(bit_idx >> 3)] |= uint8_t(kQuadToBits2[quad][0] << (bit_idx & 7));
    res.bytes[size_t((bit_idx + 1) >> 3)] |= uint8_t(kQuadToBits2[quad][1] << ((bit_idx + 1) & 7));
  }
  res.evm_pct = (evm_ref_sq > 0.0) ? float(100.0 * std::sqrt(evm_err_sq / evm_ref_sq)) : 0.0f;
  if (res.evm_pct > 22.0f) return std::nullopt;

  if (keep_diag) {
    int d0 = res.s_start_40 / decim_to_40;
    int d1 = std::min(n_rrc, res.s_end_40 / decim_to_40);
    int stride = std::max(1, (d1 - d0) / 1024);
    for (int i = d0; i + 1 < d1; i += stride) {
      auto d = rrc[size_t(i + 1)] * std::conj(rrc[size_t(i)]);
      res.diag.fm.push_back(std::atan2(d.imag(), d.real()) * float(fs_rrc) / kTwoPi);
      res.diag.mag.push_back(env[size_t(i)]);
    }
    res.diag.sym_start_idx = (sync_samp - d0) / stride;
  }
  return res;
}

// 2.000 Msps 8DPSK (mHDT 6M = 6 Mbps) demodulator @ 10 MSps (sps=5)
std::optional<MhdtResult> try_demod_8dpsk_2m(const std::vector<std::complex<float>>& rrc,
                                             const std::vector<float>& env,
                                             int b0, int b1, size_t n40, bool keep_diag) {
  const int sps = 5;
  const int samps_per_us = 10;
  const int decim_to_40 = 4;
  const double fs_rrc = 10e6;
  const int n_rrc = int(rrc.size());

  int body0 = std::min(b1 - 20 * sps, b0 + 90 * samps_per_us);
  int body1 = std::max(body0 + 20 * sps, b1 - 12 * samps_per_us);
  if (body0 < sps || body1 > n_rrc || body1 - body0 < 20 * sps) return std::nullopt;

  int best_ph = 0;
  float best_c8 = -1.0f;
  float best_c4_at_ph = 0.0f;
  std::complex<float> best_sum8(0.0f, 0.0f);
  for (int ph = 0; ph < sps; ++ph) {
    std::complex<float> acc4(0.0f, 0.0f), acc8(0.0f, 0.0f);
    int cnt = 0;
    for (int p = body0 + ph + sps; p < body1; p += sps) {
      auto d = rrc[size_t(p)] * std::conj(rrc[size_t(p - sps)]);
      float mag = std::abs(d);
      if (mag < 1e-6f) continue;
      auto u = d / mag;
      auto u2 = u * u;
      auto u4 = u2 * u2;
      acc4 += u4;
      acc8 += u4 * u4;
      ++cnt;
    }
    if (cnt < 15) continue;
    float c8 = std::abs(acc8) / float(cnt);
    if (c8 > best_c8) {
      best_c8 = c8;
      best_c4_at_ph = std::abs(acc4) / float(cnt);
      best_ph = ph;
      best_sum8 = acc8;
    }
  }
  // 8DPSK has high |E[d^8]| and low |E[d^4]| (pi/4-DQPSK has high |E[d^4]|)
  if (best_c8 < 0.50f || best_c4_at_ph > 0.35f) return std::nullopt;

  float cfo_rad_sym = std::atan2(best_sum8.imag(), best_sum8.real()) * 0.125f;
  std::complex<float> rot_cfo(std::cos(-cfo_rad_sym), std::sin(-cfo_rad_sym));

  int s_min = std::max(sps, b0 + 10 * samps_per_us);
  int rem = ((body0 + best_ph) - s_min) % sps;
  if (rem < 0) rem += sps;
  s_min += rem;
  int s_max = std::min(n_rrc - 1, b1 + 8 * samps_per_us);
  int n_syms = (s_max - s_min) / sps;
  if (n_syms < 40) return std::nullopt;

  std::vector<uint8_t> s8(static_cast<size_t>(n_syms));
  std::vector<std::complex<float>> dvals(static_cast<size_t>(n_syms));
  for (int k = 0; k < n_syms; ++k) {
    int p = s_min + k * sps;
    auto z = rrc[size_t(p)] * std::conj(rrc[size_t(p - sps)]) * rot_cfo;
    dvals[size_t(k)] = z;
    s8[size_t(k)] = quant_sec8(z);
  }

  // Search 8-sector pi/4-DQPSK EDR Sync (3 5 3 5 3 5 5 3 3 3) across all 8 rotations (+-1 MHz pull-in)
  int search_end = std::min(n_syms - 25, 360);
  int best_sync = -1, best_rot = 0, best_err = 99;
  for (int k = 0; k < search_end; ++k) {
    for (int rot = 0; rot < 8; ++rot) {
      int err = 0;
      for (int m = 0; m < 10; ++m) {
        if (((s8[size_t(k + m)] - rot) & 7) != kSyncSec8[m]) {
          if (++err > 1) break;
        }
      }
      if (err < best_err) {
        best_err = err;
        best_sync = k;
        best_rot = rot;
        if (best_err == 0) break;
      }
    }
    if (best_err == 0) break;
  }
  if (best_sync < 0) return std::nullopt;

  float rot_ang = -float(best_rot) * (kPi * 0.25f);
  std::complex<float> rot_q(std::cos(rot_ang), std::sin(rot_ang));
  int signed_rot = (best_rot <= 4) ? best_rot : (best_rot - 8);
  float cfo_hz = float(double(cfo_rad_sym) * 2e6 / double(kTwoPi) + double(signed_rot) * 250e3);

  int sync_samp = s_min + best_sync * sps;
  bool cw_ok = check_cw_window(rrc, sync_samp, samps_per_us, 75, 67) ||
               check_cw_window(rrc, sync_samp, samps_per_us, 43, 37);
  if (!cw_ok) return std::nullopt;

  float sync_dmag = 0.0f;
  for (int m = 0; m < 10; ++m) sync_dmag += std::abs(dvals[size_t(best_sync + m)]);
  float min_tr_mag = 0.20f * (sync_dmag * 0.1f);

  const int pay_start = best_sync + 10;
  int tr_start = -1, tr_len = 0;
  for (int k = pay_start + 16; k <= n_syms - 8; ++k) {
    int run = 0;
    while (k + run < n_syms) {
      auto z = dvals[size_t(k + run)] * rot_q;
      uint8_t sc = quant_sec8(z);
      if (std::abs(z) >= min_tr_mag && (sc == 0u || sc == 1u)) ++run;
      else break;
    }
    if (run >= 8) {
      tr_start = k;
      tr_len = run;
      break;
    }
  }
  if (tr_len < 8 && best_c8 < 0.80f) return std::nullopt;

  int pay_syms = (tr_start > pay_start) ? (tr_start - pay_start) : (n_syms - pay_start);
  if (tr_start > pay_start && tr_len > 10) {
    // Snap to 8-symbol boundary (8 syms * 3 bits = 24 bits = 3 bytes)
    int rem8 = (8 - (pay_syms & 7)) & 7;
    if (rem8 > 0 && tr_len - rem8 >= 8) {
      pay_syms += rem8;
      tr_len -= rem8;
    }
  }
  if (pay_syms < 16) return std::nullopt;
  int n_bytes = (pay_syms * 3) / 8;

  MhdtResult res;
  res.phy = Phy::MHDT6M;
  res.s_start_40 = std::max(0, (sync_samp - 83 * samps_per_us) * decim_to_40);
  res.s_end_40 = std::min(int(n40), (sync_samp + (10 + pay_syms + std::max(tr_len, 10)) * sps) * decim_to_40);
  res.cfo_hz = cfo_hz;
  res.coherence = best_c8;
  res.sym_count = pay_syms;
  res.trailer_syms = tr_len;
  res.cw_ok = true;
  res.bytes.resize(static_cast<size_t>(n_bytes), 0);

  double mag_sum = 0.0;
  for (int k = 0; k < pay_syms; ++k) mag_sum += std::abs(dvals[size_t(pay_start + k)]);
  float inv_mag = (mag_sum > 1e-6) ? float(double(pay_syms) / mag_sum) : 1.0f;

  double evm_err_sq = 0.0, evm_ref_sq = 0.0;
  if (keep_diag) {
    res.diag.fs_hz = float(fs_rrc);
    res.diag.sps = float(sps);
    res.diag.constellation.reserve(static_cast<size_t>(std::min(pay_syms, 512)));
  }

  for (int k = 0; k < pay_syms; ++k) {
    auto z = dvals[size_t(pay_start + k)] * rot_q * inv_mag;
    uint8_t sc = quant_sec8(z);
    float ia = float(sc) * (kPi * 0.25f);
    float dr = z.real() - std::cos(ia);
    float di = z.imag() - std::sin(ia);
    evm_err_sq += double(dr * dr + di * di);
    evm_ref_sq += 1.0;

    if (keep_diag && k < 512) res.diag.constellation.push_back({z.real(), z.imag()});

    int bit_idx = k * 3;
    for (int b = 0; b < 3; ++b) {
      int bi = bit_idx + b;
      if ((bi >> 3) < n_bytes) {
        res.bytes[size_t(bi >> 3)] |= uint8_t(kP8ToBits3[sc][b] << (bi & 7));
      }
    }
  }
  res.evm_pct = (evm_ref_sq > 0.0) ? float(100.0 * std::sqrt(evm_err_sq / evm_ref_sq)) : 0.0f;
  if (res.evm_pct > 22.0f) return std::nullopt;

  if (keep_diag) {
    int d0 = res.s_start_40 / decim_to_40;
    int d1 = std::min(n_rrc, res.s_end_40 / decim_to_40);
    int stride = std::max(1, (d1 - d0) / 1024);
    for (int i = d0; i + 1 < d1; i += stride) {
      auto d = rrc[size_t(i + 1)] * std::conj(rrc[size_t(i)]);
      res.diag.fm.push_back(std::atan2(d.imag(), d.real()) * float(fs_rrc) / kTwoPi);
      res.diag.mag.push_back(env[size_t(i)]);
    }
    res.diag.sym_start_idx = (sync_samp - d0) / stride;
  }
  return res;
}

}  // namespace

std::optional<MhdtResult> demod_mhdt_burst(const std::complex<float>* iq40, size_t n,
                                           float off_mhz, double fs_hz, bool keep_diag,
                                           int bw_bins) {
  if (n < size_t(80 * 40)) return std::nullopt;

  // 1. NCO downconvert 40 MSps -> 20 MSps (2x boxcar decimation)
  const size_t n20 = n / 2;
  std::vector<std::complex<float>> bb20(n20);
  const double dphi = -2.0 * M_PI * (double(off_mhz) * 1e6) / fs_hz;
  const float cd = float(std::cos(dphi));
  const float sd = float(std::sin(dphi));
  float cr = 1.0f, ci = 0.0f;
  for (size_t i = 0; i < n20; ++i) {
    float x0r = iq40[2 * i].real(),     x0i = iq40[2 * i].imag();
    float y0r = x0r * cr - x0i * ci,    y0i = x0r * ci + x0i * cr;
    float ncr = cr * cd - ci * sd,      nci = cr * sd + ci * cd;
    cr = ncr; ci = nci;

    float x1r = iq40[2 * i + 1].real(), x1i = iq40[2 * i + 1].imag();
    float y1r = x1r * cr - x1i * ci,    y1i = x1r * ci + x1i * cr;
    ncr = cr * cd - ci * sd;            nci = cr * sd + ci * cd;
    cr = ncr; ci = nci;

    bb20[i] = {0.5f * (y0r + y1r), 0.5f * (y0i + y1i)};
    if ((i & 511u) == 511u) {
      float inv = 1.0f / std::sqrt(cr * cr + ci * ci);
      cr *= inv; ci *= inv;
    }
  }

  // 2. Try 4.000 Msps pi/4-DQPSK (mHDT 8M) when bw_bins >= 4
  if (bw_bins >= 4) {
  std::vector<std::complex<float>> rrc20;
  apply_rrc_sps5(bb20, rrc20);
  std::vector<float> env20(n20);
  float max_e20 = 0.0f;
  for (size_t i = 0; i < n20; ++i) {
    float e = std::abs(rrc20[i]);
    env20[i] = e;
    if (e > max_e20) max_e20 = e;
  }
  if (max_e20 < 10.0f) return std::nullopt;
  int b0_20 = -1, b1_20 = -1;
  float thr20 = 0.35f * max_e20;
  for (int i = 0; i < int(n20); ++i) if (env20[size_t(i)] > thr20) { b0_20 = i; break; }
  for (int i = int(n20) - 1; i >= 0; --i) if (env20[size_t(i)] > thr20) { b1_20 = i; break; }
  if (b0_20 >= 0 && b1_20 - b0_20 >= 65 * 20) {
    auto r8 = try_demod_pi4(rrc20, env20, b0_20, b1_20, /*samps_per_us=*/20, /*decim=*/2,
                            fs_hz * 0.5, Phy::MHDT8M, /*min_tr=*/12, /*nom_tr=*/18,
                            /*cw_lo=*/43, /*cw_hi=*/37, /*pre_us=*/47, n, keep_diag);
    if (r8) return r8;
  }
  }

  // 3. Decimate 20 MSps -> 10 MSps (only for 2 MHz bursts, bw_bins <= 6)
  // (2x boxcar) + 21-tap sps=5 RRC for 2.000 Msps (mHDT 4M / 6M)
  if (n < size_t(120 * 40)) return std::nullopt;
  const size_t n10 = n20 / 2;
  std::vector<std::complex<float>> bb10(n10);
  for (size_t i = 0; i < n10; ++i) {
    bb10[i] = 0.5f * (bb20[2 * i] + bb20[2 * i + 1]);
  }
  std::vector<std::complex<float>> rrc10;
  apply_rrc_sps5(bb10, rrc10);
  std::vector<float> env10(n10);
  float max_e10 = 0.0f;
  for (size_t i = 0; i < n10; ++i) {
    float e = std::abs(rrc10[i]);
    env10[i] = e;
    if (e > max_e10) max_e10 = e;
  }
  if (max_e10 < 10.0f) return std::nullopt;
  int b0_10 = -1, b1_10 = -1;
  float thr10 = 0.35f * max_e10;
  for (int i = 0; i < int(n10); ++i) if (env10[size_t(i)] > thr10) { b0_10 = i; break; }
  for (int i = int(n10) - 1; i >= 0; --i) if (env10[size_t(i)] > thr10) { b1_10 = i; break; }
  if (b0_10 < 0 || b1_10 - b0_10 < 100 * 10) return std::nullopt;

  // 3a. Try mHDT 4M (2.000 Msps pi/4-DQPSK = 4 Mbps)
  auto r4 = try_demod_pi4(rrc10, env10, b0_10, b1_10, /*samps_per_us=*/10, /*decim=*/4,
                          fs_hz * 0.25, Phy::MHDT4M, /*min_tr=*/8, /*nom_tr=*/10,
                          /*cw_lo=*/75, /*cw_hi=*/67, /*pre_us=*/83, n, keep_diag);
  if (r4) return r4;

  // 3b. Try mHDT 6M (2.000 Msps 8DPSK = 6 Mbps)
  return try_demod_8dpsk_2m(rrc10, env10, b0_10, b1_10, n, keep_diag);
}

}  // namespace rta
