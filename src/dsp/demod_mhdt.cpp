// Real-time mHDT (4M / 6M / 8M) PSK Demodulator.
// Verified over-the-air mHDT EDR8 framing (4.000 Msps pi/4-DQPSK = 8 Mbps):
//   - 8 us unmodulated CW/AGC preamble (2 Msps)
//   - 16 us invariant 2 Msps access/sync preamble + ~17 us 2 Msps control header
//   - 11-symbol 4 Msps pi/4-DQPSK Sync (1 3 1 3 1 3 3 1 1 1)
//   - 4 Msps pi/4-DQPSK payload (2 bits/sym = 8 Mbps)
//   - 18-symbol all-zero (+pi/4) trailer
#include "dsp/demod_mhdt.h"
#include <algorithm>
#include <cmath>

namespace rta {

namespace {

constexpr float kPi = 3.14159265358979323846f;
constexpr float kTwoPi = 6.28318530717958647692f;

// 21-tap Root-Raised-Cosine FIR (alpha=0.4, sps=5 @ 20 MSps -> 4.000 Msps, span=4 syms)
const std::vector<float>& rrc_taps_4m_20() {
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

// Cyclic phase index: 0->+45, 1->+135, 2->-135, 3->-45
// Convert quadrant code (0=+45, 1=+135, 2=-45, 3=-135) <-> cyclic index (0,1,2,3)
constexpr uint8_t kQuadToCyc[4] = {0, 1, 3, 2};
constexpr uint8_t kCycToQuad[4] = {0, 1, 3, 2};
// 10 differential transitions of 11-symbol EDR/mHDT Sync in cyclic order:
// quad: {1, 3, 1, 3, 1, 3, 3, 1, 1, 1} -> cyc: {1, 2, 1, 2, 1, 2, 2, 1, 1, 1}
constexpr uint8_t kSyncCyc[10] = {1, 2, 1, 2, 1, 2, 2, 1, 1, 1};
// Quadrant encoding -> Gray dibits: 0(+45)->{0,0}, 1(+135)->{0,1}, 2(-45)->{1,0}, 3(-135)->{1,1}
constexpr uint8_t kQuadToBits2[4][2] = {{0, 0}, {0, 1}, {1, 0}, {1, 1}};

inline uint8_t quant_cyc(const std::complex<float>& z) {
  if (z.real() >= 0.0f) return (z.imag() >= 0.0f) ? 0u : 3u;
  return (z.imag() >= 0.0f) ? 1u : 2u;
}

}  // namespace

std::optional<MhdtResult> demod_mhdt_burst(const std::complex<float>* iq40, size_t n,
                                           float off_mhz, double fs_hz, bool keep_diag) {
  if (n < size_t(80 * 40)) return std::nullopt;  // need at least 80 us

  // 1. NCO downconvert 40 MSps -> 20 MSps (2x average decimation, sps=5 @ 4.000 Msps)
  const size_t n20 = n / 2;
  const int sps = 5;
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
      cr *= inv;
      ci *= inv;
    }
  }

  // 2. Apply symmetric 21-tap 4 Msps RRC matched filter @ 20 MSps (10 mults/sample -> 4x faster!)
  const auto& h = rrc_taps_4m_20();
  const int half = int(h.size()) / 2;  // 10
  std::vector<std::complex<float>> rrc(n20);
  for (size_t i = 0; i < n20; ++i) {
    float sr = h[size_t(half)] * bb20[i].real();
    float si = h[size_t(half)] * bb20[i].imag();
    for (int k = 1; k <= half; ++k) {
      float hk = h[size_t(half - k)];
      if (i >= size_t(k)) {
        sr += hk * bb20[i - size_t(k)].real();
        si += hk * bb20[i - size_t(k)].imag();
      }
      if (i + size_t(k) < n20) {
        sr += hk * bb20[i + size_t(k)].real();
        si += hk * bb20[i + size_t(k)].imag();
      }
    }
    rrc[i] = {sr, si};
  }

  // 3. Rough burst active window [b0, b1] @ 20 MSps (20 samples/us)
  std::vector<float> env(n20);
  float max_e = 0.0f;
  for (size_t i = 0; i < n20; ++i) {
    float e = std::abs(rrc[i]);
    env[i] = e;
    if (e > max_e) max_e = e;
  }
  if (max_e < 10.0f) return std::nullopt;
  float thr = 0.35f * max_e;
  int b0 = -1, b1 = -1;
  for (int i = 0; i < int(n20); ++i) {
    if (env[size_t(i)] > thr) { b0 = i; break; }
  }
  for (int i = int(n20) - 1; i >= 0; --i) {
    if (env[size_t(i)] > thr) { b1 = i; break; }
  }
  if (b0 < 0 || b1 - b0 < 65 * 20) return std::nullopt;

  // 4. All-5-phase 4th-power coherence |E[d^4]| & CFO on body [b0+55us, b1-12us]
  int body0 = std::min(b1 - 20 * sps, b0 + 55 * 20);
  int body1 = std::max(body0 + 20 * sps, b1 - 12 * 20);
  if (body1 - body0 < 20 * sps) return std::nullopt;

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
      auto u4 = u2 * u2;
      acc += u4;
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
  if (best_c4 < 0.45f) return std::nullopt;

  float cfo_rad_sym = std::atan2(-best_sum4.imag(), -best_sum4.real()) * 0.25f;
  std::complex<float> rot_cfo(std::cos(-cfo_rad_sym), std::sin(-cfo_rad_sym));

  // 5. Demodulate differential symbols at best_ph across [b0+10us, b1+8us]
  int s_min = std::max(sps, b0 + 10 * 20);
  int rem = ((body0 + best_ph) - s_min) % sps;
  if (rem < 0) rem += sps;
  s_min += rem;
  int s_max = std::min(int(n20) - 1, b1 + 8 * 20);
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

  // Search 10-trans Sync across ALL 4 cyclic quadrant rotations (0, +90, 180, -90 deg)!
  // This gives +-2.0 MHz frequency pull-in when BurstDetector's bin is off by +-1 MHz!
  int search_end = std::min(n_syms - 25, 340);
  int best_sync = -1;
  int best_rot = 0;  // cyclic shift (0..3) to subtract from csyms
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

  // Apply the quadrant rotation correction (each +1 cyclic step = +pi/2 = +1.000 MHz!)
  static constexpr float kRotRad[4] = {0.0f, -kPi * 0.5f, kPi, kPi * 0.5f};
  static constexpr float kRotMhz[4] = {0.0f, +1.0f, 0.0f, -1.0f};
  std::complex<float> rot_q(std::cos(kRotRad[best_rot]), std::sin(kRotRad[best_rot]));
  float cfo_hz = cfo_rad_sym * float((fs_hz * 0.5) / double(sps)) / kTwoPi + kRotMhz[best_rot] * 1e6f;

  // Average differential magnitude over Sync to separate live RF trailer from post-burst silence
  float sync_dmag = 0.0f;
  for (int m = 0; m < 10; ++m) sync_dmag += std::abs(dvals[size_t(best_sync + m)]);
  sync_dmag *= 0.1f;
  float min_tr_mag = 0.20f * sync_dmag;

  // 6. Locate all-zero (+pi/4, cyclic=0) trailer after payload
  const int pay_start = best_sync + 10;
  int tr_start = -1;
  int tr_len = 0;
  for (int k = pay_start + 16; k <= n_syms - 10; ++k) {
    int run = 0;
    while (k + run < n_syms) {
      auto z = dvals[size_t(k + run)] * rot_q;
      if (std::abs(z) >= min_tr_mag && quant_cyc(z) == 0u) ++run;
      else break;
    }
    if (run >= 12) {
      tr_start = k;
      tr_len = run;
      break;
    }
  }

  int pay_syms = (tr_start > pay_start) ? (tr_start - pay_start) : (n_syms - pay_start);
  if (tr_start > pay_start && tr_len > 18) {
    int rem4 = (4 - (pay_syms & 3)) & 3;
    if (rem4 > 0 && tr_len - rem4 >= 16) {
      pay_syms += rem4;
      tr_len -= rem4;
    }
  }
  if (pay_syms < 16) return std::nullopt;
  int n_bytes = pay_syms / 4;
  pay_syms = n_bytes * 4;

  if (tr_len < 12 && best_c4 < 0.80f) return std::nullopt;

  // 7. Demodulate payload bytes + compute RMS EVM %
  MhdtResult res;
  res.phy = Phy::MHDT8M;
  int sync_samp20 = s_min + best_sync * sps;
  res.s_start_40 = std::max(0, (sync_samp20 - 47 * 20) * 2);
  res.s_end_40 = std::min(int(n), (sync_samp20 + (10 + pay_syms + std::max(tr_len, 18)) * sps) * 2);
  res.cfo_hz = cfo_hz;
  res.coherence = best_c4;
  res.sym_count = pay_syms;
  res.trailer_syms = tr_len;

  if (sync_samp20 >= 44 * 20) {
    // CFO-invariant CW coherence over the 8 us CW preamble: |E[d/|d|]| > 0.85 regardless of +-1 MHz bin offset!
    std::complex<float> cw_acc(0.0f, 0.0f);
    int fcnt = 0;
    for (int i = sync_samp20 - 43 * 20; i < sync_samp20 - 37 * 20; i += 2) {
      auto d = rrc[size_t(i + 2)] * std::conj(rrc[size_t(i)]);
      float m = std::abs(d);
      if (m > 1e-6f) { cw_acc += d / m; ++fcnt; }
    }
    res.cw_ok = (fcnt > 0 && (std::abs(cw_acc) / float(fcnt)) > 0.85f);
  }

  res.bytes.resize(static_cast<size_t>(n_bytes), 0);
  double evm_err_sq = 0.0;
  double evm_ref_sq = 0.0;
  if (keep_diag) {
    res.diag.fs_hz = float(fs_hz * 0.5);
    res.diag.sps = float(sps);
    res.diag.constellation.reserve(static_cast<size_t>(std::min(pay_syms, 512)));
  }

  double mag_sum = 0.0;
  for (int k = 0; k < pay_syms; ++k) mag_sum += std::abs(dvals[size_t(pay_start + k)]);
  float inv_mag = (mag_sum > 1e-6) ? float(double(pay_syms) / mag_sum) : 1.0f;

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

    if (keep_diag && k < 512) {
      res.diag.constellation.push_back({z.real(), z.imag()});
    }

    int bit_idx = k * 2;
    res.bytes[size_t(bit_idx >> 3)] |= uint8_t(kQuadToBits2[quad][0] << (bit_idx & 7));
    res.bytes[size_t((bit_idx + 1) >> 3)] |= uint8_t(kQuadToBits2[quad][1] << ((bit_idx + 1) & 7));
  }
  res.evm_pct = (evm_ref_sq > 0.0) ? float(100.0 * std::sqrt(evm_err_sq / evm_ref_sq)) : 0.0f;
  if (!res.cw_ok || res.evm_pct > 22.0f) return std::nullopt;

  if (keep_diag) {
    int d0 = res.s_start_40 / 2;
    int d1 = std::min(int(n20), res.s_end_40 / 2);
    int stride = std::max(1, (d1 - d0) / 1024);
    for (int i = d0; i + 1 < d1; i += stride) {
      auto d = rrc[size_t(i + 1)] * std::conj(rrc[size_t(i)]);
      res.diag.fm.push_back(std::atan2(d.imag(), d.real()) * float(fs_hz * 0.5) / kTwoPi);
      res.diag.mag.push_back(env[size_t(i)]);
    }
    res.diag.sym_start_idx = (sync_samp20 - d0) / stride;
  }

  return res;
}

}  // namespace rta
