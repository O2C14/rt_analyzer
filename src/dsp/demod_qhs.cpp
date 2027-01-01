#include "dsp/demod_qhs.h"
#include <algorithm>
#include <array>
#include <cmath>
#include <limits>

namespace rta {

namespace {

constexpr float kPi = 3.14159265358979323846f;

// 21-tap RRC matched filter (sps = 5, alpha = 0.4) at 10 MSps for 2.000 Msps symbols
const std::array<float, 21>& get_rrc21_sps5() {
  static const std::array<float, 21> h = []() {
    std::array<float, 21> t{};
    constexpr float alpha = 0.4f;
    constexpr float sps = 5.0f;
    double norm = 0.0;
    for (int i = 0; i < 21; ++i) {
      float x = (float(i) - 10.0f) / sps;
      float v = 0.0f;
      if (std::abs(x) < 1e-6f) {
        v = 1.0f - alpha + 4.0f * alpha / kPi;
      } else if (std::abs(std::abs(4.0f * alpha * x) - 1.0f) < 1e-4f) {
        v = (alpha / std::sqrt(2.0f)) *
            ((1.0f + 2.0f / kPi) * std::sin(kPi / (4.0f * alpha)) +
             (1.0f - 2.0f / kPi) * std::cos(kPi / (4.0f * alpha)));
      } else {
        float num = std::sin(kPi * x * (1.0f - alpha)) +
                    4.0f * alpha * x * std::cos(kPi * x * (1.0f + alpha));
        float den = kPi * x * (1.0f - (4.0f * alpha * x) * (4.0f * alpha * x));
        v = num / den;
      }
      t[size_t(i)] = v;
      norm += double(v) * double(v);
    }
    float inv = float(1.0 / std::sqrt(norm));
    for (float& v : t) v *= inv;
    return t;
  }();
  return h;
}

// 15-tap anti-alias LPF for 40 -> 10 MSps (4x decimation, fc = 2.6 MHz)
const std::array<float, 15>& get_lpf15_d4() {
  static const std::array<float, 15> h = []() {
    std::array<float, 15> t{};
    double sum = 0.0;
    for (int i = 0; i < 15; ++i) {
      float n = float(i) - 7.0f;
      float w = 0.54f - 0.46f * std::cos(2.0f * kPi * float(i) / 14.0f);
      float fc = 2.6f / 40.0f;
      float s = (std::abs(n) < 1e-6f) ? (2.0f * fc)
                                      : (std::sin(2.0f * kPi * fc * n) / (kPi * n));
      t[size_t(i)] = s * w;
      sum += double(t[size_t(i)]);
    }
    for (float& v : t) v = float(double(v) / sum);
    return t;
  }();
  return h;
}

struct DpskEval {
  float evm_pct = 99.9f;
  float cfo_rad = 0.0f;
  int   best_ph = 0;
};

DpskEval eval_dpsk(const std::vector<std::complex<float>>& rrc, int s0, int s1, int sps, int order) {
  DpskEval best;
  const float step_ang = (order == 4) ? (kPi * 0.5f) : (kPi * 0.25f);
  const float base_off = (order == 4) ? (kPi * 0.25f) : 0.0f;

  for (int ph = 0; ph < sps; ++ph) {
    std::vector<std::complex<float>> sy;
    sy.reserve(static_cast<size_t>((s1 - s0) / sps + 1));
    double psum = 0.0;
    for (int idx = s0 + ph; idx < s1; idx += sps) {
      const auto& v = rrc[size_t(idx)];
      sy.push_back(v);
      psum += double(v.real() * v.real() + v.imag() * v.imag());
    }
    if (sy.size() < 40) continue;
    float inv_rms = float(1.0 / (std::sqrt(psum / double(sy.size())) + 1e-9));
    for (auto& v : sy) v *= inv_rms;

    // Differential products & M-th power CFO estimate
    std::complex<double> mpow_sum(0.0, 0.0);
    std::vector<std::complex<float>> diffs;
    diffs.reserve(sy.size() - 1);
    for (size_t k = 1; k < sy.size(); ++k) {
      std::complex<float> d = sy[k] * std::conj(sy[k - 1]);
      diffs.push_back(d);
      std::complex<double> dd(d.real(), d.imag());
      std::complex<double> d2 = dd * dd;
      std::complex<double> d4 = d2 * d2;
      if (order == 4) mpow_sum += (-d4);
      else            mpow_sum += (d4 * d4);
    }
    float cfo_rad = float(std::atan2(mpow_sum.imag(), mpow_sum.real())) / float(order);
    // Clamp CFO to +-100 kHz @ 2 Msps (+-0.314 rad/sym)
    float max_cfo = (order == 4) ? 0.35f : 0.25f;
    if (cfo_rad > max_cfo) cfo_rad = max_cfo;
    if (cfo_rad < -max_cfo) cfo_rad = -max_cfo;

    std::complex<float> rot(std::cos(-cfo_rad), std::sin(-cfo_rad));
    double err2 = 0.0;
    for (const auto& d : diffs) {
      std::complex<float> dr = d * rot;
      float ang = std::atan2(dr.imag(), dr.real());
      float q = std::round((ang - base_off) / step_ang) * step_ang + base_off;
      std::complex<float> ideal(std::cos(q), std::sin(q));
      std::complex<float> e = dr - ideal;
      err2 += double(e.real() * e.real() + e.imag() * e.imag());
    }
    float evm = float(std::sqrt(err2 / double(diffs.size())) * 100.0);
    if (evm < best.evm_pct) {
      best.evm_pct = evm;
      best.cfo_rad = cfo_rad;
      best.best_ph = ph;
    }
  }
  return best;
}

}  // namespace

uint32_t qhs_crc32(const uint8_t* data, size_t len) {
  uint32_t crc = 0xFFFFFFFFu;
  for (size_t i = 0; i < len; ++i) {
    crc ^= data[i];
    for (int b = 0; b < 8; ++b) {
      crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
    }
  }
  return crc ^ 0xFFFFFFFFu;
}

std::vector<uint8_t> qhs_viterbi_k5_decode(const std::vector<float>& soft_bits) {
  size_t n_pairs = soft_bits.size() / 2;
  if (n_pairs == 0) return {};
  constexpr float kInf = 1e18f;
  std::array<float, 16> pm{};
  pm.fill(kInf);
  pm[0] = 0.0f;
  std::vector<std::array<uint8_t, 16>> tb(n_pairs);

  for (size_t t = 0; t < n_pairs; ++t) {
    float r0 = soft_bits[2 * t];
    float r1 = soft_bits[2 * t + 1];
    std::array<float, 16> next_pm{};
    next_pm.fill(kInf);
    for (int st = 0; st < 16; ++st) {
      if (pm[size_t(st)] >= kInf * 0.5f) continue;
      for (int inp = 0; inp <= 1; ++inp) {
        int reg = ((st << 1) | inp) & 0x1F;
        int o0 = ((reg >> 0) ^ (reg >> 3) ^ (reg >> 4)) & 1;                 // g0 = 0x19
        int o1 = ((reg >> 0) ^ (reg >> 1) ^ (reg >> 2) ^ (reg >> 4)) & 1;   // g1 = 0x1B
        float e0 = o0 ? 1.0f : -1.0f;
        float e1 = o1 ? 1.0f : -1.0f;
        float bm = (r0 - e0) * (r0 - e0) + (r1 - e1) * (r1 - e1);
        int nst = reg & 0x0F;
        float cand = pm[size_t(st)] + bm;
        if (cand < next_pm[size_t(nst)]) {
          next_pm[size_t(nst)] = cand;
          tb[t][size_t(nst)] = static_cast<uint8_t>((st << 1) | inp);
        }
      }
    }
    pm = next_pm;
  }

  int st = 0;
  for (int i = 1; i < 16; ++i) {
    if (pm[size_t(i)] < pm[size_t(st)]) st = i;
  }
  std::vector<uint8_t> bits(n_pairs);
  for (size_t ti = n_pairs; ti-- > 0;) {
    uint8_t v = tb[ti][size_t(st)];
    bits[ti] = v & 1u;
    st = v >> 1;
  }
  std::vector<uint8_t> out;
  out.reserve(n_pairs / 8);
  for (size_t i = 0; i + 7 < bits.size(); i += 8) {
    uint8_t b = 0;
    for (int k = 0; k < 8; ++k) b |= static_cast<uint8_t>(bits[i + size_t(k)] << k);
    out.push_back(b);
  }
  return out;
}

std::optional<QhsResult> demod_qhs_burst(const std::complex<float>* iq40, size_t n,
                                         float off_mhz, double fs_hz,
                                         bool keep_diag, int bw_bins) {
  if (!iq40 || n < 4000 || bw_bins < 2 || bw_bins > 5) return std::nullopt;

  // 1. Mix to DC & 4x decimate (40 -> 10 MSps, sps = 5 for 2.000 Msps QHS)
  const auto& lpf = get_lpf15_d4();
  size_t n10 = n / 4;
  if (n10 < 1000) return std::nullopt;

  std::vector<std::complex<float>> shifted(n);
  if (std::abs(off_mhz) > 1e-4f) {
    const double w = -2.0 * double(kPi) * (double(off_mhz) * 1e6) / fs_hz;
    const std::complex<float> step(float(std::cos(w)), float(std::sin(w)));
    std::complex<float> osc(1.0f, 0.0f);
    for (size_t i = 0; i < n; ++i) {
      shifted[i] = iq40[i] * osc;
      osc *= step;
      if ((i & 255u) == 255u) {
        float m = std::sqrt(osc.real() * osc.real() + osc.imag() * osc.imag());
        if (m > 0.f) osc /= m;
      }
    }
  } else {
    std::copy(iq40, iq40 + n, shifted.begin());
  }

  std::vector<std::complex<float>> bb10(n10);
  for (size_t k = 0; k < n10; ++k) {
    int c = int(k * 4);
    float sr = 0.0f, si = 0.0f;
    for (int t = -7; t <= 7; ++t) {
      int idx = c + t;
      if (idx >= 0 && idx < int(n)) {
        float h = lpf[size_t(t + 7)];
        sr += shifted[size_t(idx)].real() * h;
        si += shifted[size_t(idx)].imag() * h;
      }
    }
    bb10[k] = {sr, si};
  }

  // 2. Apply 21-tap sps=5 RRC matched filter
  const auto& rrc_h = get_rrc21_sps5();
  std::vector<std::complex<float>> rrc(n10);
  std::vector<float> mag(n10);
  for (size_t i = 0; i < n10; ++i) {
    float sr = 0.0f, si = 0.0f;
    for (int t = -10; t <= 10; ++t) {
      int idx = int(i) + t;
      if (idx >= 0 && idx < int(n10)) {
        float h = rrc_h[size_t(t + 10)];
        sr += bb10[size_t(idx)].real() * h;
        si += bb10[size_t(idx)].imag() * h;
      }
    }
    rrc[i] = {sr, si};
    mag[i] = std::sqrt(sr * sr + si * si);
  }

  // 3. Locate active burst envelope
  std::vector<float> m_sort = mag;
  std::nth_element(m_sort.begin(), m_sort.begin() + ptrdiff_t(m_sort.size() * 9 / 10), m_sort.end());
  float thr = m_sort[m_sort.size() * 9 / 10] * 0.35f;
  if (thr <= 1e-3f) return std::nullopt;

  int act0 = -1, act1 = -1;
  for (int i = 0; i < int(n10); ++i) {
    if (mag[size_t(i)] > thr) {
      if (act0 < 0) act0 = i;
      act1 = i;
    }
  }
  if (act0 < 0 || act1 - act0 < 600) return std::nullopt;  // >= 60 us

  // Trim 15 us ramp/guard inside burst for clean EVM evaluation
  int ev0 = std::min(act1 - 200, act0 + 150);
  int ev1 = std::max(ev0 + 200, act1 - 80);

  // 4. Evaluate 2 Msps (QHS, sps=5) pi/4-DQPSK & 8DPSK
  auto q4 = eval_dpsk(rrc, ev0, ev1, 5, 4);
  auto q8 = eval_dpsk(rrc, ev0, ev1, 5, 8);

  float best_qhs = std::min(q4.evm_pct, q8.evm_pct);
  if (best_qhs > 16.5f) return std::nullopt;

  // Reject 1 Msps signals oversampled at 2 Msps (which have >35% near-zero phase jumps)
  {
    const DpskEval& cand = (q8.evm_pct * 1.15f < q4.evm_pct) ? q8 : q4;
    int near_zero = 0, total_d = 0;
    std::complex<float> rot(std::cos(-cand.cfo_rad), std::sin(-cand.cfo_rad));
    for (int idx = ev0 + cand.best_ph + 5; idx < ev1; idx += 5) {
      std::complex<float> d = rrc[size_t(idx)] * std::conj(rrc[size_t(idx - 5)]) * rot;
      float ang = std::abs(std::atan2(d.imag(), d.real()));
      if (ang < kPi / 10.0f) near_zero++;
      total_d++;
    }
    if (total_d > 20 && float(near_zero) / float(total_d) > 0.32f) return std::nullopt;
  }

  // Choose pi/4-DQPSK vs 8DPSK (1.15x parsimony bias toward pi/4-DQPSK)
  bool is_8dpsk = (q8.evm_pct * 1.15f < q4.evm_pct);
  const DpskEval& win = is_8dpsk ? q8 : q4;
  int order = is_8dpsk ? 8 : 4;
  int bps = is_8dpsk ? 3 : 2;
  const float step_ang = is_8dpsk ? (kPi * 0.25f) : (kPi * 0.5f);
  const float base_off = is_8dpsk ? 0.0f : (kPi * 0.25f);

  // 5. Full-burst differential symbol extraction with decision-directed phase tracking
  std::vector<std::complex<float>> syms;
  double psum = 0.0;
  for (int idx = act0 + win.best_ph; idx <= act1; idx += 5) {
    syms.push_back(rrc[size_t(idx)]);
    psum += double(rrc[size_t(idx)].real() * rrc[size_t(idx)].real() +
                   rrc[size_t(idx)].imag() * rrc[size_t(idx)].imag());
  }
  if (syms.size() < 40) return std::nullopt;
  float inv_rms = float(1.0 / (std::sqrt(psum / double(syms.size())) + 1e-9));
  for (auto& s : syms) s *= inv_rms;

  static const uint8_t kGray4[4] = {0, 1, 3, 2};
  static const uint8_t kGray8[8] = {0, 1, 3, 2, 6, 7, 5, 4};

  float cfo_track = win.cfo_rad;
  std::vector<uint8_t> bits;
  bits.reserve(syms.size() * size_t(bps));
  std::vector<std::array<float, 2>> constellation;
  if (keep_diag) constellation.reserve(std::min<size_t>(syms.size(), 512));

  for (size_t k = 1; k < syms.size(); ++k) {
    std::complex<float> d = syms[k] * std::conj(syms[k - 1]);
    std::complex<float> rot(std::cos(-cfo_track), std::sin(-cfo_track));
    std::complex<float> dr = d * rot;
    float ang = std::atan2(dr.imag(), dr.real());
    int qi = int(std::llround((ang - base_off) / step_ang));
    float ideal_ang = float(qi) * step_ang + base_off;
    float perr = ang - ideal_ang;
    while (perr > kPi) perr -= 2.0f * kPi;
    while (perr < -kPi) perr += 2.0f * kPi;
    cfo_track += 0.005f * perr;  // gentle tracking

    int idx_mod = ((qi % order) + order) % order;
    uint8_t sym_bits = is_8dpsk ? kGray8[idx_mod] : kGray4[idx_mod];
    for (int b = 0; b < bps; ++b) {
      bits.push_back(static_cast<uint8_t>((sym_bits >> b) & 1u));
    }
    if (keep_diag && constellation.size() < 512 && k > 20) {
      constellation.push_back({dr.real(), dr.imag()});
    }
  }

  // Pack bits into bytes (LSB-first OTA order)
  std::vector<uint8_t> payload;
  payload.reserve(bits.size() / 8);
  for (size_t i = 0; i + 7 < bits.size(); i += 8) {
    uint8_t b = 0;
    for (int k = 0; k < 8; ++k) b |= static_cast<uint8_t>(bits[i + size_t(k)] << k);
    payload.push_back(b);
  }

  QhsResult res;
  res.phy = is_8dpsk ? Phy::QHS_P6 : Phy::QHS_P4;
  res.s_start_40 = int64_t(act0) * 4;
  res.s_end_40 = int64_t(act1) * 4;
  res.cfo_hz = float(win.cfo_rad * 2e6 / (2.0 * double(kPi)));
  res.evm_pct = win.evm_pct;
  res.crc_ok = false;  // unverified until QHS header/CRC-32 or decryption confirms
  res.sym_count = int(syms.size());
  res.bytes = std::move(payload);

  if (keep_diag) {
    res.diag.fs_hz = 10e6f;
    res.diag.sps = 5.0f;
    res.diag.sym_start_idx = act0;
    res.diag.constellation = std::move(constellation);
    size_t step = std::max<size_t>(1, n10 / 2048);
    res.diag.mag.reserve(n10 / step);
    res.diag.fm.reserve(n10 / step);
    for (size_t i = 1; i < n10; i += step) {
      res.diag.mag.push_back(mag[i]);
      std::complex<float> d = rrc[i] * std::conj(rrc[i - 1]);
      res.diag.fm.push_back(std::atan2(d.imag(), d.real()) * 10e6f / (2.0f * kPi));
    }
  }
  return res;
}

}  // namespace rta
