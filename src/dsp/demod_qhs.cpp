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
    if (sy.size() < 25) continue;
    float inv_rms = float(1.0 / (std::sqrt(psum / double(sy.size())) + 1e-9));
    for (auto& v : sy) v *= inv_rms;

    std::complex<double> mpow_sum(0.0, 0.0);
    std::vector<std::complex<float>> diffs;
    diffs.reserve(sy.size() - 1);
    const std::complex<double> unoff(std::cos(-base_off), std::sin(-base_off));
    for (size_t k = 1; k < sy.size(); ++k) {
      std::complex<float> d = sy[k] * std::conj(sy[k - 1]);
      diffs.push_back(d);
      std::complex<double> dd(d.real(), d.imag());
      if (order == 4) dd *= unoff;
      std::complex<double> d2 = dd * dd;
      std::complex<double> d4 = d2 * d2;
      mpow_sum += (order == 4) ? d4 : (d4 * d4);
    }
    float cfo = float(std::atan2(mpow_sum.imag(), mpow_sum.real()) / double(order));
    std::complex<float> rot(std::cos(-cfo), std::sin(-cfo));

    double err2 = 0.0;
    for (const auto& d : diffs) {
      std::complex<float> dr = d * rot;
      float mag = std::abs(dr) + 1e-9f;
      std::complex<float> dn = dr / mag;
      float ang = std::atan2(dn.imag(), dn.real());
      int qi = int(std::llround((ang - base_off) / step_ang));
      float ideal_ang = float(qi) * step_ang + base_off;
      std::complex<float> ideal(std::cos(ideal_ang), std::sin(ideal_ang));
      std::complex<float> e = dn - ideal;
      err2 += double(e.real() * e.real() + e.imag() * e.imag());
    }
    float evm = float(100.0 * std::sqrt(err2 / double(diffs.size())));
    if (evm < best.evm_pct) {
      best.evm_pct = evm;
      best.cfo_rad = cfo;
      best.best_ph = ph;
    }
  }
  return best;
}

// Bluetooth 7-bit LFSR whitening sequence (x^7 + x^4 + 1)
inline void bt_whiten_bits(uint8_t init7, uint8_t* out, size_t n) {
  if (init7 == 0) {
    std::fill(out, out + n, uint8_t(0));
    return;
  }
  uint8_t st = init7 & 0x7Fu;
  for (size_t i = 0; i < n; ++i) {
    uint8_t b = (st >> 6) & 1u;
    out[i] = b;
    st = static_cast<uint8_t>(((st << 1) & 0x7Fu) | b);
    if (b) st ^= (1u << 4);
  }
}

// Pack bits into bytes (LSB-first per byte)
std::vector<uint8_t> pack_bits_lsb(const uint8_t* bits, size_t nbits) {
  std::vector<uint8_t> out;
  out.reserve(nbits / 8);
  for (size_t i = 0; i + 7 < nbits; i += 8) {
    uint8_t b = 0;
    for (int k = 0; k < 8; ++k) b |= static_cast<uint8_t>(bits[i + size_t(k)] << k);
    out.push_back(b);
  }
  return out;
}

// MSB-first 2-bit Gray map for pi/4-DQPSK (q8 in {1,3,7,5}) and coherent pi/4-QPSK (q4 in {0,2,6,4})
inline void push_q4_bits(int idx04, std::vector<uint8_t>& bits) {
  // 0: 00 (+0/+45), 1: 01 (+90/+135), 2: 11 (180/-135), 3: 10 (-90/-45)
  static const uint8_t kB0[4] = {0, 0, 1, 1};
  static const uint8_t kB1[4] = {0, 1, 1, 0};
  int m = ((idx04 % 4) + 4) % 4;
  bits.push_back(kB0[m]);
  bits.push_back(kB1[m]);
}

// MSB-first 3-bit Gray map for 8PSK / 8DPSK (q8 in 0..7 = *45 deg)
// 0->000, 1->001, 2->011, 3->010, 4->110, 5->111, 6->101, 7->100
inline void push_q8_bits(int q8, std::vector<uint8_t>& bits) {
  static const uint8_t kGray8[8] = {0, 1, 3, 2, 6, 7, 5, 4};
  uint8_t v = kGray8[((q8 % 8) + 8) % 8];
  bits.push_back(static_cast<uint8_t>((v >> 2) & 1u));
  bits.push_back(static_cast<uint8_t>((v >> 1) & 1u));
  bits.push_back(static_cast<uint8_t>(v & 1u));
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

uint32_t qhs_crc32_bits(const uint8_t* bits, size_t nbits, uint32_t preload) {
  uint32_t reg = preload;
  for (size_t i = 0; i < nbits; ++i) {
    uint32_t fb = ((reg >> 31) ^ (bits[i] & 1u)) & 1u;
    reg = (reg << 1);
    if (fb) reg ^= 0x04C11DB7u;
  }
  return reg;
}

uint32_t qhs_crc32_reverse_preload(const uint8_t* body_bits, size_t body_len,
                                   const uint8_t* rx_crc32_bits) {
  uint32_t reg = 0;
  for (int i = 0; i < 32; ++i) reg = (reg << 1) | (rx_crc32_bits[i] & 1u);
  for (size_t i = body_len; i-- > 0;) {
    uint32_t fb = reg & 1u;
    if (fb) reg ^= 0x04C11DB7u;
    uint32_t prev_msb = fb ^ (body_bits[i] & 1u);
    reg = (reg >> 1) | (prev_msb << 31);
  }
  return reg;
}

std::vector<uint8_t> qhs_viterbi_k5_decode(const std::vector<float>& soft_bits) {
  size_t n_pairs = soft_bits.size() / 2;
  if (n_pairs == 0) return {};

  constexpr int kStates = 16;
  constexpr float kInf = 1e18f;
  std::array<float, kStates> pm;
  pm.fill(kInf);
  pm[0] = 0.0f;

  std::vector<std::array<uint8_t, kStates>> tb(n_pairs);
  for (size_t t = 0; t < n_pairs; ++t) {
    float r0 = soft_bits[2 * t];
    float r1 = soft_bits[2 * t + 1];
    std::array<float, kStates> npm;
    npm.fill(kInf);
    for (int st = 0; st < kStates; ++st) {
      if (pm[size_t(st)] >= kInf * 0.5f) continue;
      int s0 = (st >> 0) & 1;
      int s1 = (st >> 1) & 1;
      int s2 = (st >> 2) & 1;
      int s3 = (st >> 3) & 1;
      for (int inp = 0; inp < 2; ++inp) {
        int o0 = s2 ^ s3 ^ inp;
        int o1 = s0 ^ s1 ^ s3 ^ inp;
        float e0 = o0 ? 1.0f : -1.0f;
        float e1 = o1 ? 1.0f : -1.0f;
        float d = (r0 - e0) * (r0 - e0) + (r1 - e1) * (r1 - e1);
        int nst = ((st << 1) & 0xF) | inp;
        float cand = pm[size_t(st)] + d;
        if (cand < npm[size_t(nst)]) {
          npm[size_t(nst)] = cand;
          tb[t][size_t(nst)] = static_cast<uint8_t>((st << 1) | inp);
        }
      }
    }
    pm = npm;
  }

  int st = 0;
  std::vector<uint8_t> bits(n_pairs);
  for (size_t t = n_pairs; t-- > 0;) {
    uint8_t v = tb[t][size_t(st)];
    bits[t] = v & 1u;
    st = v >> 1;
  }
  return pack_bits_lsb(bits.data(), bits.size());
}

std::vector<uint8_t> qhs_viterbi_k5_r12_hard(const std::vector<uint8_t>& coded_bits, int& out_metric) {
  size_t n_steps = coded_bits.size() / 2;
  out_metric = 1000000;
  if (n_steps == 0) return {};

  constexpr int kStates = 16;
  constexpr int kInf = 100000000;
  std::array<int, kStates> pm;
  pm.fill(kInf);
  pm[0] = 0;
  std::vector<std::array<uint8_t, kStates>> tb(n_steps);

  for (size_t t = 0; t < n_steps; ++t) {
    uint8_t r0 = coded_bits[2 * t] & 1u;
    uint8_t r1 = coded_bits[2 * t + 1] & 1u;
    std::array<int, kStates> npm;
    npm.fill(kInf);
    for (int st = 0; st < kStates; ++st) {
      if (pm[size_t(st)] >= kInf) continue;
      int s0 = (st >> 0) & 1;
      int s1 = (st >> 1) & 1;
      int s2 = (st >> 2) & 1;
      int s3 = (st >> 3) & 1;
      for (int inp = 0; inp < 2; ++inp) {
        int o0 = s2 ^ s3 ^ inp;
        int o1 = s0 ^ s1 ^ s3 ^ inp;
        int d = (o0 ^ r0) + (o1 ^ r1);
        int nst = ((st << 1) & 0xF) | inp;
        int cand = pm[size_t(st)] + d;
        if (cand < npm[size_t(nst)]) {
          npm[size_t(nst)] = cand;
          tb[t][size_t(nst)] = static_cast<uint8_t>((st << 1) | inp);
        }
      }
    }
    pm = npm;
  }

  out_metric = pm[0];
  int st = 0;
  std::vector<uint8_t> out(n_steps);
  for (size_t t = n_steps; t-- > 0;) {
    uint8_t v = tb[t][size_t(st)];
    out[t] = v & 1u;
    st = v >> 1;
  }
  return out;
}

std::vector<uint8_t> qhs_viterbi_k5_r34_hard(const std::vector<uint8_t>& coded_bits, int& out_metric) {
  // P3: 3 input bits -> 4 coded bits: emit (g0,g1) at t%3==0 and t%3==2, puncture (0 bits) at t%3==1
  size_t n_groups = coded_bits.size() / 4;
  size_t n_steps = n_groups * 3;
  out_metric = 1000000;
  if (n_steps == 0) return {};

  constexpr int kStates = 16;
  constexpr int kInf = 100000000;
  std::array<int, kStates> pm;
  pm.fill(kInf);
  pm[0] = 0;
  std::vector<std::array<uint8_t, kStates>> tb(n_steps);

  size_t cpos = 0;
  for (size_t t = 0; t < n_steps; ++t) {
    bool emit = ((t % 3) != 1);
    uint8_t r0 = 0, r1 = 0;
    if (emit) {
      r0 = coded_bits[cpos++] & 1u;
      r1 = coded_bits[cpos++] & 1u;
    }
    std::array<int, kStates> npm;
    npm.fill(kInf);
    for (int st = 0; st < kStates; ++st) {
      if (pm[size_t(st)] >= kInf) continue;
      int s0 = (st >> 0) & 1;
      int s1 = (st >> 1) & 1;
      int s2 = (st >> 2) & 1;
      int s3 = (st >> 3) & 1;
      for (int inp = 0; inp < 2; ++inp) {
        int d = 0;
        if (emit) {
          int o0 = s2 ^ s3 ^ inp;
          int o1 = s0 ^ s1 ^ s3 ^ inp;
          d = (o0 ^ r0) + (o1 ^ r1);
        }
        int nst = ((st << 1) & 0xF) | inp;
        int cand = pm[size_t(st)] + d;
        if (cand < npm[size_t(nst)]) {
          npm[size_t(nst)] = cand;
          tb[t][size_t(nst)] = static_cast<uint8_t>((st << 1) | inp);
        }
      }
    }
    pm = npm;
  }

  out_metric = pm[0];
  int st = 0;
  std::vector<uint8_t> out(n_steps);
  for (size_t t = n_steps; t-- > 0;) {
    uint8_t v = tb[t][size_t(st)];
    out[t] = v & 1u;
    st = v >> 1;
  }
  return out;
}

std::vector<uint8_t> qhs_viterbi_k5_r56_hard(const std::vector<uint8_t>& coded_bits, int& out_metric) {
  // P5: 5 input bits -> 6 coded bits: emit (g0,g1,g2) at t%5==0 and t%5==2, puncture at t%5 in {1,3,4}
  // g0 = s1 ^ s3 ^ in, g1 = s0 ^ s2 ^ s3 ^ in, g2 = s0 ^ s1 ^ s2 ^ s3 ^ in
  size_t n_groups = coded_bits.size() / 6;
  size_t n_steps = n_groups * 5;
  out_metric = 1000000;
  if (n_steps == 0) return {};

  constexpr int kStates = 16;
  constexpr int kInf = 100000000;
  std::array<int, kStates> pm;
  pm.fill(kInf);
  pm[0] = 0;
  std::vector<std::array<uint8_t, kStates>> tb(n_steps);

  size_t cpos = 0;
  for (size_t t = 0; t < n_steps; ++t) {
    bool emit = ((t % 5) == 0 || (t % 5) == 2);
    uint8_t r0 = 0, r1 = 0, r2 = 0;
    if (emit) {
      r0 = coded_bits[cpos++] & 1u;
      r1 = coded_bits[cpos++] & 1u;
      r2 = coded_bits[cpos++] & 1u;
    }
    std::array<int, kStates> npm;
    npm.fill(kInf);
    for (int st = 0; st < kStates; ++st) {
      if (pm[size_t(st)] >= kInf) continue;
      int s0 = (st >> 0) & 1;
      int s1 = (st >> 1) & 1;
      int s2 = (st >> 2) & 1;
      int s3 = (st >> 3) & 1;
      for (int inp = 0; inp < 2; ++inp) {
        int d = 0;
        if (emit) {
          int o0 = s1 ^ s3 ^ inp;
          int o1 = s0 ^ s2 ^ s3 ^ inp;
          int o2 = s0 ^ s1 ^ s2 ^ s3 ^ inp;
          d = (o0 ^ r0) + (o1 ^ r1) + (o2 ^ r2);
        }
        int nst = ((st << 1) & 0xF) | inp;
        int cand = pm[size_t(st)] + d;
        if (cand < npm[size_t(nst)]) {
          npm[size_t(nst)] = cand;
          tb[t][size_t(nst)] = static_cast<uint8_t>((st << 1) | inp);
        }
      }
    }
    pm = npm;
  }

  out_metric = pm[0];
  int st = 0;
  std::vector<uint8_t> out(n_steps);
  for (size_t t = n_steps; t-- > 0;) {
    uint8_t v = tb[t][size_t(st)];
    out[t] = v & 1u;
    st = v >> 1;
  }
  return out;
}

std::optional<QhsResult> demod_qhs_burst(const std::complex<float>* iq40, size_t n,
                                         float off_mhz, double fs_hz,
                                         bool keep_diag, int bw_bins,
                                         const std::vector<uint32_t>& crc_preloads) {
  if (!iq40 || n < 3000 || bw_bins < 2 || bw_bins > 5) return std::nullopt;

  // 1. Mix to baseband and decimate 40 -> 10 MSps (or 80 -> 10 MSps if fs_hz ~ 80e6)
  int decim = std::max(1, int(std::llround(fs_hz / 10e6)));
  std::vector<std::complex<float>> mixed(n);
  {
    double dphi = -2.0 * double(kPi) * (double(off_mhz) * 1e6 / fs_hz);
    std::complex<float> step(float(std::cos(dphi)), float(std::sin(dphi)));
    std::complex<float> osc(1.0f, 0.0f);
    for (size_t i = 0; i < n; ++i) {
      mixed[i] = iq40[i] * osc;
      osc *= step;
      if ((i & 1023u) == 1023u) osc /= (std::abs(osc) + 1e-12f);
    }
  }

  const auto& lpf = get_lpf15_d4();
  size_t n10 = n / size_t(decim);
  if (n10 < 500) return std::nullopt;
  std::vector<std::complex<float>> bb10(n10);
  for (size_t i = 0; i < n10; ++i) {
    size_t c = i * size_t(decim);
    std::complex<float> acc(0.0f, 0.0f);
    for (int k = 0; k < 15; ++k) {
      int idx = int(c) + k - 7;
      if (idx >= 0 && idx < int(n)) acc += mixed[size_t(idx)] * lpf[size_t(k)];
    }
    bb10[i] = acc;
  }

  // 2. 21-tap RRC matched filter (sps = 5 for 2.000 Msps)
  const auto& rrc_h = get_rrc21_sps5();
  std::vector<std::complex<float>> rrc(n10);
  std::vector<float> mag(n10);
  for (size_t i = 0; i < n10; ++i) {
    std::complex<float> acc(0.0f, 0.0f);
    for (int k = 0; k < 21; ++k) {
      int idx = int(i) + k - 10;
      if (idx >= 0 && idx < int(n10)) acc += bb10[size_t(idx)] * rrc_h[size_t(k)];
    }
    rrc[i] = acc;
    mag[i] = std::abs(acc);
  }

  // 3. Smooth 40-sample envelope & locate longest active burst >= 40 us (400 samples @ 10 MSps)
  std::vector<float> env(n10, 0.0f);
  float run_sum = 0.0f;
  for (size_t i = 0; i < n10; ++i) {
    run_sum += mag[i];
    if (i >= 40) run_sum -= mag[i - 40];
    env[i] = run_sum / float(std::min<size_t>(i + 1, 40));
  }
  std::vector<float> e_sort = env;
  std::nth_element(e_sort.begin(), e_sort.begin() + ptrdiff_t(e_sort.size() * 95 / 100), e_sort.end());
  float thr = e_sort[e_sort.size() * 95 / 100] * 0.28f;
  if (thr <= 1e-3f) return std::nullopt;

  int act0 = -1, act1 = -1;
  {
    int i = 0;
    while (i < int(n10)) {
      if (env[size_t(i)] > thr) {
        int j = i;
        while (j < int(n10) && env[size_t(j)] > thr) ++j;
        if (j - i > act1 - act0) {
          act0 = i;
          act1 = j - 1;
        }
        i = j;
      } else {
        ++i;
      }
    }
  }
  if (act0 < 0 || act1 - act0 < 400) return std::nullopt;

  // 4. Symbol phase & CFO estimation across active body
  int ev0 = std::min(act1 - 150, act0 + 100);
  int ev1 = std::max(ev0 + 150, act1 - 50);
  if (ev1 > int(n10)) ev1 = int(n10);
  auto q4 = eval_dpsk(rrc, ev0, ev1, 5, 4);
  auto q8 = eval_dpsk(rrc, ev0, ev1, 5, 8);
  const DpskEval& win = (q8.evm_pct < q4.evm_pct) ? q8 : q4;
  if (win.evm_pct > 18.5f) return std::nullopt;

  // 5. Extract full-burst symbol sequence aligned to win.best_ph
  int start = std::max(0, act0 - 60);
  int rem = (win.best_ph - ((start - ev0) % 5) + 5) % 5;
  start += rem;
  int stop = std::min(int(n10) - 1, act1 + 40);
  std::vector<std::complex<float>> sy;
  sy.reserve(size_t((stop - start) / 5 + 2));
  for (int idx = start; idx <= stop; idx += 5) sy.push_back(rrc[size_t(idx)]);
  if (sy.size() < 40) return std::nullopt;

  // Quantize differential phase steps q8_seq[k] = phase(sy[k+1]*conj(sy[k])*e^{-j*cfo}) in 0..7
  std::complex<float> rot0(std::cos(-win.cfo_rad), std::sin(-win.cfo_rad));
  std::vector<int> q8_seq(sy.size() - 1);
  for (size_t k = 0; k + 1 < sy.size(); ++k) {
    std::complex<float> d = sy[k + 1] * std::conj(sy[k]) * rot0;
    int qi = int(std::llround(std::atan2(d.imag(), d.real()) / (kPi * 0.25f)));
    q8_seq[k] = ((qi % 8) + 8) % 8;
  }

  // 6. Correlate 6-sym Trailer ("171717") + 8-sym Mode Header ("[m0,0,0,0,m1,0,0,0]")
  static const int kTrailer[6] = {1, 7, 1, 7, 1, 7};
  int best_tidx = -1;
  int best_score = -1;
  int scan_limit = std::min<int>(int(q8_seq.size()) - 16, 260);
  for (int t = 0; t <= scan_limit; ++t) {
    int m0 = q8_seq[size_t(t + 6)];
    int m1 = q8_seq[size_t(t + 10)];
    if ((m0 & 1) == 0 || (m1 & 1) == 0) continue;  // m0, m1 must be pi/4-DQPSK odd symbols
    int score = 0;
    for (int j = 0; j < 6; ++j) {
      if (q8_seq[size_t(t + j)] == kTrailer[j]) score++;
    }
    for (int j = 7; j <= 9; ++j) {
      if (q8_seq[size_t(t + j)] == 0) score++;
    }
    for (int j = 11; j <= 13; ++j) {
      if (q8_seq[size_t(t + j)] == 0) score++;
    }
    if (score > best_score) {
      best_score = score;
      best_tidx = t;
    }
  }
  if (best_tidx < 0 || best_score < 11) return std::nullopt;  // Reject non-QHS bursts

  // Decode exact QHS mode from (m0, m1)
  int m0 = q8_seq[size_t(best_tidx + 6)];
  int m1 = q8_seq[size_t(best_tidx + 10)];
  Phy detected_phy = Phy::QHS_P6;
  if (m0 == 7 && m1 == 1)      detected_phy = Phy::QHS_P2;
  else if (m0 == 3 && m1 == 1) detected_phy = Phy::QHS_P3;
  else if (m0 == 3 && m1 == 7) detected_phy = Phy::QHS_P4;
  else if (m0 == 3 && m1 == 3) detected_phy = Phy::QHS_P5;
  else if (m0 == 3 && m1 == 5) detected_phy = Phy::QHS_P6;
  else return std::nullopt;

  // FNV-1a hash of the 64-symbol sync word preceding the trailer
  uint32_t sync_hash = 2166136261u;
  int s_lo = std::max(0, best_tidx - 64);
  for (int i = s_lo; i < best_tidx; ++i) {
    sync_hash ^= uint32_t(q8_seq[size_t(i)] & 7);
    sync_hash *= 16777619u;
  }

  // 7. Determine exact payload end (first contiguous drop < 0.35 * median for >= 4 symbols)
  bool is_coherent = (detected_phy == Phy::QHS_P2 || detected_phy == Phy::QHS_P3);
  size_t ps = size_t(best_tidx + 14);
  size_t pay_sy_start = ps + 1;
  if (pay_sy_start + 12 >= sy.size()) return std::nullopt;

  std::vector<float> pm;
  pm.reserve(sy.size() - pay_sy_start);
  for (size_t k = pay_sy_start; k < sy.size(); ++k) pm.push_back(std::abs(sy[k]));
  size_t med_n = std::min<size_t>(100, pm.size());
  std::vector<float> pm_tmp(pm.begin(), pm.begin() + ptrdiff_t(med_n));
  std::nth_element(pm_tmp.begin(), pm_tmp.begin() + ptrdiff_t(med_n / 2), pm_tmp.end());
  float med_p = pm_tmp[med_n / 2];

  size_t end_s = pm.size();
  int low_run = 0;
  for (size_t k = 0; k < pm.size(); ++k) {
    if (pm[k] < 0.35f * med_p) {
      if (++low_run >= 4) {
        end_s = (k >= 3) ? (k - 3) : 0;
        break;
      }
    } else {
      low_run = 0;
    }
  }
  if (end_s < 16) return std::nullopt;

  // 8. Mode-matched payload demodulation (Coherent for P2/P3, Differential for P4/P5/P6)
  std::vector<uint8_t> raw_bits;
  std::vector<std::array<float, 2>> constellation;
  if (keep_diag) constellation.reserve(std::min<size_t>(end_s, 512));

  if (is_coherent) {
    std::complex<double> ref_sum(0.0, 0.0);
    for (int m = 11; m <= 14; ++m) {
      size_t idx = size_t(best_tidx + m);
      double ang = -double(win.cfo_rad) * double(idx);
      std::complex<double> v = std::complex<double>(sy[idx].real(), sy[idx].imag()) *
                               std::complex<double>(std::cos(ang), std::sin(ang));
      ref_sum += v;
    }
    float ph_track = float(std::atan2(ref_sum.imag(), ref_sum.real()));
    float cfo_err = 0.0f;
    bool is_8psk = (detected_phy == Phy::QHS_P3);
    raw_bits.reserve(end_s * (is_8psk ? 3u : 2u));

    for (size_t k = 0; k < end_s; ++k) {
      size_t idx = pay_sy_start + k;
      double derot_ang = -double(win.cfo_rad) * double(idx);
      std::complex<float> s_derot = sy[idx] * std::complex<float>(float(std::cos(derot_ang)), float(std::sin(derot_ang)));
      float off = is_8psk ? 0.0f : (float((k + 1) & 1u) * (kPi * 0.25f));
      float tot_ph = -(ph_track + off);
      std::complex<float> z = s_derot * std::complex<float>(std::cos(tot_ph), std::sin(tot_ph));
      float ang = std::atan2(z.imag(), z.real());
      float ideal = 0.0f;
      if (is_8psk) {
        int qi = int(std::llround(ang / (kPi * 0.25f)));
        ideal = float(qi) * (kPi * 0.25f);
        push_q8_bits(qi, raw_bits);
      } else {
        int qi = int(std::llround(ang / (kPi * 0.5f)));
        ideal = float(qi) * (kPi * 0.5f);
        push_q4_bits(qi, raw_bits);
      }
      float err = ang - ideal;
      while (err > kPi) err -= 2.0f * kPi;
      while (err < -kPi) err += 2.0f * kPi;
      cfo_err += 0.002f * err;
      ph_track += cfo_err + 0.08f * err;
      if (keep_diag && constellation.size() < 512) {
        float inv_m = 1.0f / (med_p + 1e-9f);
        constellation.push_back({z.real() * inv_m, z.imag() * inv_m});
      }
    }
  } else {
    bool is_8dpsk = (detected_phy == Phy::QHS_P5 || detected_phy == Phy::QHS_P6);
    float cfo_tr = win.cfo_rad;
    raw_bits.reserve(end_s * (is_8dpsk ? 3u : 2u));

    for (size_t k = 0; k < end_s; ++k) {
      std::complex<float> d = sy[ps + k + 1] * std::conj(sy[ps + k]);
      std::complex<float> rot(std::cos(-cfo_tr), std::sin(-cfo_tr));
      std::complex<float> dr = d * rot;
      float ang = std::atan2(dr.imag(), dr.real());
      float ideal = 0.0f;
      if (is_8dpsk) {
        int qi = int(std::llround(ang / (kPi * 0.25f)));
        ideal = float(qi) * (kPi * 0.25f);
        push_q8_bits(qi, raw_bits);
      } else {
        int qi = int(std::llround((ang - kPi * 0.25f) / (kPi * 0.5f)));
        ideal = float(qi) * (kPi * 0.5f) + kPi * 0.25f;
        push_q4_bits(qi, raw_bits);
      }
      float err = ang - ideal;
      while (err > kPi) err -= 2.0f * kPi;
      while (err < -kPi) err += 2.0f * kPi;
      cfo_tr += 0.005f * err;
      if (keep_diag && constellation.size() < 512) {
        float inv_m = 1.0f / (std::abs(dr) + 1e-9f);
        constellation.push_back({dr.real() * inv_m, dr.imag() * inv_m});
      }
    }
  }

  // 9. FEC Decoding (for P2, P3, P5) + Dewhitening + IEEE 802.3 CRC-32 Verification
  std::vector<uint32_t> preloads;
  preloads.reserve(2 + crc_preloads.size());
  preloads.push_back(0x00555555u);
  preloads.push_back(0xFFFFFFFFu);
  for (uint32_t pr : crc_preloads) {
    if (std::find(preloads.begin(), preloads.end(), pr) == preloads.end()) {
      preloads.push_back(pr);
    }
  }

  bool crc_ok = false;
  int matched_clk6 = -1;
  uint32_t matched_preload = 0;
  int matched_dlen = -1;
  std::vector<uint8_t> final_payload_bytes;

  auto try_crc_verify = [&](const std::vector<uint8_t>& uncoded_bits) -> bool {
    if (uncoded_bits.size() < 56) return false;
    std::vector<uint8_t> wseq(uncoded_bits.size());
    std::vector<uint8_t> u(uncoded_bits.size());
    for (int pass = 0; pass < 65; ++pass) {
      uint8_t init7 = (pass == 0) ? 0u : static_cast<uint8_t>(0x40 + (pass - 1));
      bt_whiten_bits(init7, wseq.data(), 24);
      uint8_t h24[24];
      for (int i = 0; i < 24; ++i) h24[i] = uncoded_bits[size_t(i)] ^ wseq[size_t(i)];
      int dlen = 0;
      for (int b = 0; b < 10; ++b) dlen |= (int(h24[8 + b]) << b);
      for (int extra : {0, 4}) {
        size_t body_len = 24u + size_t(dlen + extra) * 8u;
        size_t tot_len = body_len + 32u;
        if (tot_len > uncoded_bits.size()) continue;
        if (uncoded_bits.size() - tot_len > 64u) continue;
        bt_whiten_bits(init7, wseq.data(), tot_len);
        for (size_t i = 0; i < tot_len; ++i) u[i] = uncoded_bits[i] ^ wseq[i];
        uint32_t rx_crc = 0;
        for (size_t i = 0; i < 32; ++i) rx_crc = (rx_crc << 1) | (u[body_len + i] & 1u);
        for (uint32_t pr : preloads) {
          if (qhs_crc32_bits(u.data(), body_len, pr) == rx_crc) {
            crc_ok = true;
            matched_clk6 = (pass == 0) ? -1 : (pass - 1);
            matched_preload = pr;
            matched_dlen = dlen;
            final_payload_bytes = pack_bits_lsb(u.data(), body_len);
            return true;
          }
        }
      }
    }
    return false;
  };

  std::vector<uint8_t> fallback_bits = raw_bits;
  if (detected_phy == Phy::QHS_P2) {
    size_t max_nd = raw_bits.size() / 2;
    int best_met = 1000000;
    std::vector<uint8_t> best_dec;
    for (size_t nd = 60; nd <= max_nd; nd += 8) {
      std::vector<uint8_t> slice(raw_bits.begin(), raw_bits.begin() + ptrdiff_t(nd * 2));
      int met = 0;
      auto dec = qhs_viterbi_k5_r12_hard(slice, met);
      if (met < best_met) {
        best_met = met;
        best_dec = dec;
      }
      if (met <= 4 && dec.size() >= 60) {
        std::vector<uint8_t> no_tail(dec.begin(), dec.end() - 4);
        if (try_crc_verify(no_tail)) break;
      }
    }
    if (!crc_ok && max_nd >= 60) {
      std::vector<uint8_t> slice(raw_bits.begin(), raw_bits.begin() + ptrdiff_t(max_nd * 2));
      int met = 0;
      auto dec = qhs_viterbi_k5_r12_hard(slice, met);
      if (dec.size() >= 60) {
        std::vector<uint8_t> no_tail(dec.begin(), dec.end() - 4);
        try_crc_verify(no_tail);
      }
      if (!best_dec.empty()) fallback_bits = std::move(best_dec);
    }
  } else if (detected_phy == Phy::QHS_P3) {
    size_t max_grp = raw_bits.size() / 4;
    for (size_t ng = 20; ng <= max_grp; ++ng) {
      size_t nd = ng * 3;
      if (nd < 60) continue;
      std::vector<uint8_t> slice(raw_bits.begin(), raw_bits.begin() + ptrdiff_t(ng * 4));
      int met = 0;
      auto dec = qhs_viterbi_k5_r34_hard(slice, met);
      if (met <= 4 && dec.size() >= 60) {
        std::vector<uint8_t> no_tail(dec.begin(), dec.end() - 4);
        if (try_crc_verify(no_tail)) break;
      }
      if (ng == max_grp) fallback_bits = std::move(dec);
    }
  } else if (detected_phy == Phy::QHS_P5) {
    size_t max_grp = raw_bits.size() / 6;
    for (size_t ng = 12; ng <= max_grp; ++ng) {
      size_t nd = ng * 5;
      if (nd < 60) continue;
      std::vector<uint8_t> slice(raw_bits.begin(), raw_bits.begin() + ptrdiff_t(ng * 6));
      int met = 0;
      auto dec = qhs_viterbi_k5_r56_hard(slice, met);
      if (met <= 4 && dec.size() >= 60) {
        std::vector<uint8_t> no_tail(dec.begin(), dec.end() - 4);
        if (try_crc_verify(no_tail)) break;
      }
      if (ng == max_grp) fallback_bits = std::move(dec);
    }
  } else {
    try_crc_verify(raw_bits);
  }

  if (!crc_ok) {
    final_payload_bytes = pack_bits_lsb(fallback_bits.data(), fallback_bits.size());
  }

  QhsResult res;
  res.phy = detected_phy;
  res.s_start_40 = int64_t(act0) * int64_t(decim);
  res.s_end_40 = int64_t(act1) * int64_t(decim);
  res.cfo_hz = float(win.cfo_rad * 2e6 / (2.0 * double(kPi)));
  res.evm_pct = win.evm_pct;
  res.sync_ok = true;
  res.crc_ok = crc_ok;
  res.sync_hash = sync_hash;
  res.qhs_clk6 = matched_clk6;
  res.crc_preload = matched_preload;
  res.payload_len = matched_dlen;
  res.sym_count = int(end_s);
  res.bytes = std::move(final_payload_bytes);

  if (keep_diag) {
    res.diag.fs_hz = 10e6f;
    res.diag.sps = 5.0f;
    res.diag.sym_start_idx = start + int(pay_sy_start) * 5;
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
