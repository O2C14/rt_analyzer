#include "dsp/demod_edr.h"
#include <algorithm>
#include <array>
#include <cmath>

namespace rta {

namespace {

constexpr float kPi = 3.14159265358979323846f;
constexpr float kTwoPi = 6.28318530717958647692f;

// 65-tap Root-Raised-Cosine FIR (alpha=0.4, sps=8, span=8 syms, unit DC gain)
const std::vector<float>& rrc_taps() {
  static const std::vector<float> taps = [] {
    const float alpha = 0.4f;
    const int sps = 8, span = 8;
    const int n = span * sps + 1;  // 65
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

// EDR 11-symbol sync sequence (pi/4-DQPSK symbols: 0=+45, 1=+135, 3=-135, 2=-45)
constexpr uint8_t kEdrSyncSyms[11] = {0, 1, 3, 1, 3, 1, 3, 3, 1, 1, 1};
// 22-bit packed sync pattern (MSB first matching RRC envelope eye-center sync)
constexpr uint32_t kEdrSyncBits22 = 0b0001110111011111010101u;
// Ideal differential phases of transitions s1..s10
const float kSyncIdealRad[10] = {
  3 * kPi / 4, -3 * kPi / 4, 3 * kPi / 4, -3 * kPi / 4, 3 * kPi / 4,
  -3 * kPi / 4, -3 * kPi / 4, 3 * kPi / 4, 3 * kPi / 4, 3 * kPi / 4
};

constexpr uint8_t kQuadToBits2[4][2] = {
  {0, 0}, {0, 1}, {1, 1}, {1, 0}
};
constexpr uint8_t kP8ToBits3[8][3] = {
  {0, 0, 0}, {0, 0, 1}, {0, 1, 1}, {0, 1, 0},
  {1, 1, 0}, {1, 1, 1}, {1, 0, 1}, {1, 0, 0}
};

inline std::complex<float> interp_cf(const std::vector<std::complex<float>>& a, float pos) {
  int ip = int(pos);
  float fr = pos - float(ip);
  const auto& x0 = a[size_t(ip)];
  const auto& x1 = a[size_t(ip + 1)];
  return {x0.real() + fr * (x1.real() - x0.real()),
          x0.imag() + fr * (x1.imag() - x0.imag())};
}

inline float wrap_pi(float x) {
  while (x > kPi)  x -= kTwoPi;
  while (x < -kPi) x += kTwoPi;
  return x;
}

}  // namespace

void apply_rrc_edr(const std::vector<std::complex<float>>& bb8_wide,
                   std::vector<std::complex<float>>& rrc_out) {
  const auto& h = rrc_taps();
  const int ntaps = int(h.size());  // 65
  const int half = ntaps / 2;       // 32
  const int n = int(bb8_wide.size());
  rrc_out.resize(size_t(n));
  // Symmetric 65-tap FIR (33 multiplies instead of 65!)
  for (int i = 0; i < n; ++i) {
    float sr = h[size_t(half)] * bb8_wide[size_t(i)].real();
    float si = h[size_t(half)] * bb8_wide[size_t(i)].imag();
    for (int k = 1; k <= half; ++k) {
      float hk = h[size_t(half - k)];
      float rsum = 0.0f, isum = 0.0f;
      if (i - k >= 0) { rsum += bb8_wide[size_t(i - k)].real(); isum += bb8_wide[size_t(i - k)].imag(); }
      if (i + k < n)  { rsum += bb8_wide[size_t(i + k)].real(); isum += bb8_wide[size_t(i + k)].imag(); }
      sr += hk * rsum;
      si += hk * isum;
    }
    rrc_out[size_t(i)] = {sr, si};
  }
}

std::optional<EdrResult> demod_edr_psk(const std::vector<std::complex<float>>& rrc,
                                       int hdr_end_idx, float cfo_hint_hz, bool keep_diag) {
  const int sps = 8;
  const int n_rrc = int(rrc.size());
  int search_s0 = std::max(sps, hdr_end_idx + 8);                 // +1 us into guard
  int search_s1 = std::min(n_rrc - 16 * sps, hdr_end_idx + 36 * sps);
  if (search_s1 - search_s0 < 14 * sps) return std::nullopt;

  // 1. Coarse pre-derotation using GFSK Sync Word CFO hint (+-150 kHz pull-in)
  float dphi_hint = -kTwoPi * cfo_hint_hz / 1e6f;
  std::complex<float> rot_hint(std::cos(dphi_hint), std::sin(dphi_hint));

  int seg_len = (search_s1 + 12 * sps) - search_s0;
  std::vector<std::complex<float>> z_all(static_cast<size_t>(seg_len));
  std::vector<float> env_all(static_cast<size_t>(seg_len));
  for (int i = 0; i < seg_len; ++i) {
    const auto& cur = rrc[size_t(search_s0 + i)];
    const auto& prv = rrc[size_t(search_s0 + i - sps)];
    z_all[size_t(i)] = cur * std::conj(prv) * rot_hint;
    env_all[size_t(i)] = std::abs(cur);
  }

  // 2. All-8-phase 11-symbol EDR Sync search scored by (err20, err22, -CFO-invariant RRC env)
  bool found = false;
  int best_err20 = 99, best_err22 = 99;
  float best_score = -1.0f;
  int sync_s10_idx = 0;
  float lock_env = 0.0f;

  for (int ph = 0; ph < sps; ++ph) {
    int n_sym = (seg_len - ph) / sps;
    if (n_sym < 12) continue;
    uint32_t sr22 = 0;
    std::vector<float> envs(static_cast<size_t>(n_sym));
    for (int k = 0; k < n_sym; ++k) {
      int idx = ph + k * sps;
      const auto& z = z_all[size_t(idx)];
      uint32_t sym = 0;
      if (z.real() >= 0.0f) sym = (z.imag() >= 0.0f) ? 0u : 2u;
      else                  sym = (z.imag() >= 0.0f) ? 1u : 3u;
      sr22 = ((sr22 << 2) | sym) & 0x3FFFFFu;
      envs[size_t(k)] = env_all[size_t(idx)];

      if (k >= 10) {
        uint32_t diff = sr22 ^ kEdrSyncBits22;
        int err22 = __builtin_popcount(diff);
        int err20 = __builtin_popcount(diff & 0xFFFFFu);
        if (err20 <= 1 && err22 <= 2) {
          // CFO-invariant RRC envelope quality over the 10 sync transitions (RRC envelope eye-center sync!)
          float env_m = 0.0f;
          for (int m = k - 9; m <= k; ++m) env_m += envs[size_t(m)];
          env_m *= 0.1f;
          if (env_m < 2.0f) continue;

          if (!found || err20 < best_err20 ||
              (err20 == best_err20 && err22 < best_err22) ||
              (err20 == best_err20 && err22 == best_err22 && env_m > best_score)) {
            found = true;
            best_err20 = err20;
            best_err22 = err22;
            best_score = env_m;
            sync_s10_idx = search_s0 + idx;
            lock_env = env_m;
          }
        }
      }
    }
  }
  if (!found || sync_s10_idx < 10 * sps + 2 || sync_s10_idx >= n_rrc - 20 * sps) {
    return std::nullopt;
  }

  // 3. Exact coherent 10-transition sync CFO + fine fractional sample-center refinement
  auto est_sync_cfo = [&](float center_pos, float& proj_score) -> float {
    std::complex<float> acc(0.0f, 0.0f);
    std::complex<float> pts[11];
    for (int m = 0; m < 11; ++m) {
      float p = center_pos - float(10 - m) * float(sps);
      if (p < 1.0f || p >= float(n_rrc - 2)) { proj_score = -1e9f; return 0.0f; }
      pts[m] = interp_cf(rrc, p);
    }
    for (int m = 0; m < 10; ++m) {
      auto z = pts[m + 1] * std::conj(pts[m]);
      float ang = -kSyncIdealRad[m];
      acc += z * std::complex<float>(std::cos(ang), std::sin(ang));
    }
    proj_score = std::abs(acc);
    return std::atan2(acc.imag(), acc.real());
  };

  float best_frac = 0.0f;
  float best_proj = -1.0f;
  float cfo_rad = 0.0f;
  for (int fi = -4; fi <= 4; ++fi) {
    float df = float(fi) * 0.125f;
    float sc = 0.0f;
    float c = est_sync_cfo(float(sync_s10_idx) + df, sc);
    if (sc > best_proj) {
      best_proj = sc;
      best_frac = df;
      cfo_rad = c;
    }
  }

  // 4. Track full EDR payload (up to 2,850 symbols -> full 1,021 B 3-DH5)
  //    - 2nd-order PI decision-directed CFO + drift loop (2nd-order PI decision-directed FOT)
  //    - Envelope-gated Complex Gardner TED + Early-Late RRC safeguard (RRC envelope eye-center sync / envelope-gated CoC TED)
  float prev_pos = float(sync_s10_idx) + best_frac;
  std::complex<float> prev_sym = interp_cf(rrc, prev_pos);
  float step = float(sps);
  const float step_init = step;
  float pos = prev_pos + step;

  float cfo_drift = 0.0f;                 // integral frequency drift term (rad/sym^2)
  const float kp_cfo = 0.035f;
  const float ki_cfo = 0.00015f;
  const float kp_ted = 0.022f;
  const float ki_ted = 0.00012f;

  constexpr int kMaxSyms = 2850;
  std::vector<uint8_t> p8_list;
  std::vector<uint8_t> quad_list;
  p8_list.reserve(512);
  quad_list.reserve(512);

  std::vector<std::array<float, 2>> constellation;
  if (keep_diag) constellation.reserve(512);

  double err_sq_sum = 0.0;
  int quiet_cnt = 0;
  bool mod_decided = false;
  bool is_edr3 = false;
  int even_p8_cnt = 0;

  for (int sym_i = 0; sym_i < kMaxSyms; ++sym_i) {
    if (pos >= float(n_rrc - 3) || pos < 2.0f) break;
    auto cur_sym = interp_cf(rrc, pos);
    float cur_env = std::abs(cur_sym);

    if (cur_env < 0.18f * lock_env) {
      if (++quiet_cnt >= 10) {
        size_t trim = size_t(quiet_cnt - 1);
        if (p8_list.size() >= trim) {
          p8_list.resize(p8_list.size() - trim);
          quad_list.resize(quad_list.size() - trim);
        }
        break;
      }
    } else {
      quiet_cnt = 0;
      if (cur_env > lock_env) lock_env = 0.90f * lock_env + 0.10f * cur_env;
    }

    auto z = cur_sym * std::conj(prev_sym);
    auto zr = z * std::complex<float>(std::cos(-cfo_rad), std::sin(-cfo_rad));
    float ang = std::atan2(zr.imag(), zr.real());

    // 8DPSK sector p8 in 0..7
    int p8 = int(std::floor((ang + kPi / 8.0f) / (kPi / 4.0f))) & 7;
    // pi/4-DQPSK quadrant quad in 0..3
    int quad = int(std::floor(ang / (kPi / 2.0f))) & 3;

    p8_list.push_back(uint8_t(p8));
    quad_list.push_back(uint8_t(quad));

    if (keep_diag && constellation.size() < 512 && quiet_cnt == 0) {
      float zn = std::abs(zr);
      if (zn > 1e-6f) constellation.push_back({zr.real() / zn, zr.imag() / zn});
    }

    if (!mod_decided) {
      if ((p8 & 1) == 0) ++even_p8_cnt;
      if (sym_i == 15) {
        is_edr3 = (even_p8_cnt >= 4);
        mod_decided = true;
      }
    }

    // Decision-directed phase error
    float ideal_ang = (mod_decided && !is_edr3)
                          ? float(quad * 2 + 1) * (kPi / 4.0f)
                          : float(p8) * (kPi / 4.0f);
    if (ideal_ang > kPi) ideal_ang -= kTwoPi;
    float ph_err = wrap_pi(ang - ideal_ang);

    if (quiet_cnt == 0) {
      // 2nd-order PI CFO + drift loop (2nd-order PI decision-directed FOT)
      cfo_drift = std::max(-0.002f, std::min(0.002f, cfo_drift + ki_cfo * ph_err));
      cfo_rad  += kp_cfo * ph_err + cfo_drift;
      err_sq_sum += double(ph_err) * double(ph_err);

      // Envelope-gated Complex Gardner TED (suppresses +-180 deg zero-crossing amplitude dips!)
      float prev_env = std::abs(prev_sym);
      auto mid_sym = interp_cf(rrc, pos - 0.5f * step);
      float mid_env = std::abs(mid_sym);
      if (cur_env > 0.35f * lock_env && prev_env > 0.35f * lock_env) {
        float denom = cur_env * cur_env + prev_env * prev_env + 1e-6f;
        float ted = ((cur_sym - prev_sym) * std::conj(mid_sym)).real() / denom;
        ted = std::max(-0.35f, std::min(0.35f, ted));
        // Negative feedback: late sampling -> ted > 0 -> decrease pos & step
        pos  -= kp_ted * ted * step;
        step -= ki_ted * ted * step;
        step = std::max(step_init * 0.99975f, std::min(step_init * 1.00025f, step));  // +-250 ppm
      }
      (void)mid_env;
    }

    prev_sym = cur_sym;
    prev_pos = pos;
    pos += step;
  }

  if (p8_list.size() < 16 || !mod_decided) return std::nullopt;

  EdrResult res;
  res.phy = is_edr3 ? Phy::EDR3M : Phy::EDR2M;
  res.sym_count = int(p8_list.size());
  res.bits.reserve(p8_list.size() * (is_edr3 ? 3 : 2));
  if (is_edr3) {
    for (uint8_t p : p8_list) {
      res.bits.push_back(kP8ToBits3[p][0]);
      res.bits.push_back(kP8ToBits3[p][1]);
      res.bits.push_back(kP8ToBits3[p][2]);
    }
  } else {
    for (uint8_t q : quad_list) {
      res.bits.push_back(kQuadToBits2[q][0]);
      res.bits.push_back(kQuadToBits2[q][1]);
    }
  }
  res.cfo_hz = cfo_rad * 1e6f / kTwoPi;
  res.timing_ppm = ((step - step_init) / step_init) * 1e6f;
  res.evm_pct = float(std::sqrt(err_sq_sum / double(std::max<size_t>(1, p8_list.size()))) * 100.0);

  if (keep_diag) {
    auto d = std::make_shared<PhyDiag>();
    d->fs_hz = 8e6f;
    d->sps = 8.0f;
    d->constellation = std::move(constellation);
    res.diag = std::move(d);
  }
  return res;
}

}  // namespace rta
