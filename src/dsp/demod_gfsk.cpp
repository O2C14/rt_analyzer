#include "dsp/demod_gfsk.h"
#include "proto/bt_crc_whiten.h"
#include <algorithm>
#include <cmath>
#include <cstring>

namespace rta {

namespace {

constexpr float kPi = 3.14159265358979323846f;
constexpr float kTwoPi = 6.28318530717958647692f;

double bessel_i0(double x) {
  double sum = 1.0, term = 1.0, y = 0.25 * x * x;
  for (int k = 1; k < 25; ++k) {
    term *= y / (double(k) * double(k));
    sum += term;
    if (term < 1e-12 * sum) break;
  }
  return sum;
}

std::vector<float> make_kaiser_lpf(int ntaps, double fc_norm, double beta) {
  std::vector<float> h(static_cast<size_t>(ntaps));
  double M = double(ntaps - 1) * 0.5;
  double i0b = bessel_i0(beta);
  double sum = 0.0;
  for (int i = 0; i < ntaps; ++i) {
    double n = double(i) - M;
    double sinc = (std::abs(n) < 1e-12) ? (2.0 * fc_norm)
                                        : (std::sin(2.0 * M_PI * fc_norm * n) / (M_PI * n));
    double r = n / M;
    double win = bessel_i0(beta * std::sqrt(std::max(0.0, 1.0 - r * r))) / i0b;
    h[size_t(i)] = float(sinc * win);
    sum += h[size_t(i)];
  }
  for (auto& v : h) v = float(double(v) / sum);
  return h;
}

struct GfskFilters {
  std::vector<float> lpf1m;   // 65-tap @ 40 MSps, fc=0.85 MHz
  std::vector<float> lpf2m;   // 65-tap @ 40 MSps, fc=1.45 MHz
  std::vector<float> up2;     // 25-tap halfband-like Kaiser @ 16 MSps, fc=0.45

  GfskFilters() {
    lpf1m = make_kaiser_lpf(65, 0.85 / 40.0, 6.0);
    lpf2m = make_kaiser_lpf(65, 1.45 / 40.0, 6.0);
    up2   = make_kaiser_lpf(25, 0.225, 5.5);
    for (auto& v : up2) v *= 2.0f;  // unity gain for 2x zero-stuffed interpolation
  }
};

const GfskFilters& F() {
  static const GfskFilters f;
  return f;
}

// Compute robust (p90 + p10)/2 coarse CFO (peak/trough midpoint CFO peak/trough midpoint)
float estimate_coarse_cfo(const std::vector<float>& fm, const std::vector<float>& pwr) {
  float max_p = 0.0f;
  for (float v : pwr) if (v > max_p) max_p = v;
  float thr = 0.25f * max_p;
  std::vector<float> active;
  active.reserve(fm.size() / 2);
  for (size_t i = 0; i < fm.size(); ++i) {
    if (pwr[i] > thr) active.push_back(fm[i]);
  }
  if (active.size() < 32) return 0.0f;
  size_t i10 = active.size() / 10;
  size_t i90 = (active.size() * 9) / 10;
  std::nth_element(active.begin(), active.begin() + ptrdiff_t(i10), active.end());
  float p10 = active[i10];
  std::nth_element(active.begin(), active.begin() + ptrdiff_t(i90), active.end());
  float p90 = active[i90];
  return 0.5f * (p10 + p90);
}

void compute_fm_pwr(const std::vector<std::complex<float>>& bb,
                    std::vector<float>& fm, std::vector<float>& pwr) {
  if (bb.size() < 2) { fm.clear(); pwr.clear(); return; }
  size_t n = bb.size() - 1;
  fm.resize(n);
  pwr.resize(n);
  for (size_t i = 0; i < n; ++i) {
    // bb[i+1] * conj(bb[i])
    float ar = bb[i + 1].real(), ai = bb[i + 1].imag();
    float br = bb[i].real(),     bi = bb[i].imag();
    float re = ar * br + ai * bi;
    float im = ai * br - ar * bi;
    fm[i]  = std::atan2(im, re);
    pwr[i] = ar * ar + ai * ai;
  }
}

std::shared_ptr<PhyDiag> make_gfsk_diag(const std::vector<float>& fm, const std::vector<float>& pwr,
                                        float fs_bb, int s_pat0, float sps,
                                        const std::vector<float>& soft) {
  auto d = std::make_shared<PhyDiag>();
  d->fs_hz = fs_bb;
  d->sps = sps;
  int start = std::max(0, s_pat0 - int(4 * sps));
  int end   = std::min(int(fm.size()), start + 4096);
  d->sym_start_idx = std::max(0, s_pat0 - start);
  float scale_hz = fs_bb / kTwoPi;
  d->fm.resize(size_t(end - start));
  d->mag.resize(size_t(end - start));
  for (int i = start; i < end; ++i) {
    d->fm[size_t(i - start)]  = fm[size_t(i)] * scale_hz;
    d->mag[size_t(i - start)] = std::sqrt(std::max(0.0f, pwr[size_t(i)]));
  }
  d->eye_soft.reserve(std::min<size_t>(soft.size(), 512));
  for (size_t i = 0; i < soft.size() && i < 512; ++i) {
    d->eye_soft.push_back(soft[i] * scale_hz);
  }
  return d;
}

}  // namespace

void downconvert_40_to_8(const std::complex<float>* iq40, size_t n, float off_mhz,
                         bool wide_2m, double fs_hz, std::vector<std::complex<float>>& out8) {
  const auto& taps = wide_2m ? F().lpf2m : F().lpf1m;
  const int ntaps = int(taps.size());
  const int half = ntaps / 2;
  const int decim = 5;
  if (n < size_t(ntaps)) { out8.clear(); return; }

  // Mix to baseband using recursive phasor (fast & phase-accurate)
  std::vector<std::complex<float>> mixed(n);
  double w = -2.0 * M_PI * (double(off_mhz) * 1e6) / fs_hz;
  double cs = std::cos(w), sn = std::sin(w);
  double cr = 1.0, ci = 0.0;
  // Remove burst DC first
  double dcr = 0.0, dci = 0.0;
  for (size_t i = 0; i < n; ++i) { dcr += iq40[i].real(); dci += iq40[i].imag(); }
  float mr = float(dcr / double(n)), mi = float(dci / double(n));

  for (size_t i = 0; i < n; ++i) {
    float xr = iq40[i].real() - mr;
    float xi = iq40[i].imag() - mi;
    mixed[i] = {float(xr * cr - xi * ci), float(xr * ci + xi * cr)};
    double ncr = cr * cs - ci * sn;
    double nci = cr * sn + ci * cs;
    cr = ncr; ci = nci;
    if ((i & 1023u) == 1023u) {
      double inv = 1.0 / std::sqrt(cr * cr + ci * ci);
      cr *= inv; ci *= inv;
    }
  }

  // Polyphase decimate by 5 (only compute every 5th output sample!)
  size_t n_out = (n - size_t(ntaps)) / size_t(decim) + 1;
  out8.resize(n_out);
  for (size_t o = 0; o < n_out; ++o) {
    size_t base = o * size_t(decim);
    float sr = 0.0f, si = 0.0f;
    for (int k = 0; k < ntaps; ++k) {
      float h = taps[size_t(k)];
      const auto& x = mixed[base + size_t(k)];
      sr += h * x.real();
      si += h * x.imag();
    }
    out8[o] = {sr, si};
  }
  (void)half;
}

void upsample_2x(const std::vector<std::complex<float>>& in8, std::vector<std::complex<float>>& out16) {
  const auto& taps = F().up2;
  const int ntaps = int(taps.size());  // 25 (odd -> half = 12)
  const int half = ntaps / 2;
  size_t n = in8.size();
  out16.resize(n * 2);
  // Polyphase 2x interpolation: even outputs use even taps, odd outputs use odd taps
  for (size_t i = 0; i < n; ++i) {
    // Output 2*i (aligned with in8[i])
    float er = 0.0f, ei = 0.0f;
    for (int k = 0; k < ntaps; k += 2) {
      int idx = int(i) + (half - k) / 2;
      if (idx >= 0 && idx < int(n)) {
        float h = taps[size_t(k)];
        er += h * in8[size_t(idx)].real();
        ei += h * in8[size_t(idx)].imag();
      }
    }
    out16[2 * i] = {er, ei};

    // Output 2*i + 1 (halfway between in8[i] and in8[i+1])
    float orr = 0.0f, oi = 0.0f;
    for (int k = 1; k < ntaps; k += 2) {
      int idx = int(i) + (half + 1 - k) / 2;
      if (idx >= 0 && idx < int(n)) {
        float h = taps[size_t(k)];
        orr += h * in8[size_t(idx)].real();
        oi  += h * in8[size_t(idx)].imag();
      }
    }
    out16[2 * i + 1] = {orr, oi};
  }
}

// ---------------------------------------------------------------------------
// Self-Normalizing Sign-Transition Gardner CDR + optional 3-tap FFF / 1-tap DFE
// ---------------------------------------------------------------------------
GfskSampleResult sample_gfsk_cdr(const std::vector<float>& fm, float start_pos, float sps,
                                 float cfo_rad, float fm_amp, size_t n_bits, bool use_dfe) {
  GfskSampleResult res;
  res.bits.reserve(n_bits);
  res.soft.reserve(n_bits);

  const int n_fm = int(fm.size());
  float pos = start_pos;
  float step = sps;
  const float step_init = sps;
  const float inv_amp = 1.0f / std::max(0.05f, fm_amp);  // self-normalization (self-normalizing Sign-Transition Gardner CDR!)

  // Narrow post-lock gains (tracking mode from self-normalizing Sign-Transition Gardner CDR)
  const float kp = 0.014f;
  const float ki = 0.00008f;

  float prev_val = 0.0f;
  std::vector<float> raw_y;
  if (use_dfe) raw_y.reserve(n_bits);

  for (size_t k = 0; k < n_bits; ++k) {
    int ip = int(pos);
    if (ip < 1 || ip >= n_fm - 2) break;
    float frac = pos - float(ip);
    float val = (fm[size_t(ip)] * (1.0f - frac) + fm[size_t(ip + 1)] * frac) - cfo_rad;
    res.soft.push_back(val);
    if (use_dfe) raw_y.push_back(val);
    else              res.bits.push_back(val >= 0.0f ? 1u : 0u);

    // Sign-Transition Gardner TED (self-normalizing Sign-Transition Gardner CDR): only update on bit transitions,
    // normalized by fm_amp -> invariant to modulation index h=0.32/0.50 & amplitude!
    if (k > 0 && ((val >= 0.0f) != (prev_val >= 0.0f))) {
      float mpos = pos - 0.5f * step;
      int mip = int(mpos);
      if (mip >= 0 && mip < n_fm - 1) {
        float mfrac = mpos - float(mip);
        float mid_val = (fm[size_t(mip)] * (1.0f - mfrac) + fm[size_t(mip + 1)] * mfrac) - cfo_rad;
        float err = (val >= 0.0f ? -mid_val : mid_val) * inv_amp;
        err = std::max(-0.5f, std::min(0.5f, err));
        pos  += kp * err * step;
        step += ki * err * step;
        step = std::max(step_init * 0.99975f, std::min(step_init * 1.00025f, step));  // +-250 ppm
      }
    }
    prev_val = val;
    pos += step;
  }

  // Optional 3-tap FFF + 1-tap DFE 3-tap FFF ([+1, +16, -1]/16) + 1-tap DFE (-0.12*amp*prev_sign)
  if (use_dfe && !raw_y.empty()) {
    size_t m = raw_y.size();
    res.bits.resize(m);
    float prev_sgn = 0.0f;
    for (size_t k = 0; k < m; ++k) {
      float y_prev = (k > 0) ? raw_y[k - 1] : raw_y[k];
      float y_cur  = raw_y[k];
      float y_next = (k + 1 < m) ? raw_y[k + 1] : raw_y[k];
      float fff = (16.0f * y_cur + y_prev - y_next) * (1.0f / 16.0f);
      float eq  = fff - 0.12f * fm_amp * prev_sgn;
      uint8_t b = (eq >= 0.0f) ? 1u : 0u;
      res.bits[k] = b;
      prev_sgn = b ? 1.0f : -1.0f;
    }
  }

  res.timing_ppm = ((step - step_init) / step_init) * 1e6f;
  return res;
}

// ---------------------------------------------------------------------------
// BLE 1M / 2M Demodulator (Known AAs + Blind AA Discovery)
// ---------------------------------------------------------------------------
void demod_ble_burst(const std::vector<std::complex<float>>& bb, int rf_ch, int rf_ch_alias,
                     Phy phy, int64_t burst_s0, double fs_capture, float peak_snr_db,
                     const KnownTargets& targets, const DemodConfig& cfg,
                     std::vector<PhyPacket>& out) {
  const int sps = 8;
  const float fs_bb = (phy == Phy::LE2M) ? 16e6f : 8e6f;
  if (bb.size() < size_t(70 * sps)) return;

  std::vector<float> fm, pwr;
  compute_fm_pwr(bb, fm, pwr);
  float rough_cfo = estimate_coarse_cfo(fm, pwr);

  // Build candidate folded RF channels (even channels only)
  std::vector<int> cand_rfs;
  if (rf_ch >= 0 && rf_ch <= 78 && (rf_ch % 2) == 0) cand_rfs.push_back(rf_ch);
  if (rf_ch_alias >= 0 && rf_ch_alias <= 78 && (rf_ch_alias % 2) == 0) cand_rfs.push_back(rf_ch_alias);
  if (cand_rfs.empty()) return;

  bool has_adv_ch = false, has_data_ch = false;
  for (int c : cand_rfs) {
    int bi = ble_rf_to_idx(c);
    if (bi >= 37) has_adv_ch = true;
    else if (bi >= 0) has_data_ch = true;
  }

  // Build list of known AAs to search
  struct AaTarget { uint32_t aa; uint32_t crc_init; bool crc_known; };
  std::vector<AaTarget> aa_list;
  if (has_adv_ch && phy == Phy::LE1M) {
    aa_list.push_back({uint32_t(kBleAdvAA), kBleAdvCrcInit, true});
  }
  if (has_data_ch) {
    for (const auto& lc : targets.le) {
      aa_list.push_back({lc.aa, lc.crc_init, lc.crc_known});
    }
  }

  const size_t before_out = out.size();

  // 1. Search known AAs across all 8 phases
  for (const auto& tgt : aa_list) {
    uint8_t pat36[36];
    // 4-bit preamble immediately preceding AA (Core Spec Vol 6B §2.1.1)
    uint8_t p0 = (tgt.aa & 1u) ? 1u : 0u;
    pat36[0] = p0; pat36[1] = p0 ^ 1u; pat36[2] = p0; pat36[3] = p0 ^ 1u;
    for (int i = 0; i < 32; ++i) pat36[4 + i] = uint8_t((tgt.aa >> i) & 1u);

    struct Cand { int samp_idx; int err; float eye; };
    std::vector<Cand> cands;

    for (int ph = 0; ph < sps; ++ph) {
      int n_sym = (int(fm.size()) - ph) / sps;
      if (n_sym < 52) continue;
      for (int h = 0; h <= n_sym - 36; ++h) {
        int err = 0;
        for (int k = 0; k < 36; ++k) {
          float v = fm[size_t(ph + (h + k) * sps)] - rough_cfo;
          uint8_t b = (v >= 0.0f) ? 1u : 0u;
          if (b != pat36[k]) {
            if (++err > cfg.aa_tol) break;
          }
        }
        if (err <= cfg.aa_tol) {
          float eye = 0.0f;
          for (int k = 0; k < 36; ++k) eye += std::abs(fm[size_t(ph + (h + k) * sps)] - rough_cfo);
          cands.push_back({ph + h * sps, err, eye / 36.0f});
        }
      }
    }
    if (cands.empty()) continue;

    // Cluster hits within +-12 samples (1.5 sym) and pick (min err, max eye)
    std::sort(cands.begin(), cands.end(), [](const Cand& a, const Cand& b) { return a.samp_idx < b.samp_idx; });
    size_t ci = 0;
    while (ci < cands.size()) {
      size_t cj = ci + 1;
      while (cj < cands.size() && cands[cj].samp_idx - cands[ci].samp_idx <= 12) ++cj;
      Cand best = cands[ci];
      for (size_t k = ci + 1; k < cj; ++k) {
        if (cands[k].err < best.err || (cands[k].err == best.err && cands[k].eye > best.eye))
          best = cands[k];
      }
      ci = cj;

      // Balanced refined CFO + FM amplitude from matched 36b Preamble+AA (frozen during payload!)
      if (best.samp_idx + 36 * sps >= int(fm.size())) continue;
      double sum1 = 0.0, sum0 = 0.0;
      int cnt1 = 0, cnt0 = 0;
      for (int k = 0; k < 36; ++k) {
        float v = fm[size_t(best.samp_idx + k * sps)];
        if (pat36[k]) { sum1 += v; ++cnt1; }
        else          { sum0 += v; ++cnt0; }
      }
      float pos_m = cnt1 ? float(sum1 / cnt1) : rough_cfo + 0.2f;
      float neg_m = cnt0 ? float(sum0 / cnt0) : rough_cfo - 0.2f;
      float cfo_rad = 0.5f * (pos_m + neg_m);
      float fm_amp  = std::max(0.05f, 0.5f * (pos_m - neg_m));
      float cfo_hz  = cfo_rad * fs_bb / kTwoPi;

      float pdu_start = float(best.samp_idx + 36 * sps);
      auto hdr_res = sample_gfsk_cdr(fm, pdu_start, float(sps), cfo_rad, fm_amp, 16, false);
      if (hdr_res.bits.size() < 16) continue;

      bool resolved = false;
      int chosen_rf = cand_rfs[0];
      std::vector<uint8_t> chosen_pdu;
      bool chosen_crc_ok = false;
      float chosen_ppm = 0.0f;
      size_t chosen_bits = 0;
      std::vector<float> chosen_soft;

      // Try raw CDR first; if CRC fails, retry with 3-tap FFF + 1-tap DFE ISI equalizer!
      for (int pass = 0; pass < 2 && !chosen_crc_ok; ++pass) {
        bool use_dfe = (pass == 1);
        for (int try_rf : cand_rfs) {
          int bi = ble_rf_to_idx(try_rf);
          if (bi < 0) continue;
          if (tgt.aa == uint32_t(kBleAdvAA) && bi < 37) continue;
          if (tgt.aa != uint32_t(kBleAdvAA) && bi >= 37) continue;

          std::vector<uint8_t> hdr_b;
          ble_dewhiten_to_bytes(hdr_res.bits.data(), 16, bi, hdr_b);
          if (hdr_b.size() < 2) continue;
          size_t plen = (tgt.aa == uint32_t(kBleAdvAA)) ? size_t(hdr_b[1] & 0x3Fu) : size_t(hdr_b[1]);
          if (tgt.aa == uint32_t(kBleAdvAA) && plen > 37) continue;
          if (plen > 255) continue;

          size_t tot_bits = (2 + plen + 3) * 8;
          auto pdu_res = sample_gfsk_cdr(fm, pdu_start, float(sps), cfo_rad, fm_amp, tot_bits, use_dfe);
          if (pdu_res.bits.size() < tot_bits) continue;

          std::vector<uint8_t> pdu_b;
          ble_dewhiten_to_bytes(pdu_res.bits.data(), tot_bits, bi, pdu_b);
          bool ok = tgt.crc_known && ble_crc24_check(pdu_b.data(), pdu_b.size(), tgt.crc_init);
          if (ok) {
            resolved = true;
            chosen_rf = try_rf;
            chosen_pdu = std::move(pdu_b);
            chosen_crc_ok = true;
            chosen_ppm = pdu_res.timing_ppm;
            chosen_bits = tot_bits;
            chosen_soft = std::move(pdu_res.soft);
            break;
          }
          if (!resolved && pass == 0 && try_rf == cand_rfs[0]) {
            resolved = true;
            chosen_rf = try_rf;
            chosen_pdu = std::move(pdu_b);
            chosen_crc_ok = false;
            chosen_ppm = pdu_res.timing_ppm;
            chosen_bits = tot_bits;
            chosen_soft = std::move(pdu_res.soft);
          }
        }
      }
      if (!resolved) continue;

      PhyPacket pp;
      pp.phy = phy;
      int64_t off_samps = int64_t(std::llround(double(best.samp_idx) * fs_capture / double(fs_bb)));
      int64_t dur_samps = int64_t(std::llround(double(36 + chosen_bits) * double(sps) * fs_capture / double(fs_bb)));
      pp.t_start = burst_s0 + off_samps;
      pp.t_end = pp.t_start + dur_samps;
      pp.rf_ch = chosen_rf;
      pp.rf_ch_alias = rf_ch_alias;
      pp.snr_db = peak_snr_db;
      pp.rssi_dbm = -92.0f + peak_snr_db;
      pp.cfo_hz = cfo_hz;
      pp.timing_ppm = chosen_ppm;
      pp.fm_dev_hz = fm_amp * fs_bb / kTwoPi;
      pp.aa = tgt.aa;
      pp.aa_errs = uint8_t(best.err);
      pp.aa_blind = false;
      pp.le_resolved = true;
      pp.le_pdu = std::move(chosen_pdu);
      pp.crc_checked = tgt.crc_known;
      pp.crc_ok = chosen_crc_ok;
      if (cfg.keep_diag) {
        pp.diag = make_gfsk_diag(fm, pwr, fs_bb, best.samp_idx, float(sps), chosen_soft);
      }
      out.push_back(std::move(pp));
    }
  }

  // 2. Blind BLE AA Discovery (only if no known AA matched & blind_le enabled & data channel)
  if (out.size() == before_out && cfg.blind_le && has_data_ch) {
    // Find burst energy start (first sample > 25% max power)
    float max_p = 0.0f;
    for (float v : pwr) if (v > max_p) max_p = v;
    int p_start = 0;
    while (p_start < int(pwr.size()) && pwr[size_t(p_start)] < 0.20f * max_p) ++p_start;
    int search_end = std::min(int(fm.size()) - 72 * sps, p_start + 40 * sps);
    if (search_end <= p_start) return;

    // Scan 8 phases for 8-bit alternating preamble (10101010 or 01010101) with strong eye
    // followed by a valid Core Spec BLE Data Access Address!
    int best_s0 = -1;
    uint32_t best_aa = 0;
    float best_eye = 0.0f;
    float best_cfo = rough_cfo;
    float best_amp = 0.2f;

    const int pre_len = (phy == Phy::LE2M) ? 16 : 8;
    for (int ph = 0; ph < sps; ++ph) {
      int h0 = std::max(0, (p_start - ph) / sps);
      int h1 = (search_end - ph) / sps;
      for (int h = h0; h < h1; ++h) {
        int s0 = ph + h * sps;
        if (s0 + (pre_len + 32 + 40) * sps >= int(fm.size())) break;

        // Check alternating preamble of length pre_len (0 errors!)
        uint8_t first_b = (fm[size_t(s0)] - rough_cfo >= 0.0f) ? 1u : 0u;
        bool pre_ok = true;
        double sum1 = 0.0, sum0 = 0.0;
        int c1 = 0, c0 = 0;
        for (int k = 0; k < pre_len; ++k) {
          float v = fm[size_t(s0 + k * sps)];
          uint8_t b = (v - rough_cfo >= 0.0f) ? 1u : 0u;
          if (b != ((first_b ^ (k & 1)) & 1u)) { pre_ok = false; break; }
          if (b) { sum1 += v; ++c1; } else { sum0 += v; ++c0; }
        }
        if (!pre_ok || c1 == 0 || c0 == 0) continue;

        float cfo_r = 0.5f * float(sum1 / c1 + sum0 / c0);
        float amp_r = 0.5f * float(sum1 / c1 - sum0 / c0);
        // Reject noise: BLE 1M dev ~= 250 kHz -> ~0.196 rad @ 8M; BLE 2M dev ~= 500 kHz -> ~0.196 rad @ 16M
        if (amp_r < 0.08f || amp_r > 0.45f) continue;

        // Extract 32-bit candidate AA
        uint32_t aa = 0;
        for (int k = 0; k < 32; ++k) {
          float v = fm[size_t(s0 + (pre_len + k) * sps)] - cfo_r;
          if (v >= 0.0f) aa |= (1u << k);
        }
        // Preamble LSB must match AA bit 0!
        if ((aa & 1u) != first_b) continue;
        if (!ble_aa_is_valid_data(aa)) continue;

        // Eye quality over preamble + AA
        float eye = 0.0f;
        for (int k = 0; k < pre_len + 32; ++k)
          eye += std::abs(fm[size_t(s0 + k * sps)] - cfo_r);
        eye /= float(pre_len + 32);

        if (eye > best_eye) {
          best_eye = eye;
          best_s0 = s0;
          best_aa = aa;
          best_cfo = cfo_r;
          best_amp = amp_r;
        }
      }
    }

    if (best_s0 >= 0) {
      float pdu_start = float(best_s0 + (pre_len + 32) * sps);
      size_t max_bits = std::min<size_t>(2160, size_t(std::max(0, (int(fm.size()) - int(pdu_start)) / sps)));
      if (max_bits >= 40) {
        auto pdu_res = sample_gfsk_cdr(fm, pdu_start, float(sps), best_cfo, best_amp, max_bits, false);
        PhyPacket pp;
        pp.phy = phy;
        int64_t off_samps = int64_t(std::llround(double(best_s0) * fs_capture / double(fs_bb)));
        pp.t_start = burst_s0 + off_samps;
        pp.t_end = pp.t_start + int64_t(std::llround(double(pre_len + 32 + pdu_res.bits.size()) * sps * fs_capture / double(fs_bb)));
        pp.rf_ch = rf_ch;
        pp.rf_ch_alias = rf_ch_alias;
        pp.snr_db = peak_snr_db;
        pp.rssi_dbm = -92.0f + peak_snr_db;
        pp.cfo_hz = best_cfo * fs_bb / kTwoPi;
        pp.timing_ppm = pdu_res.timing_ppm;
        pp.fm_dev_hz = best_amp * fs_bb / kTwoPi;
        pp.aa = best_aa;
        pp.aa_blind = true;
        pp.raw_bits = std::move(pdu_res.bits);
        out.push_back(std::move(pp));
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Classic BR Sync Word Finder (Known LAPs + Blind BCH(64,30) Hunter)
// ---------------------------------------------------------------------------
void refine_classic_ac_sync_cfo(const std::vector<float>& fm, int s_sw0, uint64_t sw64, int sps,
                                int& best_s_sw0, float& cfo_rad, float& fm_amp) {
  best_s_sw0 = s_sw0;
  const int L = 64 * sps;
  if (sps <= 0 || s_sw0 < 0 || s_sw0 + L > int(fm.size())) return;

  // Precomputed Gaussian pulse (BT=0.5, span=3 symbols) at sps=8 (or computed on demand)
  static const std::array<float, 25> kGauss8 = [] {
    std::array<float, 25> g{};
    const double bt = 0.5;
    const double sigma = std::sqrt(std::log(2.0)) / (2.0 * M_PI * bt);
    double sum = 0.0;
    for (int i = 0; i < 25; ++i) {
      double t = (double(i) - 12.0) / 8.0;
      double v = std::exp(-0.5 * (t / sigma) * (t / sigma));
      g[size_t(i)] = float(v);
      sum += v;
    }
    for (auto& x : g) x = float(double(x) / sum);
    return g;
  }();

  // Build ideal zero-CFO BT=0.5 GFSK FM template a[0..L-1] (unit amplitude +-1 before h*pi/sps)
  std::vector<float> a(size_t(L), 0.0f);
  const int half = 12;
  for (int k = 0; k < L; ++k) {
    float acc = 0.0f;
    for (int j = -half; j <= half; ++j) {
      int idx = k + j;
      int bit_i = idx / sps;
      float bit_v = 0.0f;
      if (bit_i >= 0 && bit_i < 64) {
        bit_v = ((sw64 >> bit_i) & 1ULL) ? 1.0f : -1.0f;
      }
      acc += bit_v * kGauss8[size_t(j + half)];
    }
    a[size_t(k)] = acc;
  }

  double mean_a = 0.0;
  for (float v : a) mean_a += v;
  mean_a /= double(L);
  double var_a = 0.0;
  for (float v : a) {
    double da = double(v) - mean_a;
    var_a += da * da;
  }
  if (var_a < 1e-6) return;

  // Fine continuous-FM matched-filter lag search [-4..+4] samples (CFO-invariant via zero-mean a)
  int lag_lo = std::max(-4, -s_sw0);
  int lag_hi = std::min(4, int(fm.size()) - L - s_sw0);
  double best_corr = -1e30;
  int best_lag = 0;
  for (int lag = lag_lo; lag <= lag_hi; ++lag) {
    const float* b = fm.data() + (s_sw0 + lag);
    double corr = 0.0;
    for (int k = 0; k < L; ++k) {
      corr += double(b[k]) * (double(a[size_t(k)]) - mean_a);
    }
    if (corr > best_corr) {
      best_corr = corr;
      best_lag = lag;
    }
  }
  best_s_sw0 = s_sw0 + best_lag;

  // Exact data-unbiased least-squares fit: fm[k] ≈ scale * a[k] + cfo_rad
  const float* b = fm.data() + best_s_sw0;
  double mean_b = 0.0;
  for (int k = 0; k < L; ++k) mean_b += double(b[k]);
  mean_b /= double(L);

  double cov_ab = 0.0;
  for (int k = 0; k < L; ++k) {
    cov_ab += (double(a[size_t(k)]) - mean_a) * (double(b[k]) - mean_b);
  }
  double scale = std::clamp(cov_ab / var_a, 0.04, 0.60);
  cfo_rad = float(mean_b - scale * mean_a);
  fm_amp = float(scale);
}

void find_classic_sync_hits(const std::vector<std::complex<float>>& bb8,
                            const std::vector<float>& fm, const std::vector<float>& pwr,
                            const KnownTargets& targets, const DemodConfig& cfg,
                            std::vector<ClassicSyncHit>& hits) {
  hits.clear();
  const int sps = 8;
  if (bb8.size() < size_t(120 * sps)) return;

  float rough_cfo = estimate_coarse_cfo(fm, pwr);

  // Build sync table: GIAC + LIAC + learned LAPs
  std::vector<std::pair<uint32_t, uint64_t>> syncs;
  syncs.push_back({kGiacLap, bt_lap_to_sync_word(kGiacLap)});
  syncs.push_back({kLiacLap, bt_lap_to_sync_word(kLiacLap)});
  for (const auto& pic : targets.bredr) {
    uint32_t lap = pic.lap & 0xFFFFFFu;
    if (lap == kGiacLap || lap == kLiacLap) continue;
    syncs.push_back({lap, bt_lap_to_sync_word(lap)});
  }

  struct RawHit { int s_sw0; uint32_t lap; uint64_t sw64; int err; float eye; bool blind; };
  std::vector<RawHit> raw_hits;

  // 1. Search known LAP sync words across all 8 phases
  for (const auto& kv : syncs) {
    uint32_t lap = kv.first;
    uint64_t sw64 = kv.second;
    std::vector<RawHit> cands;
    for (int ph = 0; ph < sps; ++ph) {
      int n_sym = (int(fm.size()) - ph) / sps;
      if (n_sym < 122) continue;
      uint64_t sr = 0;
      for (int i = 0; i < 63; ++i) {
        if (fm[size_t(ph + i * sps)] - rough_cfo >= 0.0f) sr |= (1ULL << i);
      }
      for (int i = 63; i < n_sym; ++i) {
        uint64_t b = (fm[size_t(ph + i * sps)] - rough_cfo >= 0.0f) ? 1ULL : 0ULL;
        if (i == 63) sr |= (b << 63);
        else         sr = (sr >> 1) | (b << 63);
        int err = __builtin_popcountll(sr ^ sw64);
        if (err <= cfg.sw_tol) {
          int h = i - 63;
          float eye = 0.0f;
          for (int k = 0; k < 64; ++k) eye += std::abs(fm[size_t(ph + (h + k) * sps)] - rough_cfo);
          cands.push_back({ph + h * sps, lap, sw64, err, eye / 64.0f, false});
        }
      }
    }
    if (cands.empty()) continue;
    std::sort(cands.begin(), cands.end(), [](const RawHit& a, const RawHit& b) { return a.s_sw0 < b.s_sw0; });
    size_t ci = 0;
    while (ci < cands.size()) {
      size_t cj = ci + 1;
      while (cj < cands.size() && cands[cj].s_sw0 - cands[ci].s_sw0 <= 16) ++cj;
      RawHit best = cands[ci];
      for (size_t k = ci + 1; k < cj; ++k) {
        if (cands[k].err < best.err || (cands[k].err == best.err && cands[k].eye > best.eye))
          best = cands[k];
      }
      raw_hits.push_back(best);
      ci = cj;
    }
  }

  // 2. Blind BCH(64,30) LAP discovery if no known LAP matched!
  if (raw_hits.empty() && cfg.blind_bredr) {
    // Only scan the first ~220 symbols (access code always sits near burst start) across all 8 phases
    float max_p = 0.0f;
    for (float v : pwr) if (v > max_p) max_p = v;
    int p_start = 0;
    while (p_start < int(pwr.size()) && pwr[size_t(p_start)] < 0.15f * max_p) ++p_start;
    int win_end = std::min(int(fm.size()), p_start + 220 * sps);

    std::vector<RawHit> bcands;
    for (int ph = 0; ph < sps; ++ph) {
      int s0 = std::max(ph, p_start - (p_start % sps) + ph);
      if (s0 >= win_end) continue;
      int n_sym = (win_end - s0) / sps;
      if (n_sym < 64) continue;
      std::vector<uint8_t> bits(static_cast<size_t>(n_sym));
      for (int i = 0; i < n_sym; ++i) {
        bits[size_t(i)] = (fm[size_t(s0 + i * sps)] - rough_cfo >= 0.0f) ? 1u : 0u;
      }
      auto bhits = bt_blind_find_laps(bits.data(), bits.size(), /*allow_1bit=*/true);
      for (const auto& bh : bhits) {
        int sw_s0 = s0 + int(bh.start_bit) * sps;
        if (sw_s0 + 122 * sps >= int(fm.size())) continue;
        float eye = 0.0f;
        for (int k = 0; k < 64; ++k) eye += std::abs(fm[size_t(sw_s0 + k * sps)] - rough_cfo);
        bcands.push_back({sw_s0, bh.lap, bh.sync_word, int(bh.err_bits), eye / 64.0f, true});
      }
    }
    if (!bcands.empty()) {
      std::sort(bcands.begin(), bcands.end(), [](const RawHit& a, const RawHit& b) { return a.s_sw0 < b.s_sw0; });
      size_t ci = 0;
      while (ci < bcands.size()) {
        size_t cj = ci + 1;
        while (cj < bcands.size() && bcands[cj].s_sw0 - bcands[ci].s_sw0 <= 16) ++cj;
        RawHit best = bcands[ci];
        for (size_t k = ci + 1; k < cj; ++k) {
          if (bcands[k].err < best.err || (bcands[k].err == best.err && bcands[k].eye > best.eye))
            best = bcands[k];
        }
        raw_hits.push_back(best);
        ci = cj;
      }
    }
  }

  // Deduplicate overlapping hits across LAPs
  std::sort(raw_hits.begin(), raw_hits.end(), [](const RawHit& a, const RawHit& b) { return a.s_sw0 < b.s_sw0; });
  for (const auto& rh : raw_hits) {
    if (!hits.empty() && std::abs(rh.s_sw0 - hits.back().s_sw0) < 32) {
      if (rh.err < hits.back().sw_err) hits.pop_back();
      else continue;
    }
    if (rh.s_sw0 + 122 * sps >= int(fm.size())) continue;

    // Refined timing + data-unbiased CFO via continuous-FM matched filter (BT=0.5 GFSK template)
    int ref_s_sw0 = rh.s_sw0;
    float cfo_r = rough_cfo;
    float amp_r = 0.12f;
    refine_classic_ac_sync_cfo(fm, rh.s_sw0, rh.sw64, sps, ref_s_sw0, cfo_r, amp_r);

    double psum = 0.0;
    int pcnt = 0;
    for (int k = ref_s_sw0; k < std::min(int(pwr.size()), ref_s_sw0 + 122 * sps); ++k) {
      psum += pwr[size_t(k)];
      ++pcnt;
    }

    ClassicSyncHit ch;
    ch.s_sw0 = ref_s_sw0;
    ch.lap = rh.lap;
    ch.sw64 = rh.sw64;
    ch.sw_err = uint8_t(rh.err);
    ch.blind = rh.blind;
    ch.cfo_rad_gfsk = cfo_r;
    ch.cfo_hz_gfsk = cfo_r * 8e6f / kTwoPi;
    ch.fm_amp = amp_r;
    ch.sig_pwr = pcnt ? float(psum / pcnt) : 0.0f;
    hits.push_back(ch);
  }
}

}  // namespace rta
