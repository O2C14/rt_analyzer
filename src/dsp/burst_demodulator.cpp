#include "dsp/dsp.h"
#include "dsp/demod_gfsk.h"
#include "dsp/demod_edr.h"
#include "dsp/demod_mhdt.h"
#include "dsp/demod_qhs.h"
#include <algorithm>
#include <cmath>
#include <vector>

namespace rta {

namespace {

class BurstDemodulatorImpl : public BurstDemodulator {
 public:
  explicit BurstDemodulatorImpl(const DemodConfig& cfg) : cfg_(cfg) {}

  void process(const BurstJob& job, const std::complex<float>* iq_in, size_t n_in,
               const KnownTargets& targets, std::vector<PhyPacket>& out) override {
    if (n_in < 400) return;

    const int rf_ch = (job.lo_mhz + job.off_mhz) - 2402;
    if (rf_ch < 0 || rf_ch > 78) return;
    const bool is_80m = (cfg_.fs_hz > 60e6);
    int rf_ch_alias = -1;
    if (!is_80m) {
      if (rf_ch + 40 <= 78)      rf_ch_alias = rf_ch + 40;
      else if (rf_ch - 40 >= 0)  rf_ch_alias = rf_ch - 40;
    }

    // If captured at 80 MSps, shift burst to DC and 2x-decimate with a flat 10 MHz LPF -> 40 MSps
    const std::complex<float>* iq40 = iq_in;
    size_t n = n_in;
    float eff_off_mhz = float(job.off_mhz);
    double eff_fs = cfg_.fs_hz;
    const int64_t t_scale = is_80m ? 2 : 1;

    if (is_80m) {
      // 15-tap Hann-windowed sinc LPF (fc = 10 MHz @ 80 MSps -> flat <0.05 dB over +/-4 MHz)
      static constexpr int kTaps = 15;
      static constexpr int kHalf = 7;
      static const float kLpf[kTaps] = {
        0.000000f, -0.003084f, -0.014518f, 0.000000f, 0.057428f, 0.145689f, 0.224485f,
        0.250000f,
        0.224485f, 0.145689f, 0.057428f, 0.000000f, -0.014518f, -0.003084f, 0.000000f
      };
      // Shift to DC at 80 MSps
      shifted80_.resize(n_in);
      const double w = -2.0 * M_PI * (double(job.off_mhz) * 1e6) / cfg_.fs_hz;
      const std::complex<float> step(float(std::cos(w)), float(std::sin(w)));
      std::complex<float> osc(1.0f, 0.0f);
      for (size_t i = 0; i < n_in; ++i) {
        shifted80_[i] = iq_in[i] * osc;
        osc *= step;
        if ((i & 255u) == 255u) {
          float mag = std::sqrt(osc.real() * osc.real() + osc.imag() * osc.imag());
          if (mag > 0.f) osc /= mag;
        }
      }
      size_t n40 = n_in / 2;
      iq40_decim_.resize(n40);
      for (size_t k = 0; k < n40; ++k) {
        int c = int(k * 2);
        float sr = 0.0f, si = 0.0f;
        for (int t = -kHalf; t <= kHalf; ++t) {
          int idx = c + t;
          if (idx >= 0 && idx < int(n_in)) {
            float h = kLpf[t + kHalf];
            sr += shifted80_[size_t(idx)].real() * h;
            si += shifted80_[size_t(idx)].imag() * h;
          }
        }
        iq40_decim_[k] = {sr, si};
      }
      iq40 = iq40_decim_.data();
      n = n40;
      eff_off_mhz = 0.0f;
      eff_fs = cfg_.fs_hz * 0.5;
    }

    // 1. Downconvert 40 -> 8 MSps (narrow 1M LPF)
    downconvert_40_to_8(iq40, n, eff_off_mhz, /*wide_2m=*/false, eff_fs, bb8_);
    if (bb8_.size() < 400) return;

    bool have_wide = false;
    auto ensure_wide = [&]() {
      if (!have_wide) {
        downconvert_40_to_8(iq40, n, eff_off_mhz, /*wide_2m=*/true, eff_fs, bb8_wide_);
        have_wide = true;
      }
    };

    const size_t start_out = out.size();
    const bool is_even = (rf_ch % 2) == 0;
    const bool is_adv_ch = (ble_rf_to_idx(rf_ch) >= 37) || (rf_ch_alias >= 0 && ble_rf_to_idx(rf_ch_alias) >= 37);

    // 2. BLE Path (even RF channels only)
    if (is_even) {
      if (is_adv_ch) {
        demod_ble_burst(bb8_, rf_ch, rf_ch_alias, Phy::LE1M, job.s0, cfg_.fs_hz,
                        job.peak_snr_db, targets, cfg_, out);
      }

      if (out.size() == start_out && (!targets.le.empty() || cfg_.blind_le)) {
        // Try BLE 2M first (needs wideband 1.45 MHz LPF + 2x upsample to 16 MSps)
        ensure_wide();
        upsample_2x(bb8_wide_, bb16_);
        demod_ble_burst(bb16_, rf_ch, rf_ch_alias, Phy::LE2M, job.s0, cfg_.fs_hz,
                        job.peak_snr_db, targets, cfg_, out);

        bool le2m_confirmed = false;
        for (size_t i = start_out; i < out.size(); ++i) {
          if (!out[i].aa_blind) le2m_confirmed = true;
        }
        // Only skip LE 1M if LE 2M produced a confirmed (non-blind) hit!
        if (!le2m_confirmed && !is_adv_ch) {
          size_t before_1m = out.size();
          demod_ble_burst(bb8_, rf_ch, rf_ch_alias, Phy::LE1M, job.s0, cfg_.fs_hz,
                          job.peak_snr_db, targets, cfg_, out);
          bool le1m_confirmed = false;
          for (size_t i = before_1m; i < out.size(); ++i) {
            if (!out[i].aa_blind) le1m_confirmed = true;
          }
          if (le1m_confirmed && before_1m > start_out) {
            out.erase(out.begin() + ptrdiff_t(start_out), out.begin() + ptrdiff_t(before_1m));
          }
        }
      }
    }

    // Tag burst_id on any BLE hits; if we got a confirmed (non-blind) BLE hit, skip Classic
    bool got_confirmed_ble = false;
    for (size_t i = start_out; i < out.size(); ++i) {
      out[i].burst_id = job.id;
      if (!out[i].aa_blind) got_confirmed_ble = true;
    }
    if (got_confirmed_ble) return;

    // 3. Classic BR 1M + EDR 2M/3M Path
    if (bb8_.size() < 960) return;
    size_t nf = bb8_.size() - 1;
    fm_.resize(nf);
    pwr_.resize(nf);
    for (size_t i = 0; i < nf; ++i) {
      float ar = bb8_[i + 1].real(), ai = bb8_[i + 1].imag();
      float br = bb8_[i].real(),     bi = bb8_[i].imag();
      fm_[i]  = std::atan2(ai * br - ar * bi, ar * br + ai * bi);
      pwr_[i] = ar * ar + ai * ai;
    }

    find_classic_sync_hits(bb8_, fm_, pwr_, targets, cfg_, sync_hits_);
    if (sync_hits_.empty()) {
      // 4. Wideband mHDT (4 Msps pi/4-DQPSK = 8 Mbps) path when BLE & BR/EDR did not claim this burst
      if (job.bw_bins >= 2 && job.peak_snr_db >= 14.0f && n >= size_t(80 * 40) && n <= size_t(2500 * 40)) {
        auto mhdt = demod_mhdt_burst(iq40, n, eff_off_mhz, eff_fs, cfg_.keep_diag, job.bw_bins);
        if (mhdt) {
          if (out.size() > start_out) out.resize(start_out);  // drop any unconfirmed blind BLE guess
          PhyPacket pp;
          pp.burst_id = job.id;
          pp.phy = mhdt->phy;
          pp.t_start = job.s0 + mhdt->s_start_40 * t_scale;
          pp.t_end = job.s0 + mhdt->s_end_40 * t_scale;
          pp.rf_ch = rf_ch;
          pp.rf_ch_alias = rf_ch_alias;
          pp.snr_db = job.peak_snr_db;
          pp.rssi_dbm = -92.0f + job.peak_snr_db;
          pp.cfo_hz = mhdt->cfo_hz;
          pp.evm_pct = mhdt->evm_pct;
          pp.edr_bits = std::move(mhdt->bytes);
          pp.edr_sync_found = true;
          if (cfg_.keep_diag) pp.diag = std::make_shared<PhyDiag>(std::move(mhdt->diag));
          out.push_back(std::move(pp));
        } else if (job.bw_bins >= 2 && job.bw_bins <= 5) {
          // 5. Qualcomm QHS (QBHSL 2 Msps P2/P3/P4/P5/P6) with known piconet CRC-32 preloads
          std::vector<uint32_t> qhs_preloads;
          qhs_preloads.reserve(targets.bredr.size());
          for (const auto& bt : targets.bredr) {
            qhs_preloads.push_back(0x00FF0000u ^ (bt.lap & 0xFFFFFFu));
          }
          auto qhs = demod_qhs_burst(iq40, n, eff_off_mhz, eff_fs, cfg_.keep_diag, job.bw_bins, qhs_preloads);
          if (qhs) {
            if (out.size() > start_out) out.resize(start_out);
            PhyPacket pp;
            pp.burst_id = job.id;
            pp.phy = qhs->phy;
            pp.t_start = job.s0 + qhs->s_start_40 * t_scale;
            pp.t_end = job.s0 + qhs->s_end_40 * t_scale;
            pp.rf_ch = rf_ch;
            pp.rf_ch_alias = rf_ch_alias;
            pp.snr_db = job.peak_snr_db;
            pp.rssi_dbm = -92.0f + job.peak_snr_db;
            pp.cfo_hz = qhs->cfo_hz;
            pp.evm_pct = qhs->evm_pct;
            pp.crc_ok = qhs->crc_ok;
            pp.edr_bits = std::move(qhs->bytes);
            pp.edr_sync_found = true;
            if (cfg_.keep_diag) pp.diag = std::make_shared<PhyDiag>(std::move(qhs->diag));
            out.push_back(std::move(pp));
          }
        }
      }
      return;
    }

    // Classic hit found! Drop any unconfirmed blind BLE guess from the same burst
    if (out.size() > start_out) out.resize(start_out);

    ensure_wide();
    apply_rrc_edr(bb8_wide_, rrc_);

    const int sps = 8;
    for (const auto& hit : sync_hits_) {
      float tr_start = float(hit.s_sw0 + 64 * sps);
      auto hdr_res = sample_gfsk_cdr(fm_, tr_start, float(sps), hit.cfo_rad_gfsk, hit.fm_amp, 58, false);
      if (hdr_res.bits.size() < 58) continue;

      // Check for EDR 2M / 3M PSK right after BR Header (s_sw0 + 122 * sps)
      auto edr = demod_edr_psk(rrc_, hit.s_sw0 + 122 * sps, hit.cfo_hz_gfsk, cfg_.keep_diag);
      if (edr) {
        PhyPacket pp;
        pp.burst_id = job.id;
        pp.phy = edr->phy;
        int64_t off_samps = int64_t(std::llround(double(hit.s_sw0) * cfg_.fs_hz / 8e6));
        int64_t dur_samps = int64_t(std::llround(double(122 + 16 + edr->sym_count) * double(sps) * cfg_.fs_hz / 8e6));
        pp.t_start = job.s0 + off_samps;
        pp.t_end = pp.t_start + dur_samps;
        pp.rf_ch = rf_ch;
        pp.rf_ch_alias = rf_ch_alias;
        pp.snr_db = job.peak_snr_db;
        pp.rssi_dbm = -92.0f + job.peak_snr_db;
        pp.cfo_hz = edr->cfo_hz;
        pp.timing_ppm = edr->timing_ppm;
        pp.evm_pct = edr->evm_pct;
        pp.lap = hit.lap;
        pp.sync_word = hit.sw64;
        pp.sw_errs = hit.sw_err;
        pp.sw_blind = hit.blind;
        pp.has_trailer = true;
        pp.raw_bits = std::move(hdr_res.bits);
        pp.edr_bits = std::move(edr->bits);
        pp.edr_sync_found = true;
        pp.diag = std::move(edr->diag);
        out.push_back(std::move(pp));
        continue;
      }

      // Otherwise Classic BR 1M GFSK packet
      int pay_start = hit.s_sw0 + 122 * sps;
      int max_pay_bits = 360 * 8;
      int avail_syms = (int(pwr_.size()) - pay_start) / sps;
      std::vector<uint8_t> all_bits = std::move(hdr_res.bits);
      float br_ppm = hdr_res.timing_ppm;

      if (avail_syms >= 24) {
        int lim = std::min(avail_syms, max_pay_bits);
        int end_sym = lim;
        int quiet_run = 0;
        float qthr = 0.06f * hit.sig_pwr;
        for (int qi = 0; qi < lim; ++qi) {
          if (pwr_[size_t(pay_start + qi * sps)] < qthr) {
            if (++quiet_run >= 16) {
              end_sym = std::min(lim, qi + 4);
              break;
            }
          } else {
            quiet_run = 0;
          }
        }
        if (end_sym >= 16) {
          size_t n_bits = size_t(std::min(max_pay_bits, ((end_sym + 7) / 8) * 8));
          auto full_res = sample_gfsk_cdr(fm_, tr_start, float(sps),
                                          hit.cfo_rad_gfsk, hit.fm_amp, 58 + n_bits, false);
          if (full_res.bits.size() >= 58) {
            all_bits = std::move(full_res.bits);
            br_ppm = full_res.timing_ppm;
          }
        }
      }

      PhyPacket pp;
      pp.burst_id = job.id;
      pp.phy = Phy::BR1M;
      int64_t off_samps = int64_t(std::llround(double(hit.s_sw0) * cfg_.fs_hz / 8e6));
      int64_t dur_samps = int64_t(std::llround(double(64 + all_bits.size()) * double(sps) * cfg_.fs_hz / 8e6));
      pp.t_start = job.s0 + off_samps;
      pp.t_end = pp.t_start + dur_samps;
      pp.rf_ch = rf_ch;
      pp.rf_ch_alias = rf_ch_alias;
      pp.snr_db = job.peak_snr_db;
      pp.rssi_dbm = -92.0f + job.peak_snr_db;
      pp.cfo_hz = hit.cfo_hz_gfsk;
      pp.timing_ppm = br_ppm;
      pp.fm_dev_hz = hit.fm_amp * 8e6f / 6.2831853f;
      pp.lap = hit.lap;
      pp.sync_word = hit.sw64;
      pp.sw_errs = hit.sw_err;
      pp.sw_blind = hit.blind;
      pp.has_trailer = true;
      pp.raw_bits = std::move(all_bits);
      out.push_back(std::move(pp));
    }
  }

 private:
  DemodConfig cfg_;
  std::vector<std::complex<float>> shifted80_, iq40_decim_, bb8_, bb8_wide_, bb16_, rrc_;
  std::vector<float> fm_, pwr_;
  std::vector<ClassicSyncHit> sync_hits_;
};

}  // namespace

std::unique_ptr<BurstDemodulator> make_burst_demodulator(const DemodConfig& cfg) {
  return std::make_unique<BurstDemodulatorImpl>(cfg);
}

}  // namespace rta
