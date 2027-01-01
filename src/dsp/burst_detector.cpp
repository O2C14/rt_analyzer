#include "dsp/dsp.h"
#include "source/iq_source.h"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <complex>
#include <cstring>
#include <fftw3.h>
#include <vector>

namespace rta {

namespace {

class BurstDetectorImpl : public BurstDetector {
 public:
  BurstDetectorImpl(const DetectorConfig& cfg, BurstCb on_burst, SpecCb on_spec)
      : cfg_(cfg), on_burst_(std::move(on_burst)), on_spec_(std::move(on_spec)) {
    nfft_ = int(std::lround(cfg_.fs_hz / 1e6));  // 40 @ 40 MSps
    if (nfft_ < 8) nfft_ = 40;
    if (nfft_ > 96) nfft_ = 96;
    avg_ffts_ = 10;                              // 10 us per row (400 samples @ 40 MSps)
    step_samps_ = nfft_ * avg_ffts_;
    rows_per_slice_ = 500;                       // 5 ms per FFTW batch

    hann_.resize(size_t(nfft_));
    double wsum = 0.0;
    for (int i = 0; i < nfft_; ++i) {
      float w = 0.5f * (1.0f - std::cos(2.0f * float(M_PI) * float(i) / float(nfft_ - 1)));
      hann_[size_t(i)] = w;
      wsum += double(w) * double(w);
    }
    // Scale to approximate dBFS relative to 12-bit full scale (2048)
    dbfs_ref_ = float(2048.0 * 2048.0 * wsum * double(nfft_));

    int batch_ffts = rows_per_slice_ * avg_ffts_;
    fft_in_  = fftwf_alloc_complex(size_t(batch_ffts) * size_t(nfft_));
    fft_out_ = fftwf_alloc_complex(size_t(batch_ffts) * size_t(nfft_));
    int n_arr[1] = {nfft_};
    plan_ = fftwf_plan_many_dft(1, n_arr, batch_ffts,
                                fft_in_, nullptr, 1, nfft_,
                                fft_out_, nullptr, 1, nfft_,
                                FFTW_FORWARD, FFTW_ESTIMATE);

    raw_iq_.resize(size_t(rows_per_slice_) * size_t(step_samps_));
    row_pwr_.assign(size_t(rows_per_slice_) * size_t(nfft_), 0.0f);

    lo_mhz_.store(cfg_.lo_mhz);
    thresh_db_.store(cfg_.snr_thresh_db);

    nf_hist_.assign(size_t(nfft_) * kNfHistRows, 1.0f);
    nf_val_.assign(size_t(nfft_), 1.0f);
    bins_.resize(size_t(nfft_));
    spec_accum_.assign(size_t(nfft_), 0.0f);
    spec_peak_.assign(size_t(nfft_), 0.0f);
    spec_rows_per_emit_ = std::max(1, int(std::lround(1e5 / std::max(1, cfg_.spectrum_rows_per_sec))));
  }

  ~BurstDetectorImpl() override {
    if (plan_) fftwf_destroy_plan(plan_);
    if (fft_in_) fftwf_free(fft_in_);
    if (fft_out_) fftwf_free(fft_out_);
  }

  void set_lo(int lo_mhz) override { lo_mhz_.store(lo_mhz, std::memory_order_relaxed); }
  void set_threshold(float snr_db) override { thresh_db_.store(snr_db, std::memory_order_relaxed); }
  double load() const override { return load_.load(std::memory_order_relaxed); }

  int64_t open_watermark() const override {
    return watermark_.load(std::memory_order_acquire);
  }

  int64_t process(const SampleRing& ring, int64_t next_pos) override {
    int64_t oldest = ring.oldest_valid();
    if (next_pos < oldest) {
      // Catch up cleanly if ring lapped us
      next_pos = oldest;
      for (auto& b : bins_) b.active = false;
    }

    int64_t wp = ring.write_pos();
    const int64_t slice_samps = int64_t(rows_per_slice_) * int64_t(step_samps_);
    if (wp - next_pos < slice_samps) return next_pos;

    auto t0 = std::chrono::steady_clock::now();
    int64_t samps_done = 0;

    while (wp - next_pos >= slice_samps) {
      if (!ring.read_complex(next_pos, size_t(slice_samps), raw_iq_.data(), /*remove_dc=*/true)) {
        next_pos = ring.oldest_valid();
        for (auto& b : bins_) b.active = false;
        break;
      }

      // Window into FFTW input buffer
      const int total_ffts = rows_per_slice_ * avg_ffts_;
      for (int f = 0; f < total_ffts; ++f) {
        const std::complex<float>* src = raw_iq_.data() + size_t(f) * size_t(nfft_);
        fftwf_complex* dst = fft_in_ + size_t(f) * size_t(nfft_);
        for (int k = 0; k < nfft_; ++k) {
          float w = hann_[size_t(k)];
          dst[k][0] = src[k].real() * w;
          dst[k][1] = src[k].imag() * w;
        }
      }

      fftwf_execute(plan_);

      // Average power over avg_ffts_ (10 us) per row, FFT-shifted into bin index 0..nfft-1
      // where index idx -> offset = idx - nfft/2 MHz!
      const int half = nfft_ / 2;
      const float inv_avg = 1.0f / float(avg_ffts_);
      for (int r = 0; r < rows_per_slice_; ++r) {
        float* rp = row_pwr_.data() + size_t(r) * size_t(nfft_);
        std::fill(rp, rp + nfft_, 0.0f);
        for (int a = 0; a < avg_ffts_; ++a) {
          const fftwf_complex* xo = fft_out_ + size_t(r * avg_ffts_ + a) * size_t(nfft_);
          for (int k = 0; k < nfft_; ++k) {
            int sidx = (k + half) % nfft_;
            float re = xo[k][0], im = xo[k][1];
            rp[sidx] += re * re + im * im;
          }
        }
        for (int s = 0; s < nfft_; ++s) rp[s] *= inv_avg;
      }

      // Process each 10 us row: update noise floor, spectrum, and burst state machines
      process_rows(next_pos);

      next_pos += slice_samps;
      samps_done += slice_samps;
      wp = ring.write_pos();
      // Yield back to caller after 20 ms of samples so stats/controls stay responsive
      if (samps_done >= slice_samps * 4) break;
    }

    if (samps_done > 0) {
      double cpu_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
      double real_s = double(samps_done) / cfg_.fs_hz;
      double inst_load = cpu_s / std::max(1e-6, real_s);
      double prev = load_.load(std::memory_order_relaxed);
      load_.store(prev == 0.0 ? inst_load : (0.85 * prev + 0.15 * inst_load), std::memory_order_relaxed);
    }

    // Update watermark = min(next_pos, earliest open burst start - pad)
    int64_t pad_samps = int64_t(std::llround(cfg_.pad_us * cfg_.fs_hz / 1e6));
    int64_t wm = next_pos;
    int s_lo = (nfft_ >= 80) ? 0 : 1;
      for (int s = s_lo; s < nfft_ - 1; ++s) {
      if (bins_[size_t(s)].active) {
        int64_t b0 = std::max<int64_t>(0, bins_[size_t(s)].start_samp - pad_samps);
        if (b0 < wm) wm = b0;
      }
    }
    watermark_.store(wm, std::memory_order_release);
    return next_pos;
  }

 private:
  static constexpr int kNfHistRows = 256;

  struct BinState {
    bool    active = false;
    int64_t start_samp = 0;
    int64_t last_active_samp = 0;
    int     active_rows = 0;
    int     gap_rows = 0;
    float   peak_snr = 0.0f;
    double  sum_pwr = 0.0;
    bool    wideband = false;
    uint8_t max_bw = 1;
  };

  void recompute_noise_floor() {
    std::vector<float> tmp(static_cast<size_t>(nf_filled_));
    size_t q25 = size_t(nf_filled_) / 4;
    for (int s = 0; s < nfft_; ++s) {
      const float* col = nf_hist_.data() + size_t(s) * kNfHistRows;
      std::memcpy(tmp.data(), col, size_t(nf_filled_) * sizeof(float));
      std::nth_element(tmp.begin(), tmp.begin() + ptrdiff_t(q25), tmp.end());
      nf_val_[size_t(s)] = std::max(1.0f, tmp[q25]);
    }
  }

  void process_rows(int64_t slice_s0) {
    const int lo = lo_mhz_.load(std::memory_order_relaxed);
    const float snr_lin = std::pow(10.0f, thresh_db_.load(std::memory_order_relaxed) / 10.0f);
    const int min_rows = std::max(2, int(std::lround(cfg_.min_dur_us / 10.0f)));
    const int gap_max  = std::max(1, int(std::lround(cfg_.merge_gap_us / 10.0f)));
    const int max_rows = std::max(50, int(std::lround(cfg_.max_burst_us / 10.0f)));
    const int64_t pad_samps = int64_t(std::llround(cfg_.pad_us * cfg_.fs_hz / 1e6));
    const int half = nfft_ / 2;

    std::vector<uint8_t> cand(static_cast<size_t>(nfft_), 0);

    const int64_t slice_end = slice_s0 + int64_t(rows_per_slice_) * int64_t(step_samps_);
    for (int r = 0; r < rows_per_slice_; ++r) {
      const float* rp = row_pwr_.data() + size_t(r) * size_t(nfft_);
      int64_t row_s0 = slice_s0 + int64_t(r) * int64_t(step_samps_);

      // Update noise-floor ring history (subsample every 4 rows -> covers ~10 ms)
      if ((row_counter_ & 3) == 0) {
        for (int s = 0; s < nfft_; ++s) {
          nf_hist_[size_t(s) * kNfHistRows + size_t(nf_pos_)] = rp[s];
        }
        nf_pos_ = (nf_pos_ + 1) % kNfHistRows;
        if (nf_filled_ < kNfHistRows) ++nf_filled_;
        if (nf_filled_ == 16 || (nf_pos_ & 63) == 0) recompute_noise_floor();
      }
      ++row_counter_;

      // Spectrum row accumulation for UI
      for (int s = 0; s < nfft_; ++s) {
        spec_accum_[size_t(s)] += rp[s];
        if (rp[s] > spec_peak_[size_t(s)]) spec_peak_[size_t(s)] = rp[s];
      }
      if (++spec_cnt_ >= spec_rows_per_emit_) {
        if (on_spec_) {
          SpectrumRow sr;
          sr.t_sample = row_s0 + step_samps_;
          sr.lo_mhz = lo;
          sr.nbins = nfft_;
          float inv_c = 1.0f / float(spec_cnt_);
          for (int s = 0; s < nfft_; ++s) {
            float avg_p = spec_accum_[size_t(s)] * inv_c;
            sr.pwr_db[size_t(s)]  = 10.0f * std::log10(std::max(avg_p, 1e-6f) / dbfs_ref_);
            sr.peak_db[size_t(s)] = 10.0f * std::log10(std::max(spec_peak_[size_t(s)], 1e-6f) / dbfs_ref_);
          }
          on_spec_(sr);
        }
        std::fill(spec_accum_.begin(), spec_accum_.end(), 0.0f);
        std::fill(spec_peak_.begin(), spec_peak_.end(), 0.0f);
        spec_cnt_ = 0;
      }

      if (nf_filled_ < 16) continue;

      // Evaluate active mask with combined sidelobe suppression:
      // 1) Immediate neighbor local dominance (>= 0.35x of s-1 and s+1)
      // 2) strong-signal sidelobe filter +-3 MHz / 12 dB strong-signal sidelobe suppression (>= 0.0631x of max in +-3)
      // 3) Wideband classification:
      //    >= 12 contiguous active 1 MHz bins -> 20 MHz Wi-Fi OFDM (reject entire block).
      //    4..11 contiguous active 1 MHz bins -> wideband BT mHDT (2-4 MHz) candidate:
      //      collapse to its single power-weighted center bin so we emit ONE BurstJob per burst!
      int max_contig = 0, cur_contig = 0;
      std::fill(cand.begin(), cand.end(), 0);
      std::array<uint8_t, 96> bin_bw{};
      auto close_block = [&](int s_end, int len) {
        int s_beg = s_end - len;
        if (len >= 12) {
          for (int k = s_beg; k < s_end; ++k) cand[size_t(k)] = 0;
        } else if (len >= 3) {
          // Sticky center bin: if a bin inside [s_beg, s_end) is already active, keep tracking it
          // so +-1 MHz spectral jitter does not split a 322 us mHDT burst across adjacent bins!
          int sticky = -1;
          int best_rows = -1;
          double wsum = 0.0, pos_sum = 0.0;
          for (int k = s_beg; k < s_end; ++k) {
            cand[size_t(k)] = 0;
            wsum += double(rp[k]);
            pos_sum += double(k) * double(rp[k]);
            if (bins_[size_t(k)].active && bins_[size_t(k)].active_rows > best_rows) {
              best_rows = bins_[size_t(k)].active_rows;
              sticky = k;
            }
          }
          int cbin = (sticky >= 0) ? sticky
                     : std::clamp(int(std::llround(pos_sum / std::max(wsum, 1e-9))), s_beg, s_end - 1);
          cand[size_t(cbin)] = 2;  // 2 = collapsed wideband mHDT center bin
          bin_bw[size_t(cbin)] = uint8_t(len);
        } else {
          for (int k = s_beg; k < s_end; ++k) bin_bw[size_t(k)] = uint8_t(len);
        }
      };
      for (int s = 0; s < nfft_; ++s) {
        float snr = rp[s] / nf_val_[size_t(s)];
        if (snr >= snr_lin) {
          ++cur_contig;
          if (cur_contig > max_contig) max_contig = cur_contig;
          cand[size_t(s)] = 1;
        } else if (cur_contig > 0) {
          close_block(s, cur_contig);
          cur_contig = 0;
        }
      }
      if (cur_contig > 0) close_block(nfft_, cur_contig);
      bool is_wideband_row = (max_contig >= 12);

      for (int s = 0; s < nfft_; ++s) {
        if (!cand[size_t(s)]) continue;
        if (cand[size_t(s)] == 2) continue;  // already collapsed mHDT center bin
        int s_prev = (s == 0) ? (nfft_ - 1) : (s - 1);
        int s_next = (s + 1 == nfft_) ? 0 : (s + 1);
        if (rp[s] < 0.35f * rp[s_prev] || rp[s] < 0.35f * rp[s_next]) {
          cand[size_t(s)] = 0;
          continue;
        }
        float nb_max = 0.0f;
        for (int dk = -3; dk <= 3; ++dk) {
          if (dk == 0) continue;
          int k = (s + dk + nfft_) % nfft_;
          if (rp[k] > nb_max) nb_max = rp[k];
        }
        if (rp[s] < 0.0631f * nb_max) cand[size_t(s)] = 0;  // -12 dB relative to strong neighbor within +-3 MHz
      }

      // Update per-bin burst state machine (all bins 0..nfft_-1; at 80 MSps LO=2442, bin 0 = -40 MHz = 2402 MHz Ch37)
      for (int s = 0; s < nfft_; ++s) {
        auto& bs = bins_[size_t(s)];
        int off_mhz = s - half;
        int bt_ch = (lo + off_mhz) - 2402;
        if (bt_ch < 0 || bt_ch > 78) continue;

        if (cand[size_t(s)]) {
          float snr = rp[s] / nf_val_[size_t(s)];
          if (!bs.active) {
            bs.active = true;
            bs.start_samp = row_s0;
            bs.last_active_samp = row_s0 + step_samps_;
            bs.active_rows = 1;
            bs.gap_rows = 0;
            bs.peak_snr = snr;
            bs.sum_pwr = rp[s];
            bs.wideband = (cand[size_t(s)] == 2) || is_wideband_row;
            bs.max_bw = bin_bw[size_t(s)];
          } else {
            bs.last_active_samp = row_s0 + step_samps_;
            bs.active_rows++;
            bs.gap_rows = 0;
            if (snr > bs.peak_snr) bs.peak_snr = snr;
            bs.sum_pwr += rp[s];
            if (cand[size_t(s)] == 2 || is_wideband_row) bs.wideband = true;
            if (bin_bw[size_t(s)] > bs.max_bw) bs.max_bw = bin_bw[size_t(s)];

            // Split excessively long bursts (e.g. continuous CW/Wi-Fi) so ring doesn't overrun
            if (bs.active_rows >= max_rows) {
              emit_burst(bs, off_mhz, lo, nf_val_[size_t(s)], pad_samps, slice_end);
              bs.active = false;
            }
          }
        } else if (bs.active) {
          bs.gap_rows++;
          if (bs.gap_rows > gap_max) {
            if (bs.active_rows >= min_rows) {
              emit_burst(bs, off_mhz, lo, nf_val_[size_t(s)], pad_samps, slice_end);
            }
            bs.active = false;
          }
        }
      }
    }
  }

  void emit_burst(const BinState& bs, int off_mhz, int lo, float nf, int64_t pad_samps, int64_t max_s1) {
    if (!on_burst_) return;
    BurstJob job;
    job.id = ++next_job_id_;
    job.s0 = std::max<int64_t>(0, bs.start_samp - pad_samps);
    job.s1 = std::min(max_s1, bs.last_active_samp + pad_samps);
    job.off_mhz = off_mhz;
    job.lo_mhz = lo;
    job.peak_snr_db = 10.0f * std::log10(std::max(1.0f, bs.peak_snr));
    job.noise_pwr = nf;
    job.sig_pwr = float(bs.sum_pwr / std::max(1, bs.active_rows));
    job.wideband = bs.wideband;
    job.bw_bins = std::max(1, int(bs.max_bw));
    on_burst_(std::move(job));
  }

  DetectorConfig cfg_;
  BurstCb on_burst_;
  SpecCb  on_spec_;

  int nfft_ = 40;
  int avg_ffts_ = 10;
  int step_samps_ = 400;
  int rows_per_slice_ = 500;
  float dbfs_ref_ = 1.0f;

  std::vector<float> hann_;
  fftwf_complex* fft_in_ = nullptr;
  fftwf_complex* fft_out_ = nullptr;
  fftwf_plan plan_ = nullptr;

  std::vector<std::complex<float>> raw_iq_;
  std::vector<float> row_pwr_;

  std::vector<float> nf_hist_;
  std::vector<float> nf_val_;
  int nf_pos_ = 0;
  int nf_filled_ = 0;
  uint64_t row_counter_ = 0;

  std::vector<BinState> bins_;
  uint64_t next_job_id_ = 0;

  std::vector<float> spec_accum_;
  std::vector<float> spec_peak_;
  int spec_cnt_ = 0;
  int spec_rows_per_emit_ = 500;

  std::atomic<int> lo_mhz_{2442};
  std::atomic<float> thresh_db_{8.0f};
  std::atomic<double> load_{0.0};
  std::atomic<int64_t> watermark_{0};
};

}  // namespace

std::unique_ptr<BurstDetector> make_burst_detector(const DetectorConfig& cfg,
                                                   BurstDetector::BurstCb on_burst,
                                                   BurstDetector::SpecCb on_spec) {
  return std::make_unique<BurstDetectorImpl>(cfg, std::move(on_burst), std::move(on_spec));
}

}  // namespace rta
