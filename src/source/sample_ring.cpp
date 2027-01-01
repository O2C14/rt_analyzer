#include "source/iq_source.h"
#include <algorithm>
#include <cstdlib>
#include <cstring>

#if defined(__ARM_NEON) || defined(__aarch64__)
#include <arm_neon.h>
#endif

namespace rta {

void unpack_wf0(const uint32_t* in, size_t n, std::complex<float>* out) {
  size_t k = 0;
#if defined(__ARM_NEON) || defined(__aarch64__)
  // Process 4 packed uint32_t words -> 4 complex<float> per iteration using NEON
  // I = signed 12-bit in bits[27:16] -> shift left 4, arithmetic shift right 20
  // Q = signed 12-bit in bits[11:0]  -> shift left 20, arithmetic shift right 20
  float* dst = reinterpret_cast<float*>(out);
  for (; k + 4 <= n; k += 4) {
    uint32x4_t w = vld1q_u32(in + k);
    int32x4_t vi = vshrq_n_s32(vreinterpretq_s32_u32(vshlq_n_u32(w, 4)), 20);
    int32x4_t vq = vshrq_n_s32(vreinterpretq_s32_u32(vshlq_n_u32(w, 20)), 20);
    float32x4x2_t iq;
    iq.val[0] = vcvtq_f32_s32(vi);
    iq.val[1] = vcvtq_f32_s32(vq);
    vst2q_f32(dst + 2 * k, iq);
  }
#endif
  for (; k < n; ++k) {
    uint32_t w = in[k];
    int32_t i = int32_t(w << 4) >> 20;
    int32_t q = int32_t(w << 20) >> 20;
    out[k] = {float(i), float(q)};
  }
}

SampleRing::SampleRing(unsigned log2_capacity) {
  cap_ = size_t(1) << log2_capacity;
  mask_ = cap_ - 1;
  // 64-byte aligned allocation for clean SIMD / cache-line access
  void* ptr = nullptr;
  if (posix_memalign(&ptr, 64, cap_ * sizeof(uint32_t)) != 0) {
    buf_ = new uint32_t[cap_]();
  } else {
    buf_ = static_cast<uint32_t*>(ptr);
    std::memset(buf_, 0, cap_ * sizeof(uint32_t));
  }
}

SampleRing::~SampleRing() {
  std::free(buf_);
  buf_ = nullptr;
}

int64_t SampleRing::oldest_valid() const {
  int64_t wp = wpos_.load(std::memory_order_acquire);
  // Keep a 256k-sample safety margin (~6.4 ms) so concurrent readers never race with writer wrap
  int64_t guard = std::min<int64_t>(int64_t(cap_ / 8), 262144);
  int64_t oldest = wp - int64_t(cap_) + guard;
  return oldest > 0 ? oldest : 0;
}

void SampleRing::reset(int64_t start_index) {
  wpos_.store(start_index, std::memory_order_release);
  rpos_.store(start_index, std::memory_order_release);
}

void SampleRing::push(const uint32_t* words, size_t n) {
  if (n == 0) return;
  int64_t wp = wpos_.load(std::memory_order_relaxed);
  size_t pos = size_t(wp) & mask_;
  size_t first = std::min(n, cap_ - pos);
  std::memcpy(buf_ + pos, words, first * sizeof(uint32_t));
  if (n > first) {
    std::memcpy(buf_, words + first, (n - first) * sizeof(uint32_t));
  }
  wpos_.store(wp + int64_t(n), std::memory_order_release);
}

bool SampleRing::read_raw(int64_t s0, size_t n, uint32_t* out) const {
  if (n == 0) return true;
  int64_t wp1 = wpos_.load(std::memory_order_acquire);
  if (s0 < 0 || s0 + int64_t(n) > wp1) return false;
  if (s0 < wp1 - int64_t(cap_) + 65536) return false;

  size_t pos = size_t(s0) & mask_;
  size_t first = std::min(n, cap_ - pos);
  std::memcpy(out, buf_ + pos, first * sizeof(uint32_t));
  if (n > first) {
    std::memcpy(out + first, buf_, (n - first) * sizeof(uint32_t));
  }

  // Re-check write pointer to guarantee writer did not lap us during memcpy
  int64_t wp2 = wpos_.load(std::memory_order_acquire);
  if (s0 < wp2 - int64_t(cap_) + 16384) return false;
  return true;
}

bool SampleRing::read_complex(int64_t s0, size_t n, std::complex<float>* out, bool remove_dc) const {
  if (n == 0) return true;
  int64_t wp1 = wpos_.load(std::memory_order_acquire);
  if (s0 < 0 || s0 + int64_t(n) > wp1) return false;
  if (s0 < wp1 - int64_t(cap_) + 65536) return false;

  size_t pos = size_t(s0) & mask_;
  size_t first = std::min(n, cap_ - pos);
  unpack_wf0(buf_ + pos, first, out);
  if (n > first) {
    unpack_wf0(buf_, n - first, out + first);
  }

  int64_t wp2 = wpos_.load(std::memory_order_acquire);
  if (s0 < wp2 - int64_t(cap_) + 16384) return false;

  if (remove_dc) {
    double si = 0.0, sq = 0.0;
    for (size_t i = 0; i < n; ++i) {
      si += out[i].real();
      sq += out[i].imag();
    }
    std::complex<float> dc(float(si / double(n)), float(sq / double(n)));
    for (size_t i = 0; i < n; ++i) out[i] -= dc;
  }
  return true;
}

}  // namespace rta
