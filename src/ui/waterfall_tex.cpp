#include "ui/waterfall_tex.h"
#include <GL/gl.h>
#include <algorithm>
#include <cmath>
#include <cstring>

namespace rta::ui {

namespace {

// Compact Turbo-like engineering colormap (0.0 -> deep navy, 0.5 -> green/yellow, 1.0 -> crimson/white)
void turbo_rgb(float t, uint8_t& r, uint8_t& g, uint8_t& b) {
  t = std::max(0.0f, std::min(1.0f, t));
  float rr = std::min(1.0f, std::max(0.0f, 0.1357f + t * (4.6154f + t * (-42.6603f + t * (132.1311f + t * (-152.9424f + t * 59.2864f))))));
  float gg = std::min(1.0f, std::max(0.0f, 0.0914f + t * (2.1942f + t * (4.8430f + t * (-14.1850f + t * (4.2773f + t * 2.8296f))))));
  float bb = std::min(1.0f, std::max(0.0f, 0.1067f + t * (12.6419f + t * (-60.5820f + t * (110.3628f + t * (-89.9031f + t * 27.3482f))))));
  r = uint8_t(rr * 255.0f);
  g = uint8_t(gg * 255.0f);
  b = uint8_t(bb * 255.0f);
}

}  // namespace

WaterfallTex::~WaterfallTex() {
  destroy();
}

void WaterfallTex::init(int width, int height) {
  if (tex_ && w_ == width && h_ == height) return;
  destroy();
  w_ = std::max(8, width);
  h_ = std::max(32, height);
  rgba_.assign(size_t(w_) * size_t(h_) * 4u, 0);
  for (size_t i = 0; i < size_t(w_) * size_t(h_); ++i) {
    rgba_[i * 4 + 0] = 12;
    rgba_[i * 4 + 1] = 18;
    rgba_[i * 4 + 2] = 30;
    rgba_[i * 4 + 3] = 255;
  }

  glGenTextures(1, &tex_);
  glBindTexture(GL_TEXTURE_2D, tex_);
  glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
  glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
  glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
  glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
  glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
  glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, w_, h_, 0, GL_RGBA, GL_UNSIGNED_BYTE, rgba_.data());
  glBindTexture(GL_TEXTURE_2D, 0);
}

void WaterfallTex::destroy() {
  if (tex_) {
    glDeleteTextures(1, &tex_);
    tex_ = 0;
  }
}

void WaterfallTex::clear() {
  last_t_ = -1;
  if (!tex_) return;
  for (size_t i = 0; i < size_t(w_) * size_t(h_); ++i) {
    rgba_[i * 4 + 0] = 12;
    rgba_[i * 4 + 1] = 18;
    rgba_[i * 4 + 2] = 30;
    rgba_[i * 4 + 3] = 255;
  }
  glBindTexture(GL_TEXTURE_2D, tex_);
  glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, w_, h_, GL_RGBA, GL_UNSIGNED_BYTE, rgba_.data());
  glBindTexture(GL_TEXTURE_2D, 0);
}

void WaterfallTex::update_from_rows(const std::vector<SpectrumRow>& rows, float db_min, float db_max) {
  if (rows.empty()) return;
  int nbins = rows.back().nbins;
  if (!tex_ || w_ != nbins) init(nbins, h_);
  if (rows.back().t_sample == last_t_) return;
  last_t_ = rows.back().t_sample;

  // Render newest row at top (y = 0) scrolling downward, like Ellisys Spectrum Waterfall
  const float inv_span = 1.0f / std::max(1.0f, db_max - db_min);
  const size_t nrows = rows.size();
  for (int y = 0; y < h_; ++y) {
    uint8_t* dst = rgba_.data() + size_t(y) * size_t(w_) * 4u;
    if (size_t(y) < nrows) {
      const auto& sr = rows[nrows - 1 - size_t(y)];
      for (int x = 0; x < w_; ++x) {
        float norm = (sr.peak_db[size_t(x)] - db_min) * inv_span;
        uint8_t r, g, b;
        turbo_rgb(norm, r, g, b);
        dst[x * 4 + 0] = r;
        dst[x * 4 + 1] = g;
        dst[x * 4 + 2] = b;
        dst[x * 4 + 3] = 255;
      }
    } else {
      for (int x = 0; x < w_; ++x) {
        dst[x * 4 + 0] = 12;
        dst[x * 4 + 1] = 18;
        dst[x * 4 + 2] = 30;
        dst[x * 4 + 3] = 255;
      }
    }
  }

  glBindTexture(GL_TEXTURE_2D, tex_);
  glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
  glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, w_, h_, GL_RGBA, GL_UNSIGNED_BYTE, rgba_.data());
  glBindTexture(GL_TEXTURE_2D, 0);
}

}  // namespace rta::ui
