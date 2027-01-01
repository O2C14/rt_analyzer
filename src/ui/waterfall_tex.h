#pragma once
#include "core/types.h"
#include <cstdint>
#include <vector>

namespace rta::ui {

// Rolling OpenGL 2D texture for the 2.4 GHz spectrum waterfall (Turbo colormap)
class WaterfallTex {
 public:
  WaterfallTex() = default;
  ~WaterfallTex();

  void init(int width = 40, int height = 256);
  void destroy();
  void clear();
  void update_from_rows(const std::vector<SpectrumRow>& rows, float db_min = -105.0f, float db_max = -25.0f);

  uint32_t tex_id() const { return tex_; }
  int width() const { return w_; }
  int height() const { return h_; }

 private:
  uint32_t tex_ = 0;
  int w_ = 40;
  int h_ = 256;
  std::vector<uint8_t> rgba_;
  int64_t last_t_ = -1;
};

}  // namespace rta::ui
