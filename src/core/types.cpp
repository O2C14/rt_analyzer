#include "core/types.h"

namespace rta {

const char* phy_name(Phy p) {
  switch (p) {
    case Phy::LE1M:      return "LE 1M";
    case Phy::LE2M:      return "LE 2M";
    case Phy::LECodedS2: return "LE S2";
    case Phy::LECodedS8: return "LE S8";
    case Phy::BR1M:      return "BR 1M";
    case Phy::EDR2M:     return "EDR 2M";
    case Phy::EDR3M:     return "EDR 3M";
    case Phy::MHDT4M:    return "mHDT 4M";
    case Phy::MHDT6M:    return "mHDT 6M";
    case Phy::MHDT8M:    return "mHDT 8M";
    case Phy::QHS_P2:    return "QHS-P2";
    case Phy::QHS_P3:    return "QHS-P3";
    case Phy::QHS_P4:    return "QHS-P4";
    case Phy::QHS_P5:    return "QHS-P5";
    case Phy::QHS_P6:    return "QHS-P6";
    default:             return "UNK";
  }
}

int ble_rf_to_idx(int rf_ch) {
  if (rf_ch < 0 || rf_ch > 78 || (rf_ch & 1)) return -1;
  if (rf_ch == 0)  return 37;
  if (rf_ch == 24) return 38;
  if (rf_ch == 78) return 39;
  if (rf_ch < 24)  return (rf_ch / 2) - 1;
  return (rf_ch / 2) - 2;
}

int ble_idx_to_rf(int ble_idx) {
  if (ble_idx < 0 || ble_idx > 39) return -1;
  if (ble_idx == 37) return 0;
  if (ble_idx == 38) return 24;
  if (ble_idx == 39) return 78;
  if (ble_idx <= 10) return (ble_idx + 1) * 2;
  return (ble_idx + 2) * 2;
}

}  // namespace rta
