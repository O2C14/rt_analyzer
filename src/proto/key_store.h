// Persistent JSON KeyStore for BLE & Classic Bluetooth decryption keys.
// Default path: $HOME/.config/rt_analyzer/keys.json
#pragma once
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace rta {

enum class KeyType : uint8_t {
  BleLtk = 0,       // 16-byte BLE Long Term Key (MSB-first; derives SK via captured SKD)
  BleSkIv = 1,      // 16-byte BLE Session Key (MSB-first) + 8-byte IV (OTA order)
  BredrE0Kc = 2,    // 1..16-byte Classic BR/EDR E0 encryption key Kc'
  BredrAesCcm = 3,  // 16-byte Classic BR/EDR Secure Connections AES-CCM session key
  BredrLinkKey = 4  // 16-byte Classic BR/EDR Link Key (derives SC Kc via h3/h5)
};

const char* key_type_name(KeyType t);
KeyType key_type_from_name(const std::string& s);

struct KeyEntry {
  uint32_t id = 0;
  std::string label;                  // user note, e.g. "Headphones A2DP"
  KeyType type = KeyType::BleLtk;
  std::string target;                 // "0x50655DAB" (BLE AA), "0x15B554" (LAP), "AA:BB:CC:DD:EE:FF", or "*"
  std::vector<uint8_t> key_bytes;     // 16B for LTK/SK/AES-CCM, 1..16B for E0
  std::vector<uint8_t> iv_bytes;      // 8B for BleSkIv (optional for others)
  std::vector<uint8_t> bd_addr;       // optional 6B master BD_ADDR for Classic E0
  bool enabled = true;
};

struct DecryptReport {
  int matched = 0;      // packets matching target
  int decrypted = 0;    // packets successfully decrypted
  int failed = 0;       // packets attempted but MIC/CRC failed
  int redissected = 0;  // packets re-submitted to Wireshark
  std::string note;
};

class KeyStore {
 public:
  static std::string default_path();

  bool load_file(const std::string& path = "");
  bool save_file(const std::string& path = "") const;
  // Import Classic Link Keys ('BTL*') and BLE LTKs ('BTD*') from a BTstack POSIX .tlv file.
  // Returns number of imported keys (0 on failure or empty).
  int import_btstack_tlv(const std::string& path, std::string* summary_out = nullptr);

  uint32_t add_or_update(const KeyEntry& entry);
  bool remove(uint32_t id);
  void clear();

  std::vector<KeyEntry> entries() const;
  bool get_by_id(uint32_t id, KeyEntry& out) const;
  std::string last_path() const;

  // Match helpers: checks target == "*", normalized hex AA/LAP, or src/dst MAC address.
  static bool target_matches_le(const std::string& target, uint32_t aa,
                                const std::string& src, const std::string& dst);
  static bool target_matches_bredr(const std::string& target, uint32_t lap,
                                   const std::string& src, const std::string& dst);

 private:
  mutable std::mutex mu_;
  std::vector<KeyEntry> entries_;
  uint32_t next_id_ = 1;
  std::string path_;
};

}  // namespace rta
