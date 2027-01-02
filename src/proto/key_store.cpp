#include "proto/key_store.h"
#include "proto/bt_crypto.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <fstream>
#include <cctype>
#include <map>
#include <sstream>
#include <sys/stat.h>

namespace rta {

const char* key_type_name(KeyType t) {
  switch (t) {
    case KeyType::BleLtk:      return "BLE_LTK";
    case KeyType::BleSkIv:     return "BLE_SK_IV";
    case KeyType::BredrE0Kc:   return "BREDR_E0";
    case KeyType::BredrAesCcm: return "BREDR_AES_CCM";
    case KeyType::BredrLinkKey: return "BREDR_LK";
    default:                   return "BLE_LTK";
  }
}

KeyType key_type_from_name(const std::string& s) {
  if (s == "BLE_SK_IV")     return KeyType::BleSkIv;
  if (s == "BREDR_E0")      return KeyType::BredrE0Kc;
  if (s == "BREDR_AES_CCM") return KeyType::BredrAesCcm;
  if (s == "BREDR_LK")      return KeyType::BredrLinkKey;
  return KeyType::BleLtk;
}

std::string KeyStore::default_path() {
  const char* home = std::getenv("HOME");
  if (!home || !*home) home = "/tmp";
  return std::string(home) + "/.config/rt_analyzer/keys.json";
}

namespace {

void mkdir_p(const std::string& dir) {
  std::string cur;
  for (size_t i = 0; i < dir.size(); ++i) {
    cur.push_back(dir[i]);
    if (dir[i] == '/' && cur.size() > 1) {
      ::mkdir(cur.c_str(), 0755);
    }
  }
  if (!cur.empty()) ::mkdir(cur.c_str(), 0755);
}

std::string json_escape(const std::string& s) {
  std::string out;
  out.reserve(s.size() + 4);
  for (char c : s) {
    if (c == '\\') out += "\\\\";
    else if (c == '"') out += "\\\"";
    else if (c == '\n') out += "\\n";
    else if (c == '\r') out += "\\r";
    else if (c == '\t') out += "\\t";
    else out.push_back(c);
  }
  return out;
}

// Minimal JSON string field extractor within a single object block {...}.
bool extract_json_string(const std::string& obj, const std::string& field, std::string& out) {
  std::string pat = "\"" + field + "\"";
  size_t pos = obj.find(pat);
  if (pos == std::string::npos) return false;
  pos = obj.find(':', pos + pat.size());
  if (pos == std::string::npos) return false;
  pos = obj.find('"', pos + 1);
  if (pos == std::string::npos) return false;
  ++pos;
  out.clear();
  while (pos < obj.size()) {
    char c = obj[pos++];
    if (c == '\\' && pos < obj.size()) {
      char n = obj[pos++];
      if (n == 'n') out.push_back('\n');
      else if (n == 'r') out.push_back('\r');
      else if (n == 't') out.push_back('\t');
      else out.push_back(n);
    } else if (c == '"') {
      return true;
    } else {
      out.push_back(c);
    }
  }
  return false;
}

bool extract_json_bool(const std::string& obj, const std::string& field, bool def) {
  std::string pat = "\"" + field + "\"";
  size_t pos = obj.find(pat);
  if (pos == std::string::npos) return def;
  pos = obj.find(':', pos + pat.size());
  if (pos == std::string::npos) return def;
  size_t tpos = obj.find("true", pos);
  size_t fpos = obj.find("false", pos);
  if (tpos != std::string::npos && (fpos == std::string::npos || tpos < fpos) && tpos - pos < 16)
    return true;
  if (fpos != std::string::npos && fpos - pos < 16)
    return false;
  return def;
}

}  // namespace

bool KeyStore::load_file(const std::string& path) {
  std::string p = path.empty() ? default_path() : path;
  std::ifstream ifs(p);
  if (!ifs.is_open()) {
    std::lock_guard<std::mutex> lk(mu_);
    path_ = p;
    return false;
  }
  std::ostringstream ss;
  ss << ifs.rdbuf();
  std::string txt = ss.str();

  std::vector<KeyEntry> loaded;
  uint32_t next_id = 1;
  size_t arr = txt.find("\"keys\"");
  size_t pos = (arr != std::string::npos) ? txt.find('[', arr) : 0;
  if (pos != std::string::npos) {
    while (true) {
      size_t b0 = txt.find('{', pos);
      if (b0 == std::string::npos) break;
      size_t b1 = txt.find('}', b0);
      if (b1 == std::string::npos) break;
      std::string obj = txt.substr(b0, b1 - b0 + 1);
      pos = b1 + 1;

      KeyEntry e;
      std::string type_s, key_hex, iv_hex, bd_hex;
      extract_json_string(obj, "label", e.label);
      extract_json_string(obj, "type", type_s);
      extract_json_string(obj, "target", e.target);
      extract_json_string(obj, "key_hex", key_hex);
      extract_json_string(obj, "iv_hex", iv_hex);
      extract_json_string(obj, "bd_addr", bd_hex);
      e.type = key_type_from_name(type_s);
      e.target = normalize_target_str(e.target);
      e.enabled = extract_json_bool(obj, "enabled", true);
      if (!hex_to_bytes(key_hex, e.key_bytes)) continue;
      if (!iv_hex.empty()) hex_to_bytes(iv_hex, e.iv_bytes);
      if (!bd_hex.empty()) hex_to_bytes(bd_hex, e.bd_addr);
      e.id = next_id++;
      loaded.push_back(std::move(e));
    }
  }

  std::lock_guard<std::mutex> lk(mu_);
  entries_ = std::move(loaded);
  next_id_ = next_id;
  path_ = p;
  return true;
}

bool KeyStore::save_file(const std::string& path) const {
  std::lock_guard<std::mutex> lk(mu_);
  std::string p = path.empty() ? (path_.empty() ? default_path() : path_) : path;
  auto slash = p.rfind('/');
  if (slash != std::string::npos) mkdir_p(p.substr(0, slash));

  std::ofstream ofs(p, std::ios::trunc);
  if (!ofs.is_open()) return false;
  ofs << "{\n  \"version\": 1,\n  \"keys\": [\n";
  for (size_t i = 0; i < entries_.size(); ++i) {
    const auto& e = entries_[i];
    ofs << "    {"
        << "\"label\":\"" << json_escape(e.label) << "\","
        << "\"type\":\"" << key_type_name(e.type) << "\","
        << "\"target\":\"" << json_escape(e.target) << "\","
        << "\"key_hex\":\"" << bytes_to_hex(e.key_bytes) << "\","
        << "\"iv_hex\":\"" << bytes_to_hex(e.iv_bytes) << "\","
        << "\"bd_addr\":\"" << bytes_to_hex(e.bd_addr) << "\","
        << "\"enabled\":" << (e.enabled ? "true" : "false")
        << "}" << (i + 1 < entries_.size() ? "," : "") << "\n";
  }
  ofs << "  ]\n}\n";
  return ofs.good();
}

uint32_t KeyStore::add_or_update(const KeyEntry& entry) {
  std::lock_guard<std::mutex> lk(mu_);
  KeyEntry e = entry;
  e.target = normalize_target_str(e.target);
  if (e.target.empty()) e.target = "*";
  if (e.id != 0) {
    for (auto& cur : entries_) {
      if (cur.id == e.id) {
        cur = e;
        return cur.id;
      }
    }
  }
  // Also deduplicate by (type, target, key_bytes)
  for (auto& cur : entries_) {
    if (cur.type == e.type && cur.target == e.target && cur.key_bytes == e.key_bytes) {
      cur.label = e.label;
      cur.iv_bytes = e.iv_bytes;
      cur.bd_addr = e.bd_addr;
      cur.enabled = e.enabled;
      return cur.id;
    }
  }
  e.id = next_id_++;
  entries_.push_back(e);
  return e.id;
}

bool KeyStore::remove(uint32_t id) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = std::remove_if(entries_.begin(), entries_.end(),
                           [id](const KeyEntry& e) { return e.id == id; });
  if (it == entries_.end()) return false;
  entries_.erase(it, entries_.end());
  return true;
}

void KeyStore::clear() {
  std::lock_guard<std::mutex> lk(mu_);
  entries_.clear();
}

std::vector<KeyEntry> KeyStore::entries() const {
  std::lock_guard<std::mutex> lk(mu_);
  return entries_;
}

bool KeyStore::get_by_id(uint32_t id, KeyEntry& out) const {
  std::lock_guard<std::mutex> lk(mu_);
  for (const auto& e : entries_) {
    if (e.id == id) { out = e; return true; }
  }
  return false;
}

std::string KeyStore::last_path() const {
  std::lock_guard<std::mutex> lk(mu_);
  return path_.empty() ? default_path() : path_;
}

bool KeyStore::target_matches_le(const std::string& target, uint32_t aa,
                                 const std::string& src, const std::string& dst) {
  std::string t = normalize_target_str(target);
  if (t.empty() || t == "*" || t == "ALL") return true;
  char aa_buf[16];
  std::snprintf(aa_buf, sizeof(aa_buf), "0x%08X", aa);
  if (t == aa_buf || t == (aa_buf + 2)) return true;
  if (!src.empty() && normalize_target_str(src) == t) return true;
  if (!dst.empty() && normalize_target_str(dst) == t) return true;
  return false;
}

bool KeyStore::target_matches_bredr(const std::string& target, uint32_t lap,
                                    const std::string& src, const std::string& dst) {
  std::string t = normalize_target_str(target);
  if (t.empty() || t == "*" || t == "ALL") return true;
  char lap_buf[16];
  std::snprintf(lap_buf, sizeof(lap_buf), "0x%06X", lap & 0xFFFFFFu);
  if (t == lap_buf || t == (lap_buf + 2)) return true;
  if (!src.empty() && normalize_target_str(src) == t) return true;
  if (!dst.empty() && normalize_target_str(dst) == t) return true;
  // Also match trailing LAP of a BD_ADDR string ("00:BB:43:43:B2:8E" or "00BB4343B28E")
  if (t.size() == 17 && t[2] == ':') {
    std::string tail;
    for (size_t i = 9; i < t.size(); ++i) if (t[i] != ':') tail.push_back(t[i]);
    if (tail == (lap_buf + 2)) return true;
  } else if (t.size() == 12) {
    if (t.substr(6, 6) == (lap_buf + 2)) return true;
  }
  return false;
}

int KeyStore::import_btstack_tlv(const std::string& path, std::string* summary_out) {
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs.is_open()) {
    if (summary_out) *summary_out = "Cannot open TLV: " + path;
    return 0;
  }
  std::vector<uint8_t> buf((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
  if (buf.size() < 8 || std::memcmp(buf.data(), "BTstack", 7) != 0) {
    if (summary_out) *summary_out = "Invalid BTstack TLV header";
    return 0;
  }

  // Parse optional local BD_ADDR from filename (e.g. *_04-68-74-04-79-6A.tlv)
  std::vector<uint8_t> local_mac;
  {
    std::string base = path;
    auto sl = base.find_last_of("/\\");
    if (sl != std::string::npos) base = base.substr(sl + 1);
    for (size_t i = 0; i + 17 <= base.size(); ++i) {
      char sep = base[i + 2];
      if (sep != '-' && sep != ':') continue;
      bool ok = true;
      for (int g = 0; g < 6 && ok; ++g) {
        if (!std::isxdigit(static_cast<unsigned char>(base[i + g * 3])) ||
            !std::isxdigit(static_cast<unsigned char>(base[i + g * 3 + 1]))) ok = false;
        if (g < 5 && base[i + g * 3 + 2] != sep) ok = false;
      }
      if (ok) {
        std::vector<uint8_t> tmp;
        if (hex_to_bytes(base.substr(i, 17), tmp) && tmp.size() == 6) {
          local_mac = std::move(tmp);
          break;
        }
      }
    }
  }

  // Replay log-structured TLV records (4B BE tag, 4B BE len, value; len==0 deletes)
  std::map<uint32_t, std::vector<uint8_t>> latest;
  size_t pos = 8;
  while (pos + 8 <= buf.size()) {
    uint32_t tag = (uint32_t(buf[pos]) << 24) | (uint32_t(buf[pos + 1]) << 16) |
                   (uint32_t(buf[pos + 2]) << 8) | uint32_t(buf[pos + 3]);
    uint32_t len = (uint32_t(buf[pos + 4]) << 24) | (uint32_t(buf[pos + 5]) << 16) |
                   (uint32_t(buf[pos + 6]) << 8) | uint32_t(buf[pos + 7]);
    pos += 8;
    if (pos + len > buf.size()) break;
    if (len == 0) {
      latest.erase(tag);
    } else {
      latest[tag].assign(buf.begin() + ptrdiff_t(pos), buf.begin() + ptrdiff_t(pos + len));
    }
    pos += len;
  }

  auto is_all_zero = [](const uint8_t* p, size_t n) {
    for (size_t i = 0; i < n; ++i) if (p[i] != 0) return false;
    return true;
  };
  auto fmt_mac = [](const uint8_t m[6]) {
    char b[24];
    std::snprintf(b, sizeof(b), "%02X:%02X:%02X:%02X:%02X:%02X",
                  m[0], m[1], m[2], m[3], m[4], m[5]);
    return std::string(b);
  };

  int n_classic = 0, n_ble = 0;
  for (const auto& kv : latest) {
    uint32_t tag = kv.first;
    const auto& v = kv.second;
    if ((tag & 0xFFFFFF00u) == 0x42544C00u && v.size() >= 26) {
      // 'B','T','L',idx -> link_key_nvm_t: seq_nr(4), bd_addr(6), link_key(16), [pad(2), type(4)]
      const uint8_t* mac = v.data() + 4;
      const uint8_t* lk  = v.data() + 10;
      if (is_all_zero(mac, 6) || is_all_zero(lk, 16)) continue;
      uint32_t lk_type = (v.size() >= 32)
          ? (uint32_t(v[28]) | (uint32_t(v[29]) << 8) | (uint32_t(v[30]) << 16) | (uint32_t(v[31]) << 24))
          : 0u;
      KeyEntry ke;
      ke.type = KeyType::BredrLinkKey;
      ke.target = fmt_mac(mac);
      ke.key_bytes.assign(lk, lk + 16);
      ke.bd_addr = local_mac;
      ke.label = "TLV Classic (t=" + std::to_string(lk_type) + ") " + ke.target;
      ke.enabled = true;
      add_or_update(ke);
      n_classic++;
    } else if ((tag & 0xFFFFFF00u) == 0x42544400u && v.size() >= 60) {
      // 'B','T','D',idx -> le_device_db_entry_t: seq(4), addr_type(4), addr(6), irk(16), ltk(16), ediv(2), rand(8), key_size(1), auth(1), authz(1), sc(1)
      uint32_t addr_type = uint32_t(v[4]) | (uint32_t(v[5]) << 8) | (uint32_t(v[6]) << 16) | (uint32_t(v[7]) << 24);
      if (addr_type == 0xFFu) continue;
      const uint8_t* mac = v.data() + 8;
      const uint8_t* ltk = v.data() + 30;
      uint8_t key_size = v[56];
      uint8_t sc = v[59];
      if (key_size == 0 || is_all_zero(ltk, 16)) continue;
      KeyEntry ke;
      ke.type = KeyType::BleLtk;
      ke.target = fmt_mac(mac);
      ke.key_bytes.assign(ltk, ltk + 16);
      ke.bd_addr = local_mac;
      ke.label = std::string("TLV BLE ") + (sc ? "SC " : "Legacy ") + ke.target;
      ke.enabled = true;
      add_or_update(ke);
      n_ble++;
    }
  }
  int total = n_classic + n_ble;
  if (summary_out) {
    char sb[128];
    std::snprintf(sb, sizeof(sb), "Imported TLV: %d Classic LK, %d BLE LTK", n_classic, n_ble);
    *summary_out = sb;
  }
  return total;
}

}  // namespace rta
