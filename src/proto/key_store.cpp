#include "proto/key_store.h"
#include "proto/bt_crypto.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <fstream>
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

}  // namespace rta
