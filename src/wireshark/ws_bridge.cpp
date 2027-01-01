#include "wireshark/ws_bridge.h"
#include "proto/proto.h"
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace rta {

namespace {

std::string xml_unescape(const char* s, size_t n) {
  std::string out;
  out.reserve(n);
  for (size_t i = 0; i < n; ++i) {
    if (s[i] == '&') {
      if (i + 4 <= n && std::memcmp(s + i, "&lt;", 4) == 0)       { out.push_back('<'); i += 3; continue; }
      if (i + 4 <= n && std::memcmp(s + i, "&gt;", 4) == 0)       { out.push_back('>'); i += 3; continue; }
      if (i + 5 <= n && std::memcmp(s + i, "&amp;", 5) == 0)      { out.push_back('&'); i += 4; continue; }
      if (i + 6 <= n && std::memcmp(s + i, "&quot;", 6) == 0)     { out.push_back('"'); i += 5; continue; }
      if (i + 6 <= n && std::memcmp(s + i, "&apos;", 6) == 0)     { out.push_back('\''); i += 5; continue; }
      if (i + 4 <= n && s[i + 1] == '#') {
        auto semi = std::memchr(s + i + 2, ';', std::min<size_t>(10, n - i - 2));
        if (semi) {
          size_t slen = size_t(static_cast<const char*>(semi) - (s + i + 2));
          char tmp[16]{};
          std::memcpy(tmp, s + i + 2, std::min<size_t>(slen, 15));
          unsigned long cp = (tmp[0] == 'x' || tmp[0] == 'X') ? std::strtoul(tmp + 1, nullptr, 16)
                                                              : std::strtoul(tmp, nullptr, 10);
          if (cp > 0 && cp < 128) out.push_back(char(cp));
          i += 2 + slen;
          continue;
        }
      }
    }
    out.push_back(s[i]);
  }
  return out;
}

std::string friendly_proto_name(const std::string& p) {
  if (p == "btatt")       return "ATT";
  if (p == "btsmp")       return "SMP";
  if (p == "btl2cap")     return "L2CAP";
  if (p == "btrfcomm")    return "RFCOMM";
  if (p == "btlmp")       return "LMP";
  if (p == "btsdp")       return "SDP";
  if (p == "btavdtp")     return "AVDTP";
  if (p == "btavctp")     return "AVCTP";
  if (p == "bthfp")       return "HFP";
  if (p == "btobex")      return "OBEX";
  if (p == "btle")        return "LE LL";
  if (p == "btle_rf")     return "LE RF";
  if (p == "btbredr_rf")  return "BR/EDR";
  if (p == "btcommon")    return "BT";
  if (p == "data")        return "DATA";
  return p;
}

// Extract concise Ellisys/Wireshark-like Info string from top protocol node
std::string build_info_from_tree(const WsNode& root, std::string& proto_out, bool& malformed_out) {
  proto_out.clear();
  malformed_out = false;
  const WsNode* top = nullptr;
  for (const auto& ch : root.children) {
    if (ch.name == "_ws.malformed" || ch.name == "malformed") {
      malformed_out = true;
      continue;
    }
    if (ch.name == "geninfo" || ch.name == "frame" || ch.name == "bluetooth" ||
        ch.name == "btle_rf" || ch.name == "fake-field-wrapper") {
      continue;
    }
    top = &ch;
  }
  if (!top) {
    for (const auto& ch : root.children) {
      if (ch.name == "btbredr_rf" || ch.name == "btle") top = &ch;
    }
  }
  if (!top) return {};
  proto_out = friendly_proto_name(top->name);

  // Look for high-value child fields to assemble a clean summary
  auto find_field = [](const WsNode& n, const char* key, auto& self) -> const WsNode* {
    if (n.name == key) return &n;
    for (const auto& c : n.children) {
      if (const WsNode* r = self(c, key, self)) return r;
    }
    return nullptr;
  };

  if (top->name == "btatt") {
    std::string s;
    if (auto* op = find_field(*top, "btatt.opcode", find_field)) s = op->show;
    if (auto* h = find_field(*top, "btatt.handle", find_field)) {
      if (!s.empty()) s += ", ";
      s += h->show;
    }
    if (!s.empty()) return s;
  } else if (top->name == "btrfcomm") {
    std::string s = top->show;
    if (auto* ft = find_field(*top, "btrfcomm.frame_type", find_field)) s = ft->show;
    if (auto* ch = find_field(*top, "btrfcomm.channel", find_field)) s += ", " + ch->show;
    if (auto* ln = find_field(*top, "btrfcomm.len", find_field)) s += ", " + ln->show;
    return s;
  } else if (top->name == "btl2cap") {
    std::string s;
    if (auto* cid = find_field(*top, "btl2cap.cid", find_field)) s = cid->show;
    if (auto* ln = find_field(*top, "btl2cap.length", find_field)) {
      if (!s.empty()) s += ", ";
      s += ln->show;
    }
    if (!s.empty()) return s;
  } else if (top->name == "btle") {
    std::string s;
    if (auto* op = find_field(*top, "btle.control_opcode", find_field)) return op->show;
    if (auto* ah = find_field(*top, "btle.advertising_header", find_field)) {
      s = ah->show;
      if (auto* aa = find_field(*top, "btle.advertising_address", find_field)) s += " " + aa->show;
      return s;
    }
    if (auto* dh = find_field(*top, "btle.data_header", find_field)) return dh->show;
  } else if (top->name == "btbredr_rf") {
    if (auto* t = find_field(*top, "btbredr_rf.type", find_field)) return t->show;
    return {};  // fall back to crisp baseband summary (e.g. "3-DH5 LT=1 len=971")
  }

  return top->show;
}

// Fast single-pass PDML <packet>...</packet> parser
void parse_pdml_packet(const char* xml, size_t len, WsResult& out, bool keep_tree) {
  auto root = std::make_shared<WsNode>();
  root->name = "packet";
  std::vector<WsNode*> stack;
  stack.push_back(root.get());

  size_t i = 0;
  while (i < len) {
    const char* lt = static_cast<const char*>(std::memchr(xml + i, '<', len - i));
    if (!lt) break;
    i = size_t(lt - xml);
    const char* gt = static_cast<const char*>(std::memchr(xml + i + 1, '>', len - i - 1));
    if (!gt) break;
    size_t tag_end = size_t(gt - xml);
    const char* p = xml + i + 1;
    const char* pend = xml + tag_end;
    i = tag_end + 1;

    if (p >= pend || *p == '?' || *p == '!') continue;
    if (*p == '/') {
      // Closing tag
      if (stack.size() > 1) stack.pop_back();
      continue;
    }
    bool self_closing = (pend > p && *(pend - 1) == '/');
    if (self_closing) --pend;

    // Tag name
    const char* ns = p;
    while (p < pend && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') ++p;
    size_t nlen = size_t(p - ns);
    bool is_proto = (nlen == 5 && std::memcmp(ns, "proto", 5) == 0);
    bool is_field = (nlen == 5 && std::memcmp(ns, "field", 5) == 0);
    if (!is_proto && !is_field) continue;

    WsNode node;
    node.is_proto = is_proto;
    std::string showname, show_attr;

    // Parse attributes
    while (p < pend) {
      while (p < pend && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) ++p;
      if (p >= pend) break;
      const char* ks = p;
      while (p < pend && *p != '=' && *p != ' ') ++p;
      size_t klen = size_t(p - ks);
      while (p < pend && *p != '"') ++p;
      if (p >= pend) break;
      ++p;
      const char* vs = p;
      while (p < pend && *p != '"') ++p;
      size_t vlen = size_t(p - vs);
      if (p < pend) ++p;

      if (klen == 4 && std::memcmp(ks, "name", 4) == 0) {
        node.name = xml_unescape(vs, vlen);
      } else if (klen == 8 && std::memcmp(ks, "showname", 8) == 0) {
        showname = xml_unescape(vs, vlen);
      } else if (klen == 4 && std::memcmp(ks, "show", 4) == 0) {
        show_attr = xml_unescape(vs, vlen);
      } else if (klen == 5 && std::memcmp(ks, "value", 5) == 0) {
        node.value.assign(vs, vlen);
      } else if (klen == 3 && std::memcmp(ks, "pos", 3) == 0) {
        node.pos = std::atoi(std::string(vs, vlen).c_str());
      } else if (klen == 4 && std::memcmp(ks, "size", 4) == 0) {
        node.size = std::atoi(std::string(vs, vlen).c_str());
      }
    }

    if (!showname.empty()) node.show = std::move(showname);
    else if (!show_attr.empty()) node.show = std::move(show_attr);
    else node.show = node.name;

    if (is_field && node.name == "num" && !show_attr.empty()) {
      out.frame_no = uint32_t(std::strtoul(show_attr.c_str(), nullptr, 10));
    }

    WsNode* parent = stack.back();
    parent->children.push_back(std::move(node));
    if (!self_closing) {
      stack.push_back(&parent->children.back());
    }
  }

  out.info = build_info_from_tree(*root, out.protocol, out.malformed);
  if (keep_tree) out.tree = std::move(root);
}

class WiresharkBridgeImpl : public WiresharkBridge {
 public:
  explicit WiresharkBridgeImpl(ResultCb cb) : cb_(std::move(cb)) {
    std::signal(SIGPIPE, SIG_IGN);
  }

  ~WiresharkBridgeImpl() override { stop(); }

  bool start(const WsConfig& cfg, std::string* err) override {
    stop();
    cfg_ = cfg;
    probe_version();
    if (!spawn_child(err)) return false;

    stop_flag_.store(false);
    running_.store(true);
    sent_.store(0);
    dissected_.store(0);
    lag_ms_.store(0.0);

    writer_th_ = std::thread(&WiresharkBridgeImpl::writer_loop, this);
    reader_th_ = std::thread(&WiresharkBridgeImpl::reader_loop, this);
    return true;
  }

  void stop() override {
    stop_flag_.store(true);
    cv_.notify_all();
    if (writer_th_.joinable()) writer_th_.join();
    if (in_fd_ >= 0) { ::close(in_fd_); in_fd_ = -1; }
    if (reader_th_.joinable()) reader_th_.join();
    if (out_fd_ >= 0) { ::close(out_fd_); out_fd_ = -1; }
    if (pid_ > 0) {
      ::kill(pid_, SIGTERM);
      int st = 0;
      ::waitpid(pid_, &st, 0);
      pid_ = -1;
    }
    {
      std::lock_guard<std::mutex> lk(q_mtx_);
      queue_.clear();
      inflight_.clear();
    }
    running_.store(false);
  }

  void reset() override {
    if (!running_.load()) return;
    WsConfig c = cfg_;
    std::string err;
    start(c, &err);
  }

  void submit(const Packet& p) override {
    if (!running_.load(std::memory_order_relaxed) || p.pcap_data.empty()) return;
    auto epb = PcapngWriter::epb(p);
    auto now = std::chrono::steady_clock::now();
    {
      std::lock_guard<std::mutex> lk(q_mtx_);
      if (queue_.size() >= cfg_.max_queue) return;
      queue_.push_back({p.id, std::move(epb), now});
    }
    cv_.notify_one();
  }

  bool running() const override { return running_.load(); }

  void fill_stats(EngineStats& st) const override {
    st.ws_sent = sent_.load(std::memory_order_relaxed);
    st.ws_dissected = dissected_.load(std::memory_order_relaxed);
    st.ws_lag_ms = lag_ms_.load(std::memory_order_relaxed);
  }

  std::string version() const override { return version_; }

 private:
  struct PendingPkt {
    uint64_t packet_id;
    std::vector<uint8_t> epb;
    std::chrono::steady_clock::time_point submitted;
  };
  struct Inflight {
    uint64_t packet_id;
    std::chrono::steady_clock::time_point submitted;
  };

  void probe_version() {
    std::string cmd = cfg_.tshark_path + " --version 2>/dev/null";
    FILE* fp = ::popen(cmd.c_str(), "r");
    if (!fp) return;
    char buf[256]{};
    if (std::fgets(buf, sizeof(buf), fp)) {
      version_ = buf;
      while (!version_.empty() && (version_.back() == '\n' || version_.back() == '\r'))
        version_.pop_back();
    }
    ::pclose(fp);
  }

  bool spawn_child(std::string* err) {
    int p_in[2], p_out[2];
    if (::pipe(p_in) != 0 || ::pipe(p_out) != 0) {
      if (err) *err = "pipe() failed";
      return false;
    }
    pid_t pid = ::fork();
    if (pid < 0) {
      ::close(p_in[0]); ::close(p_in[1]);
      ::close(p_out[0]); ::close(p_out[1]);
      if (err) *err = "fork() failed";
      return false;
    }
    if (pid == 0) {
      ::dup2(p_in[0], STDIN_FILENO);
      ::dup2(p_out[1], STDOUT_FILENO);
      int devnull = ::open("/dev/null", O_WRONLY);
      if (devnull >= 0) { ::dup2(devnull, STDERR_FILENO); ::close(devnull); }
      ::close(p_in[0]); ::close(p_in[1]);
      ::close(p_out[0]); ::close(p_out[1]);

      std::vector<std::string> args = {
        cfg_.tshark_path, "-r", "-", "-l", "-T", "pdml",
        "-o", "btle.detect_retransmit:TRUE"
      };
      for (const auto& a : cfg_.extra_args) args.push_back(a);
      std::vector<char*> argv;
      for (auto& a : args) argv.push_back(a.data());
      argv.push_back(nullptr);
      ::execvp(argv[0], argv.data());
      _exit(127);
    }

    ::close(p_in[0]);
    ::close(p_out[1]);
    in_fd_ = p_in[1];
    out_fd_ = p_out[0];
    pid_ = pid;

    // Write PCAPNG SHB + IDBs immediately
    auto hdr = PcapngWriter::header_blocks();
    if (!write_fd(in_fd_, hdr.data(), hdr.size())) {
      if (err) *err = "failed writing PCAPNG header to tshark";
      return false;
    }
    return true;
  }

  static bool write_fd(int fd, const uint8_t* p, size_t n) {
    while (n > 0) {
      ssize_t w = ::write(fd, p, n);
      if (w < 0) {
        if (errno == EINTR) continue;
        return false;
      }
      p += w;
      n -= size_t(w);
    }
    return true;
  }

  void writer_loop() {
    std::vector<uint8_t> batch;
    batch.reserve(65536);

    while (true) {
      std::vector<PendingPkt> items;
      {
        std::unique_lock<std::mutex> lk(q_mtx_);
        cv_.wait(lk, [&] { return stop_flag_.load() || !queue_.empty(); });
        if (queue_.empty() && stop_flag_.load()) break;
        size_t take = std::min<size_t>(queue_.size(), 64);
        items.reserve(take);
        for (size_t k = 0; k < take; ++k) {
          items.push_back(std::move(queue_.front()));
          queue_.pop_front();
        }
      }

      batch.clear();
      {
        std::lock_guard<std::mutex> lk(inflight_mtx_);
        for (const auto& it : items) {
          inflight_.push_back({it.packet_id, it.submitted});
          batch.insert(batch.end(), it.epb.begin(), it.epb.end());
        }
      }

      if (!write_fd(in_fd_, batch.data(), batch.size())) break;
      sent_.fetch_add(items.size(), std::memory_order_relaxed);
    }
  }

  void reader_loop() {
    std::string buf;
    buf.reserve(131072);
    char chunk[32768];
    const std::string kOpen = "<packet>";
    const std::string kClose = "</packet>";

    while (true) {
      ssize_t r = ::read(out_fd_, chunk, sizeof(chunk));
      if (r <= 0) {
        if (r < 0 && errno == EINTR) continue;
        break;
      }
      buf.append(chunk, size_t(r));

      size_t consumed = 0;
      while (true) {
        auto s_pos = buf.find(kOpen, consumed);
        if (s_pos == std::string::npos) break;
        auto e_pos = buf.find(kClose, s_pos + kOpen.size());
        if (e_pos == std::string::npos) break;

        size_t pkt_end = e_pos + kClose.size();
        WsResult res;
        parse_pdml_packet(buf.data() + s_pos, pkt_end - s_pos, res, cfg_.keep_trees);

        Inflight inf{0, std::chrono::steady_clock::now()};
        {
          std::lock_guard<std::mutex> lk(inflight_mtx_);
          if (!inflight_.empty()) {
            inf = inflight_.front();
            inflight_.pop_front();
          }
        }
        res.packet_id = inf.packet_id;
        double lag = std::chrono::duration<double, std::milli>(
                         std::chrono::steady_clock::now() - inf.submitted)
                         .count();
        lag_ms_.store(lag, std::memory_order_relaxed);
        dissected_.fetch_add(1, std::memory_order_relaxed);

        if (cb_ && res.packet_id != 0) cb_(std::move(res));
        consumed = pkt_end;
      }
      if (consumed > 0) buf.erase(0, consumed);
      else if (buf.size() > 4 * 1024 * 1024) buf.clear();
    }
    running_.store(false);
  }

  ResultCb cb_;
  WsConfig cfg_;
  std::string version_;

  int in_fd_ = -1;
  int out_fd_ = -1;
  pid_t pid_ = -1;

  std::mutex q_mtx_;
  std::condition_variable cv_;
  std::deque<PendingPkt> queue_;

  std::mutex inflight_mtx_;
  std::deque<Inflight> inflight_;

  std::atomic<bool> stop_flag_{false};
  std::atomic<bool> running_{false};
  std::thread writer_th_;
  std::thread reader_th_;

  std::atomic<uint64_t> sent_{0}, dissected_{0};
  std::atomic<double> lag_ms_{0.0};
};

}  // namespace

std::unique_ptr<WiresharkBridge> make_wireshark_bridge(WiresharkBridge::ResultCb cb) {
  return std::make_unique<WiresharkBridgeImpl>(std::move(cb));
}

}  // namespace rta
