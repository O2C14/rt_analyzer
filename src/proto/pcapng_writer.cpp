#include "proto/proto.h"
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

namespace rta {

namespace {

inline void put_u16(std::vector<uint8_t>& v, uint16_t x) {
  v.push_back(uint8_t(x & 0xFF));
  v.push_back(uint8_t((x >> 8) & 0xFF));
}
inline void put_u32(std::vector<uint8_t>& v, uint32_t x) {
  v.push_back(uint8_t(x & 0xFF));
  v.push_back(uint8_t((x >> 8) & 0xFF));
  v.push_back(uint8_t((x >> 16) & 0xFF));
  v.push_back(uint8_t((x >> 24) & 0xFF));
}
inline void put_i64(std::vector<uint8_t>& v, int64_t x) {
  put_u32(v, uint32_t(x & 0xFFFFFFFFULL));
  put_u32(v, uint32_t((uint64_t(x) >> 32) & 0xFFFFFFFFULL));
}
inline void pad4(std::vector<uint8_t>& v) {
  while (v.size() & 3u) v.push_back(0);
}

std::vector<uint8_t> make_opt(uint16_t code, const void* data, uint16_t len) {
  std::vector<uint8_t> o;
  put_u16(o, code);
  put_u16(o, len);
  const auto* p = static_cast<const uint8_t*>(data);
  o.insert(o.end(), p, p + len);
  pad4(o);
  return o;
}

std::vector<uint8_t> make_block(uint32_t type, const std::vector<uint8_t>& body) {
  std::vector<uint8_t> b;
  size_t padded_body = (body.size() + 3u) & ~size_t(3u);
  uint32_t total = uint32_t(12 + padded_body);
  b.reserve(total);
  put_u32(b, type);
  put_u32(b, total);
  b.insert(b.end(), body.begin(), body.end());
  pad4(b);
  put_u32(b, total);
  return b;
}

bool write_all_fd(int fd, const uint8_t* p, size_t n) {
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

}  // namespace

std::vector<uint8_t> PcapngWriter::header_blocks() {
  std::vector<uint8_t> out;

  // 1. Section Header Block (SHB)
  std::vector<uint8_t> shb_body;
  put_u32(shb_body, 0x1A2B3C4Du);
  put_u16(shb_body, 1);
  put_u16(shb_body, 0);
  put_i64(shb_body, -1);
  const char* app = "MT7927 Real-Time Dual-Mode BT Analyzer";
  auto opt_app = make_opt(4, app, uint16_t(std::strlen(app)));
  shb_body.insert(shb_body.end(), opt_app.begin(), opt_app.end());
  put_u16(shb_body, 0);
  put_u16(shb_body, 0);
  auto shb = make_block(0x0A0D0D0Au, shb_body);
  out.insert(out.end(), shb.begin(), shb.end());

  // 2. Interface Description Blocks (tsresol = 9 -> 1 ns resolution!)
  //    if_id 0 = DLT 256 (LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR)
  //    if_id 1 = DLT 255 (LINKTYPE_BLUETOOTH_BREDR_BB)
  auto add_idb = [&](uint16_t link_type, const char* name) {
    std::vector<uint8_t> body;
    put_u16(body, link_type);
    put_u16(body, 0);
    put_u32(body, 65535);
    auto oname = make_opt(2, name, uint16_t(std::strlen(name)));
    uint8_t tsresol = 9;  // 10^-9 s (nanoseconds)
    auto ots = make_opt(9, &tsresol, 1);
    body.insert(body.end(), oname.begin(), oname.end());
    body.insert(body.end(), ots.begin(), ots.end());
    put_u16(body, 0);
    put_u16(body, 0);
    auto blk = make_block(0x00000001u, body);
    out.insert(out.end(), blk.begin(), blk.end());
  };
  add_idb(256, "MT7927-Wideband-BLE");
  add_idb(255, "MT7927-Wideband-BREDR");
  return out;
}

std::vector<uint8_t> PcapngWriter::epb(const Packet& p) {
  uint32_t if_id = (p.dlt == 255) ? 1u : 0u;
  uint64_t ts_ns = (p.t_wall > 0.0) ? uint64_t(p.t_wall * 1e9) : uint64_t(samples_to_us(p.t_start) * 1000.0);
  uint32_t ts_hi = uint32_t((ts_ns >> 32) & 0xFFFFFFFFULL);
  uint32_t ts_lo = uint32_t(ts_ns & 0xFFFFFFFFULL);
  uint32_t flen = uint32_t(p.pcap_data.size());

  std::vector<uint8_t> body;
  body.reserve(20 + flen + 4);
  put_u32(body, if_id);
  put_u32(body, ts_hi);
  put_u32(body, ts_lo);
  put_u32(body, flen);
  put_u32(body, flen);
  body.insert(body.end(), p.pcap_data.begin(), p.pcap_data.end());
  return make_block(0x00000006u, body);
}

bool PcapngWriter::open(const std::string& path) {
  close();
  int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) return false;
  fd_ = fd;
  own_ = true;
  auto hdr = header_blocks();
  return write_all_fd(fd_, hdr.data(), hdr.size());
}

bool PcapngWriter::open_fd(int fd) {
  close();
  fd_ = fd;
  own_ = false;
  auto hdr = header_blocks();
  return write_all_fd(fd_, hdr.data(), hdr.size());
}

bool PcapngWriter::write(const Packet& p) {
  if (fd_ < 0 || p.pcap_data.empty()) return false;
  auto blk = epb(p);
  return write_all_fd(fd_, blk.data(), blk.size());
}

void PcapngWriter::flush() {
  // unbuffered POSIX write; nothing to flush in userspace
}

void PcapngWriter::close() {
  if (fd_ >= 0 && own_) {
    ::close(fd_);
  }
  fd_ = -1;
  own_ = false;
}

}  // namespace rta
