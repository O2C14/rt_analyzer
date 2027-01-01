#include "core/packet_store.h"
#include "proto/proto.h"
#include <algorithm>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace rta {

void PacketStore::clear() {
  {
    std::unique_lock<std::shared_mutex> lk(pkt_mtx_);
    pkts_.clear();
    id_to_idx_.clear();
    next_id_ = 1;
    ch_counts_.fill(0);
    tput_bin_t0_ = -1.0;
    tput_first_t_ = -1.0;
    tput_bytes_.fill(0);
    tput_hist_.clear();
  }
  {
    std::lock_guard<std::mutex> lk(spec_mtx_);
    spec_rows_.clear();
    peak_init_ = false;
  }
}

uint64_t PacketStore::append(Packet&& p) {
  std::unique_lock<std::shared_mutex> lk(pkt_mtx_);
  if (p.id == 0) p.id = next_id_++;
  else if (p.id >= next_id_) next_id_ = p.id + 1;

  if (p.rf_ch >= 0 && p.rf_ch < 79) ch_counts_[size_t(p.rf_ch)]++;

  // Update 0.5 s throughput buckets based on packet air time
  double t_sec = samples_to_us(p.t_start, fs_hz()) * 1e-6;
  if (tput_first_t_ < 0.0) {
    tput_first_t_ = t_sec;
    tput_bin_t0_ = t_sec;
  }
  constexpr double kBinSec = 0.5;
  while (t_sec - tput_bin_t0_ >= kBinSec) {
    ThroughputPoint pt;
    pt.t_sec = (tput_bin_t0_ - tput_first_t_) + kBinSec;
    for (int i = 0; i < 7; ++i) pt.kbps[i] = float(tput_bytes_[i] / (1000.0 * kBinSec));
    tput_hist_.push_back(pt);
    if (tput_hist_.size() > kMaxTputPoints) tput_hist_.pop_front();
    tput_bytes_.fill(0);
    tput_bin_t0_ += kBinSec;
  }
  uint8_t pi = static_cast<uint8_t>(p.phy);
  if (pi < 7 && p.crc_ok) {
    tput_bytes_[pi] += p.bytes.size();
  }

  size_t idx = pkts_.size();
  id_to_idx_[p.id] = idx;
  PacketEntry e;
  e.pkt = std::move(p);
  uint64_t assigned = e.pkt.id;
  pkts_.push_back(std::move(e));
  return assigned;
}

void PacketStore::attach_ws(WsResult&& res) {
  std::unique_lock<std::shared_mutex> lk(pkt_mtx_);
  auto it = id_to_idx_.find(res.packet_id);
  if (it == id_to_idx_.end()) return;
  auto& e = pkts_[it->second];
  e.ws = std::move(res);
  e.has_ws = true;
}

bool PacketStore::update_packet(uint64_t id, const Packet& updated) {
  std::unique_lock<std::shared_mutex> lk(pkt_mtx_);
  auto it = id_to_idx_.find(id);
  if (it == id_to_idx_.end()) return false;
  auto& e = pkts_[it->second];
  e.pkt = updated;
  e.pkt.id = id;
  e.has_ws = false;
  e.ws = WsResult{};
  return true;
}

void PacketStore::push_spectrum(const SpectrumRow& row) {
  std::lock_guard<std::mutex> lk(spec_mtx_);
  spec_rows_.push_back(row);
  if (spec_rows_.size() > kMaxSpectrumRows) spec_rows_.pop_front();
  if (!peak_init_ || peak_nbins_ != row.nbins || peak_lo_ != row.lo_mhz) {
    peak_hold_ = row.peak_db;
    peak_nbins_ = row.nbins;
    peak_lo_ = row.lo_mhz;
    peak_init_ = true;
  } else {
    for (int i = 0; i < row.nbins && i < 64; ++i) {
      if (row.peak_db[i] > peak_hold_[i]) peak_hold_[i] = row.peak_db[i];
    }
  }
}

size_t PacketStore::count() const {
  std::shared_lock<std::shared_mutex> lk(pkt_mtx_);
  return pkts_.size();
}

bool PacketStore::get_by_index(size_t idx, PacketEntry& out) const {
  std::shared_lock<std::shared_mutex> lk(pkt_mtx_);
  if (idx >= pkts_.size()) return false;
  out = pkts_[idx];
  return true;
}

bool PacketStore::get_by_id(uint64_t id, PacketEntry& out) const {
  std::shared_lock<std::shared_mutex> lk(pkt_mtx_);
  auto it = id_to_idx_.find(id);
  if (it == id_to_idx_.end()) return false;
  out = pkts_[it->second];
  return true;
}

void PacketStore::copy_spectrum(std::vector<SpectrumRow>& out, size_t max_rows) const {
  std::lock_guard<std::mutex> lk(spec_mtx_);
  out.clear();
  size_t n = spec_rows_.size();
  size_t start = (n > max_rows) ? (n - max_rows) : 0;
  out.reserve(n - start);
  for (size_t i = start; i < n; ++i) out.push_back(spec_rows_[i]);
}

bool PacketStore::latest_spectrum(SpectrumRow& out) const {
  std::lock_guard<std::mutex> lk(spec_mtx_);
  if (spec_rows_.empty()) return false;
  out = spec_rows_.back();
  return true;
}

void PacketStore::reset_peak_hold() {
  std::lock_guard<std::mutex> lk(spec_mtx_);
  peak_init_ = false;
}

void PacketStore::copy_peak_hold(std::array<float, 96>& out, int& nbins, int& lo_mhz) const {
  std::lock_guard<std::mutex> lk(spec_mtx_);
  out = peak_hold_;
  nbins = peak_nbins_;
  lo_mhz = peak_lo_;
}

std::array<uint64_t, 79> PacketStore::channel_counts() const {
  std::shared_lock<std::shared_mutex> lk(pkt_mtx_);
  return ch_counts_;
}

std::vector<ThroughputPoint> PacketStore::throughput_history() const {
  std::shared_lock<std::shared_mutex> lk(pkt_mtx_);
  return {tput_hist_.begin(), tput_hist_.end()};
}

bool PacketStore::export_pcapng(const std::string& path) const {
  PcapngWriter w;
  if (!w.open(path)) return false;
  std::shared_lock<std::shared_mutex> lk(pkt_mtx_);
  for (const auto& e : pkts_) {
    if (!e.pkt.pcap_data.empty()) w.write(e.pkt);
  }
  w.flush();
  w.close();
  return true;
}

bool PacketStore::export_csv(const std::string& path) const {
  std::ofstream ofs(path);
  if (!ofs) return false;
  ofs << "ID,Time_us,PHY,RF_Ch,Freq_MHz,RSSI_dBm,SNR_dB,CFO_Hz,EVM_pct,CRC_OK,AA_or_LAP,Proto,Len,Summary\n";
  std::shared_lock<std::shared_mutex> lk(pkt_mtx_);
  for (const auto& e : pkts_) {
    const auto& p = e.pkt;
    const std::string& proto = (e.has_ws && !e.ws.protocol.empty()) ? e.ws.protocol : p.type_name;
    const std::string& info  = (e.has_ws && !e.ws.info.empty()) ? e.ws.info : p.summary;
    char idbuf[32];
    if (p.kind == PktKind::LE) std::snprintf(idbuf, sizeof(idbuf), "0x%08X", p.aa);
    else                       std::snprintf(idbuf, sizeof(idbuf), "0x%06X", p.lap);
    std::string esc_info = info;
    std::replace(esc_info.begin(), esc_info.end(), '"', '\'');
    ofs << p.id << ',' << std::fixed << std::setprecision(2) << samples_to_us(p.t_start, fs_hz())
        << ',' << phy_name(p.phy) << ',' << p.rf_ch << ',' << (p.rf_ch >= 0 ? 2402 + p.rf_ch : 0)
        << ',' << std::setprecision(1) << p.rssi_dbm << ',' << p.snr_db
        << ',' << p.cfo_hz << ',' << std::setprecision(2) << p.evm_pct
        << ',' << (p.crc_ok ? 1 : 0) << ',' << idbuf << ",\"" << proto << "\","
        << p.bytes.size() << ",\"" << esc_info << "\"\n";
  }
  return true;
}

}  // namespace rta
