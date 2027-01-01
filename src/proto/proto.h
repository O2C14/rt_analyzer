// Protocol layer: stateful, time-ordered analysis of PHY packets (BLE link layer + BR/EDR baseband),
// producing analysed Packets (incl. Wireshark pcap records) and the KnownTargets fed back to the demods.
#pragma once
#include "core/types.h"
#include "dsp/dsp.h"
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace rta {

// BLE connection / advertiser and Classic piconet bookkeeping exposed to the UI (device list).
struct LinkInfo {
  uint32_t link_id = 0;
  PktKind  kind = PktKind::LE;
  std::string name;                  // "LE 0x50655DAB" / "BR LAP 0x15B554 UAP 0x74"
  std::string central, peripheral;   // addresses if known ("AD:90:09:15:B5:54")
  uint32_t aa = 0, crc_init = 0;
  uint32_t lap = 0; int uap = -1;
  double   interval_ms = 0.0;
  std::string phy;
  uint64_t pkts = 0, pkts_ok = 0;
  int64_t  first_seen = 0, last_seen = 0;   // sample indices
  bool     blind = false;                   // discovered blindly (no CONNECT_IND / FHS seen)
};

struct DeviceInfo {
  std::string addr;                  // BD_ADDR / LE address
  std::string addr_type;             // "public" / "random" / "BR"
  std::string name;                  // from AD name / EIR / FHS
  int      rssi_dbm = 0;
  uint64_t pkts = 0;
  int64_t  last_seen = 0;
};

class ProtocolLayer {
 public:
  using PacketCb = std::function<void(Packet&&)>;
  virtual ~ProtocolLayer() = default;
  // Feed PHY packets in non-decreasing t_start order (the engine reorders before calling).
  // Called from ONE thread only. Emits analysed packets via the callback (same thread).
  virtual void push(PhyPacket&& p) = 0;
  virtual void set_time_base(double fs_hz, double t0_wall) = 0;
  // Snapshot of learned targets for the demodulators (cheap; returns the same pointer until it changes).
  virtual std::shared_ptr<const KnownTargets> targets() const = 0;
  // UI helpers (thread safe: internally locked copies)
  virtual std::vector<LinkInfo>   links() const = 0;
  virtual std::vector<DeviceInfo> devices() const = 0;
  // user controls
  virtual void add_le_aa(uint32_t aa, int64_t crc_init /* -1 unknown */) = 0;
  virtual void add_bredr_lap(uint32_t lap, int uap /* -1 unknown */) = 0;
  virtual void set_le_ltk(uint32_t aa, const std::vector<uint8_t>& ltk) { (void)aa; (void)ltk; }
  virtual void reset() = 0;
};
std::unique_ptr<ProtocolLayer> make_protocol_layer(ProtocolLayer::PacketCb cb);

// ---------------------------------------------------------------------------------------------
// pcap / pcapng helpers (Wireshark link types)
//   DLT 256 LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR
//   DLT 255 LINKTYPE_BLUETOOTH_BREDR_BB
// ---------------------------------------------------------------------------------------------
class PcapngWriter {
 public:
  // Writes SHB + one IDB per link type (256 -> if 0, 255 -> if 1).
  bool open(const std::string& path);
  bool open_fd(int fd);                                  // e.g. a pipe to tshark
  bool write(const Packet& p);                           // EPB with timestamp from p.t_wall (ns resolution)
  void flush();
  void close();
  ~PcapngWriter() { close(); }
  static std::vector<uint8_t> header_blocks();           // SHB + IDBs (ts resolution 1 ns)
  static std::vector<uint8_t> epb(const Packet& p);      // one Enhanced Packet Block
 private:
  int fd_ = -1;
  bool own_ = false;
};

}  // namespace rta
