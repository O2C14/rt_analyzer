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
  std::string central, peripheral;   // addresses if known ("11:22:33:44:55:66")
  uint32_t aa = 0, crc_init = 0;
  uint32_t lap = 0; int uap = -1;
  double   interval_ms = 0.0;
  std::string phy;
  uint64_t pkts = 0, pkts_ok = 0;
  int64_t  first_seen = 0, last_seen = 0;   // sample indices
  bool     blind = false;                   // discovered blindly (no CONNECT_IND / FHS seen)
  EncState enc_state = EncState::Unknown;
  bool     has_enc_params = false;          // true if SKDm/IVm + SKDs/IVs captured
  std::array<uint8_t, 16> skd{};            // BLE SKDm(8) || SKDs(8) in OTA order
  std::array<uint8_t, 8>  iv{};             // BLE IVm(4) || IVs(4) in OTA order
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
  virtual bool get_le_enc_params(uint32_t aa, std::array<uint8_t, 16>& skd_out,
                                 std::array<uint8_t, 8>& iv_out) const {
    (void)aa; (void)skd_out; (void)iv_out; return false;
  }
  struct BredrEncParams {
    bool has_au_1 = false;
    bool has_au_2 = false;
    bool has_en_rand = false;
    int  sres_count = 0;
    int  key_size = 16;
    bool has_clk26 = false;
    std::array<uint8_t, 16> au_rand_1{};
    std::array<uint8_t, 16> au_rand_2{};
    std::array<uint8_t, 16> en_rand{};
    std::array<std::array<uint8_t, 4>, 2> sres_ota{};
  };
  virtual bool get_bredr_enc_params(uint32_t lap, BredrEncParams& out) const {
    (void)lap; (void)out; return false;
  }
  virtual bool get_le_smp_rands(uint32_t aa, std::array<uint8_t, 16>& r1_out,
                                std::array<uint8_t, 16>& r2_out,
                                uint16_t& ediv_out,
                                std::array<uint8_t, 8>& rand_out) const {
    (void)aa; (void)r1_out; (void)r2_out; (void)ediv_out; (void)rand_out; return false;
  }
  virtual void reset() = 0;
};
std::unique_ptr<ProtocolLayer> make_protocol_layer(ProtocolLayer::PacketCb cb);

// Wireshark DLT 256 (BLE LL + PHDR) and DLT 255 (BR/EDR Baseband) frame builders.
std::vector<uint8_t> build_dlt256(int rf_ch, float rssi_dbm, Phy phy, uint32_t aa,
                                  uint8_t aa_errs, const std::vector<uint8_t>& pdu_with_crc,
                                  bool crc_checked, bool crc_ok,
                                  bool decrypted = false, bool mic_ok = false);

std::vector<uint8_t> build_dlt255(int rf_ch, float rssi_dbm, Phy phy, uint32_t lap,
                                  int uap, uint32_t hdr18, bool has_hdr, bool hec_ok,
                                  bool crc_checked, bool crc_ok, bool is_acl,
                                  int fec_corrected, const std::vector<uint8_t>& bb_pay,
                                  bool payload_plaintext = false, bool mic_ok = false);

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
