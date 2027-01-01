// Wireshark backend: streams Packets (pcapng) into a long-lived `tshark -r - -l -T pdml` process and
// parses the PDML output into protocol trees (Wireshark is the payload dissection engine).
#pragma once
#include "core/types.h"
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace rta {

// One node of a Wireshark protocol tree (PDML <proto>/<field>).
struct WsNode {
  std::string name;        // field abbrev, e.g. "btatt.handle" ("" for text-only items)
  std::string show;        // PDML showname (display text); falls back to show/name
  std::string value;       // raw value (hex) if present
  int pos = -1, size = 0;  // byte range inside the pcap record (incl. pseudo header); -1 if none
  bool is_proto = false;   // <proto> element
  std::vector<WsNode> children;
};

struct WsResult {
  uint64_t packet_id = 0;           // Packet::id this dissection belongs to
  uint32_t frame_no = 0;            // tshark frame number (1-based)
  std::string protocol;             // top-most protocol column (e.g. "ATT", "RFCOMM", "LE LL")
  std::string info;                 // Info column
  bool malformed = false;           // _ws.malformed / expert error present
  std::shared_ptr<const WsNode> tree;   // full tree (root children = protos)
};

struct WsConfig {
  std::string tshark_path = "tshark";
  std::vector<std::string> extra_args;     // e.g. {"-o", "btle.detect_retransmit:TRUE"}
  bool keep_trees = true;                  // keep full trees (memory) vs columns only
  size_t max_queue = 200000;               // packets waiting for tshark before dropping to "not dissected"
};

class WiresharkBridge {
 public:
  using ResultCb = std::function<void(WsResult&&)>;
  virtual ~WiresharkBridge() = default;
  virtual bool start(const WsConfig& cfg, std::string* err) = 0;
  virtual void stop() = 0;
  // Thread safe, non-blocking: queue a packet for dissection (in submission order = frame order).
  virtual void submit(const Packet& p) = 0;
  // Restart tshark with a clean state (e.g. on capture reset).
  virtual void reset() = 0;
  virtual bool running() const = 0;
  virtual void fill_stats(EngineStats& st) const = 0;
  virtual std::string version() const = 0;   // "TShark (Wireshark) 4.6.4"
};
// Results are delivered through cb from the bridge's reader thread.
std::unique_ptr<WiresharkBridge> make_wireshark_bridge(WiresharkBridge::ResultCb cb);

}  // namespace rta
