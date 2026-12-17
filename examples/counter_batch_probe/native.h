// Instrument only the private Windows qualification build.
#pragma once

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>

extern "C" uint64_t membus_counter_trace_now();
extern "C" void membus_counter_trace_record(uint32_t kind, uint64_t a,
                                               uint64_t b, uint64_t c, uint64_t d);

namespace membus_counter_probe {

inline thread_local uint32_t origin = 0;  // Other, foreground, background, replay.
inline thread_local uint64_t owner = 0;
inline thread_local uint64_t group = 0;
inline std::atomic<uint64_t> next_group{1};
inline std::mutex writers_lock;
inline std::unordered_map<const void*, uint64_t> writers;

struct Writer {
  explicit Writer(const void* pointer) : pointer_(origin == 1 ? pointer : nullptr) {
    if (pointer_) {
      std::lock_guard<std::mutex> lock(writers_lock);
      writers.emplace(pointer_, owner);
    }
  }
  ~Writer() {
    if (pointer_) {
      std::lock_guard<std::mutex> lock(writers_lock);
      writers.erase(pointer_);
    }
  }
  Writer(const Writer&) = delete;
  Writer& operator=(const Writer&) = delete;
 private:
  const void* pointer_;
};

struct Group {
  template <class WriteGroup>
  Group(const WriteGroup& members, bool sync) {
    if (!sync) return;
    std::lock_guard<std::mutex> lock(writers_lock);
    for (auto* writer : members) {
      if (writers.count(writer)) {
        group = next_group.fetch_add(1, std::memory_order_relaxed);
        break;
      }
    }
    if (!group) return;
    for (auto* writer : members) {
      if (writer->CallbackFailed()) continue;
      const auto found = writers.find(writer);
      const auto version = found == writers.end() ? 0 : found->second;
      membus_counter_trace_record(1, group, version, 0, 0);
    }
  }
  ~Group() { group = 0; }
};

}  // namespace membus_counter_probe
