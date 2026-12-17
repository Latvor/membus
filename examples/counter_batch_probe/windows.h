// Wrap the Windows system call, preserving its result and last-error channel.
#pragma once

#include "membus_counter_native.h"

inline BOOL membus_counter_flush(HANDLE file, const std::string& filename) {
  if (filename.size() < 4 || filename.compare(filename.size() - 4, 4, ".log") != 0) {
    return ::FlushFileBuffers(file);
  }
  using namespace membus_counter_probe;
  const uint64_t start = membus_counter_trace_now();
  const BOOL ok = ::FlushFileBuffers(file);
  const DWORD error = ::GetLastError();
  const uint64_t end = membus_counter_trace_now();
  const uint32_t kind = group ? 2 : origin == 2 ? 3 : origin == 3 ? 4 : 5;
  const uint64_t id = group ? group : origin == 3 ? owner : 0;
  membus_counter_trace_record(kind, id, start, end, ok != FALSE);
  ::SetLastError(error);
  return ok;
}
