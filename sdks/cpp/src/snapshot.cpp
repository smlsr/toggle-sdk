// SPDX-License-Identifier: MIT
#include "internal.hpp"
#include "toggle/auth.hpp"

namespace toggle::detail {

std::vector<FlagChangeEvent> DiffSnapshots(const FlagSnapshot& previous,
                                           const FlagSnapshot& current,
                                           uint64_t identity_generation) {
  std::vector<FlagChangeEvent> events;

  // Added or modified flags.
  for (const auto& [key, cur_entry] : current.flags) {
    auto it = previous.flags.find(key);
    if (it == previous.flags.end()) {
      FlagChangeEvent ev;
      ev.key = key;
      ev.existed_before = false;
      ev.exists_now = true;
      ev.new_value = cur_entry.value;
      ev.new_variant = cur_entry.variant;
      ev.reason = cur_entry.reason;
      ev.identity_generation = identity_generation;
      events.push_back(std::move(ev));
    } else if (it->second.value != cur_entry.value || it->second.variant != cur_entry.variant) {
      FlagChangeEvent ev;
      ev.key = key;
      ev.existed_before = true;
      ev.exists_now = true;
      ev.old_value = it->second.value;
      ev.new_value = cur_entry.value;
      ev.old_variant = it->second.variant;
      ev.new_variant = cur_entry.variant;
      ev.reason = cur_entry.reason;
      ev.identity_generation = identity_generation;
      events.push_back(std::move(ev));
    }
  }

  // Removed flags (e.g. client_authenticated flags dropped immediately on ClearIdentity()).
  for (const auto& [key, prev_entry] : previous.flags) {
    if (current.flags.find(key) == current.flags.end()) {
      FlagChangeEvent ev;
      ev.key = key;
      ev.existed_before = true;
      ev.exists_now = false;
      ev.old_value = prev_entry.value;
      ev.old_variant = prev_entry.variant;
      ev.reason = "IDENTITY_CLEARED";
      ev.identity_generation = identity_generation;
      events.push_back(std::move(ev));
    }
  }

  return events;
}

void ScrubSnapshot(FlagSnapshot& snapshot) noexcept {
  for (auto& [key, entry] : snapshot.flags) {
    if (auto* s = std::get_if<std::string>(&entry.value.data)) {
      if (!s->empty()) {
        SecureZeroBytes(s->data(), s->size());
      }
    }
    if (!entry.variant.empty()) {
      SecureZeroBytes(entry.variant.data(), entry.variant.size());
    }
    for (auto& [mk, mv] : entry.metadata) {
      if (!mv.empty()) {
        SecureZeroBytes(mv.data(), mv.size());
      }
    }
  }
  snapshot.flags.clear();
  if (!snapshot.etag.empty()) {
    SecureZeroBytes(snapshot.etag.data(), snapshot.etag.size());
    snapshot.etag.clear();
  }
  snapshot.authenticated = false;
}

FlagSnapshot::~FlagSnapshot() { ScrubSnapshot(*this); }

}  // namespace toggle::detail
