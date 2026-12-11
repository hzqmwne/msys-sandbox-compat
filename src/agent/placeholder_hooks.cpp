#include "agent_runtime.h"
#include <intrin.h>
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
#include "legacy_perl_map_trace.h"
#endif

using namespace msys_sandbox_compat;

namespace {

constexpr uintptr_t window_begin = msys_heap_base;
constexpr uintptr_t window_end = msys_heap_base + msys_heap_extent;
constexpr uintptr_t allocation_mask = 0xffff;
constexpr NTSTATUS conflicting_addresses = static_cast<NTSTATUS>(0xc0000018);

class PlaceholderLock {
  public:
    explicit PlaceholderLock(DiagnosticPlaceholderState &state) : state_(state) {
        while (_InterlockedCompareExchange(&state_.lock, 1, 0))
            YieldProcessor();
    }
    ~PlaceholderLock() { _InterlockedExchange(&state_.lock, 0); }

  private:
    DiagnosticPlaceholderState &state_;
};

void remove_range(DiagnosticPlaceholderState &state, size_t index) {
    --state.count;
    for (; index < state.count; ++index)
        state.ranges[index] = state.ranges[index + 1];
}

NTSTATUS reserve_placeholder(AgentState &state, DiagnosticAddressRange range) {
    auto &local = state.local.diagnostic_placeholders;
    PVOID base = reinterpret_cast<void *>(range.begin);
    SIZE_T size = range.end - range.begin;
    const auto status = state.api.allocate_ex(current_process(), &base, &size,
                                               MEM_RESERVE | MEM_RESERVE_PLACEHOLDER,
                                               PAGE_NOACCESS, nullptr, 0);
    if (status < 0)
        return status;
    if (reinterpret_cast<uintptr_t>(base) != range.begin || size != range.end - range.begin) {
        size = 0;
        state.api.free(current_process(), &base, &size, MEM_RELEASE);
        return status_unsuccessful;
    }
    local.ranges[local.count++] = range;
    agent_log(state, "placeholder reserved pid", reinterpret_cast<ULONG_PTR>(NtReadCurrentTebPVOID(0x40)));
    agent_log(state, "placeholder reserved base", range.begin);
    agent_log(state, "placeholder reserved bytes", range.end - range.begin);
    return status;
}

void record_handoff(AgentState &state, LegacyPerlMapTrace *trace, const char *operation,
                    DiagnosticAddressRange owner, DiagnosticAddressRange cut, NTSTATUS status) {
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
    if (trace && trace->handoff_count++ < trace->handoff_capacity)
        trace->handoff[trace->handoff_count - 1] = {legacy_map_time(state.api), owner, cut, operation, status};
#else
    (void)state;
    (void)trace;
    (void)operation;
    (void)owner;
    (void)cut;
    (void)status;
#endif
}

bool split_placeholder(AgentState &state, size_t &index, DiagnosticAddressRange cut,
                       LegacyPerlMapTrace *trace, const char *operation) {
    auto &local = state.local.diagnostic_placeholders;
    const auto owner = local.ranges[index];
    const bool left = owner.begin != cut.begin;
    const bool right = owner.end != cut.end;
    const size_t extra = static_cast<size_t>(left) + static_cast<size_t>(right);
    if (!extra) {
        record_handoff(state, trace, "exact_range", owner, cut, status_success);
        return true;
    }
    if (local.count + extra > diagnostic_placeholder_capacity) {
        record_handoff(state, trace, "range_table_full", owner, cut, status_buffer_too_small);
        return false;
    }

    PVOID base = reinterpret_cast<void *>(cut.begin);
    SIZE_T size = cut.end - cut.begin;
    const auto status = state.api.free(current_process(), &base, &size, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER);
    record_handoff(state, trace, operation, owner, cut, status);
    if (status < 0)
        return false;
    for (size_t i = local.count; i > index + 1; --i)
        local.ranges[i + extra - 1] = local.ranges[i - 1];
    local.count += extra;
    if (left)
        local.ranges[index++] = {owner.begin, cut.begin};
    local.ranges[index] = cut;
    if (right)
        local.ranges[index + 1] = {cut.end, owner.end};
    return true;
}

bool isolate_placeholder(AgentState &state, size_t &index, DiagnosticAddressRange cut,
                         LegacyPerlMapTrace *trace = nullptr) {
    if (split_placeholder(state, index, cut, trace, "split"))
        return true;

    const auto owner = state.local.diagnostic_placeholders.ranges[index];
    if (cut.begin == owner.begin || cut.end == owner.end)
        return false;
    size_t prefix = index;
    if (!split_placeholder(state, prefix, {owner.begin, cut.begin}, trace, "split_prefix"))
        return false;
    ++index;
    return split_placeholder(state, index, cut, trace, "split_suffix");
}

size_t first_overlapping_range(const DiagnosticPlaceholderState &state, uintptr_t address) {
    size_t index = 0;
    while (index < state.count && state.ranges[index].end <= address)
        ++index;
    return index;
}

} // namespace

void reserve_diagnostic_placeholders(AgentState &state) {
    auto &local = state.local.diagnostic_placeholders;
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
    local.legacy_full_reservation_status = status_not_supported;
#endif
    if (!state.api.allocate_ex)
        return;
    const auto status = reserve_placeholder(state, {window_begin, window_end});
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
    local.legacy_full_reservation_status = status;
#endif
    if (status == conflicting_addresses) {
        // A parent or an earlier loader allocation may already own some of the window.
        for (auto cursor = window_begin; cursor < window_end && local.count < diagnostic_placeholder_capacity;) {
            MEMORY_BASIC_INFORMATION info{};
            if (state.api.query_memory(current_process(), reinterpret_cast<void *>(cursor), 0,
                                       &info, sizeof(info), nullptr) < 0)
                break;
            const auto region_base = reinterpret_cast<uintptr_t>(info.BaseAddress);
            if (info.RegionSize > UINTPTR_MAX - region_base)
                break;
            auto next = region_base + info.RegionSize;
            if (next <= cursor)
                break;
            if (next > window_end)
                next = window_end;
            const auto start = (cursor + allocation_mask) & ~allocation_mask;
            if (info.State == MEM_FREE && start < next)
                reserve_placeholder(state, {start, next});
            cursor = next;
        }
    }
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
    const auto target = first_overlapping_range(local, legacy_perl_base);
    if (target < local.count && local.ranges[target].begin < legacy_perl_base + legacy_perl_image_size)
        local.legacy_initial_owner = local.ranges[target];
#endif
    if (local.count)
        _InterlockedExchange(&local.active, 1);
    else
        agent_log(state, "placeholder reservation unavailable status", static_cast<ULONG>(status));
}

bool replace_diagnostic_placeholder(AgentState &state, DiagnosticAddressRange request, HANDLE process,
                                     PVOID *base, PSIZE_T size, ULONG type, ULONG protection,
                                     NTSTATUS &status) {
    auto &local = state.local.diagnostic_placeholders;
    PlaceholderLock lock(local);
    auto index = first_overlapping_range(local, request.begin);
    if (index == local.count ||
        local.ranges[index].begin > request.begin || local.ranges[index].end < request.end ||
        !isolate_placeholder(state, index, request))
        return false;

    status = state.api.allocate_ex(process, base, size, type | MEM_REPLACE_PLACEHOLDER,
                                   protection, nullptr, 0);
    if (status < 0)
        return false;
    remove_range(local, index);
    return true;
}

bool handoff_diagnostic_placeholders(AgentState &state, DiagnosticAddressRange request,
                                     PlaceholderHandoffStep step, LegacyPerlMapTrace *trace) {
    auto &local = state.local.diagnostic_placeholders;
    PlaceholderLock lock(local);
    bool released = false;
    for (auto cursor = request.begin; cursor < request.end;) {
        auto index = first_overlapping_range(local, cursor);
        if (index == local.count || local.ranges[index].begin >= request.end)
            break;
        const auto owner = local.ranges[index];
        const DiagnosticAddressRange cut{cursor > owner.begin ? cursor : owner.begin,
                                         request.end < owner.end ? request.end : owner.end};
        cursor = cut.end;
        if (step == PlaceholderHandoffStep::release_prepared) {
            // The table may have changed while we waited for the address lock.
            // Release only whole, still-owned placeholders inside the request.
            if (cut.begin != owner.begin || cut.end != owner.end)
                continue;
        } else if (!isolate_placeholder(state, index, cut, trace)) {
            continue;
        }
        if (step == PlaceholderHandoffStep::prepare) {
            released = true;
            continue;
        }
        PVOID base = reinterpret_cast<void *>(cut.begin);
        SIZE_T size = 0;
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
        if (step == PlaceholderHandoffStep::release_prepared) {
            // Both adjacent placeholders stay owned until this writer admits other table users.
            // A larger system-selected allocation cannot fit in this isolated hole.
            if (cut.begin == request.begin && cut.end == request.end &&
                index && local.ranges[index - 1].end == cut.begin &&
                index + 1 < local.count && local.ranges[index + 1].begin == cut.end)
                _InterlockedExchange(&local.address_gate.bounded_hole, 1);
            _InterlockedExchange(&local.address_gate.release_syscall, 1);
        }
#endif
        const auto status = state.api.free(current_process(), &base, &size, MEM_RELEASE);
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
        if (step == PlaceholderHandoffStep::release_prepared)
            _InterlockedExchange(&local.address_gate.release_syscall, 0);
#endif
        record_handoff(state, trace, "release", owner, cut, status);
        if (status >= 0) {
            remove_range(local, index);
            released = true;
        }
    }
    return released;
}
