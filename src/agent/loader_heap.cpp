#include "agent_runtime.h"
#include <intrin.h>

using namespace msys_sandbox_compat;

namespace {

constexpr uintptr_t window_begin = msys_heap_base;
constexpr uintptr_t window_end = msys_heap_base + msys_heap_extent;
constexpr uintptr_t allocation_mask = 0xffff;
constexpr uintptr_t page_mask = 0xfff;

class PlaceholderTableLock {
  public:
    explicit PlaceholderTableLock(LoaderHeap &state) : state_(state) {
        while (_InterlockedCompareExchange(&state_.lock, 1, 0))
            YieldProcessor();
    }
    ~PlaceholderTableLock() { _InterlockedExchange(&state_.lock, 0); }

  private:
    LoaderHeap &state_;
};

void remove_range(LoaderHeap &state, size_t index) {
    --state.count;
    for (; index < state.count; ++index)
        state.ranges[index] = state.ranges[index + 1];
}

NTSTATUS reserve_placeholder(AgentState &state, LoaderHeapRange range) {
    auto &local = state.local.loader_heap;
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

    return status;
}

bool split_placeholder(AgentState &state, size_t &index, LoaderHeapRange cut) {
    auto &local = state.local.loader_heap;
    const auto owner = local.ranges[index];
    const bool left = owner.begin != cut.begin;
    const bool right = owner.end != cut.end;
    const size_t extra = static_cast<size_t>(left) + static_cast<size_t>(right);
    if (!extra)
        return true;
    if (local.count + extra > LoaderHeap::capacity)
        return false;

    PVOID base = reinterpret_cast<void *>(cut.begin);
    SIZE_T size = cut.end - cut.begin;
    const auto status = state.api.free(current_process(), &base, &size, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER);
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

bool isolate_placeholder(AgentState &state, size_t &index, LoaderHeapRange cut) {
    if (split_placeholder(state, index, cut))
        return true;

    const auto owner = state.local.loader_heap.ranges[index];
    if (cut.begin == owner.begin || cut.end == owner.end)
        return false;
    size_t prefix = index;
    if (!split_placeholder(state, prefix, {owner.begin, cut.begin}))
        return false;
    ++index;
    return split_placeholder(state, index, cut);
}

size_t first_overlapping_range(const LoaderHeap &state, uintptr_t address) {
    size_t index = 0;
    while (index < state.count && state.ranges[index].end <= address)
        ++index;
    return index;
}

LoaderHeapRange request_range(uintptr_t base, SIZE_T size) {
    if (!base || (base & allocation_mask) || !size || base >= window_end ||
        size > UINTPTR_MAX - base - page_mask)
        return {};
    const auto end = (base + size + page_mask) & ~page_mask;
    return end > window_begin ? LoaderHeapRange{base, end} : LoaderHeapRange{};
}
} // namespace

bool reserve_loader_heap(AgentState &state) {
    auto &local = state.local.loader_heap;
    const auto status = reserve_placeholder(state, {window_begin, window_end});
    if (status == status_conflicting_addresses) {
        // A parent or an earlier loader allocation may already own some of the window.
        for (auto cursor = window_begin; cursor < window_end && local.count < LoaderHeap::capacity;) {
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
    local.active = local.count != 0;
    if (!local.active)
        agent_log(state, "loader heap reservation unavailable", static_cast<ULONG>(status));
    return local.active;
}

namespace {
bool replace_placeholder(AgentState &state, LoaderHeapRange request, HANDLE process,
                         PVOID *base, PSIZE_T size, ULONG type, ULONG protection, NTSTATUS &status) {
    auto &local = state.local.loader_heap;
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

void release_owned(AgentState &state, LoaderHeapRange request) {
    auto &local = state.local.loader_heap;
    for (auto cursor = request.begin; cursor < request.end;) {
        auto index = first_overlapping_range(local, cursor);
        if (index == local.count || local.ranges[index].begin >= request.end)
            break;
        const auto owner = local.ranges[index];
        const LoaderHeapRange cut{cursor > owner.begin ? cursor : owner.begin,
                                         request.end < owner.end ? request.end : owner.end};
        cursor = cut.end;
        if (!isolate_placeholder(state, index, cut))
            continue;
        PVOID base = reinterpret_cast<void *>(cut.begin);
        SIZE_T size = 0;
        if (state.api.free(current_process(), &base, &size, MEM_RELEASE) >= 0)
            remove_range(local, index);
    }
}

bool handoff_allocation(AgentState &state, HANDLE process, PVOID *base, PSIZE_T size, ULONG type,
                        ULONG protection, bool can_replace, NTSTATUS &status) {
    auto &heap = state.local.loader_heap;
    if (!heap.active || !(type & MEM_RESERVE) || (type & ~(MEM_RESERVE | MEM_COMMIT)) ||
        !base || !size || base == reinterpret_cast<PVOID *>(size))
        return false;
    const auto &api = state.api;
    uintptr_t address = 0;
    SIZE_T extent = 0;
    if (api.read(current_process(), base, &address, sizeof(address), nullptr) < 0 ||
        !address || address >= window_end ||
        api.read(current_process(), size, &extent, sizeof(extent), nullptr) < 0)
        return false;
    const auto range = request_range(address, extent);
    if (!range.begin || !loader_heap_self(api, process))
        return false;

    PlaceholderTableLock lock(heap);
    if (can_replace && range.end - range.begin == extent &&
        replace_placeholder(state, range, process, base, size, type, protection, status))
        return true;
    release_owned(state, range);
    return false;
}
} // namespace

bool loader_heap_self(const NativeApi &api, HANDLE process) {
    if (process == current_process())
        return true;
    PROCESS_BASIC_INFORMATION target{}, self{};
    return api.query_process(process, ProcessBasicInformation, &target, sizeof(target), nullptr) >= 0 &&
           api.query_process(current_process(), ProcessBasicInformation, &self, sizeof(self), nullptr) >= 0 &&
           target.UniqueProcessId == self.UniqueProcessId;
}

void handoff_loader_view(AgentState &state, uintptr_t address, SIZE_T extent) {
    const auto range = request_range(address, extent);
    if (!range.begin)
        return;
    PlaceholderTableLock lock(state.local.loader_heap);
    release_owned(state, range);
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_allocate(
    HANDLE process, PVOID *base, ULONG_PTR zero, PSIZE_T size, ULONG type, ULONG protection) {
    auto &state = g_agent_state;
    register_unwind();
    NTSTATUS status = status_unsuccessful;
    if (handoff_allocation(state, process, base, size, type, protection, zero == 0, status))
        return status;
    return state.api.allocate(process, base, zero, size, type, protection);
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_allocate_ex(
    HANDLE process, PVOID *base, PSIZE_T size, ULONG type, ULONG protection,
    PMEM_EXTENDED_PARAMETER parameters, ULONG count) {
    auto &state = g_agent_state;
    register_unwind();
    NTSTATUS status = status_unsuccessful;
    if (handoff_allocation(state, process, base, size, type, protection, count == 0, status))
        return status;
    return state.api.allocate_ex(process, base, size, type, protection, parameters, count);
}
