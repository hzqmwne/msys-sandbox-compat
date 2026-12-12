#include "agent_runtime.h"
#include <intrin.h>

using namespace msys_sandbox_compat;

namespace msys_sandbox_compat {
struct LoaderHeapNode {
    LoaderHeapNode *left;
    LoaderHeapNode *right;
};
} // namespace msys_sandbox_compat

namespace {

constexpr uintptr_t window_begin = msys_heap_base;
constexpr uintptr_t window_end = msys_heap_base + msys_heap_extent;
constexpr uintptr_t allocation_mask = 0xffff;
constexpr uintptr_t page_bytes = 0x1000;
constexpr uintptr_t page_mask = page_bytes - 1;
constexpr unsigned tree_depth = 24;
constexpr unsigned boundary_nodes = 2 * tree_depth;
constexpr ULONG memory_region_information_ex = 7;
constexpr ULONG placeholder_reservation = 0x100;
constexpr size_t teb_process_id = 0x40;
static_assert(window_end == (page_bytes << tree_depth));

struct Range {
    uintptr_t begin;
    uintptr_t end;
};

LoaderHeapNode *owned() { return reinterpret_cast<LoaderHeapNode *>(1); }
bool mixed(const LoaderHeapNode *node) { return node && node != owned(); }

class OwnershipLock {
  public:
    explicit OwnershipLock(LoaderHeap &heap) : heap_(heap) {
        while (_InterlockedCompareExchange(&heap_.lock, 1, 0))
            YieldProcessor();
    }
    ~OwnershipLock() { _InterlockedExchange(&heap_.lock, 0); }

  private:
    LoaderHeap &heap_;
};

bool prepare_nodes(AgentState &state) {
    auto &heap = state.local.loader_heap;
    if (heap.available >= boundary_nodes)
        return true;

    // A contiguous update needs new nodes only along its two boundaries.
    MEM_ADDRESS_REQUIREMENTS bounds{};
    bounds.LowestStartingAddress = reinterpret_cast<PVOID>(window_end);
    MEM_EXTENDED_PARAMETER parameter{};
    parameter.Type = MemExtendedParameterAddressRequirements;
    parameter.Pointer = &bounds;
    PVOID base = nullptr;
    SIZE_T size = page_bytes;
    if (state.api.allocate_ex(current_process(), &base, &size, MEM_RESERVE | MEM_COMMIT,
                              PAGE_READWRITE, &parameter, 1) < 0)
        return false;

    auto nodes = static_cast<LoaderHeapNode *>(base);
    for (size_t index = 0; index < page_bytes / sizeof(*nodes); ++index) {
        nodes[index].left = heap.free_nodes;
        heap.free_nodes = &nodes[index];
    }
    heap.available += page_bytes / sizeof(*nodes);
    return true;
}

void recycle_node(LoaderHeap &heap, LoaderHeapNode *node) {
    node->left = heap.free_nodes;
    heap.free_nodes = node;
    ++heap.available;
}

void recycle_tree(LoaderHeap &heap, LoaderHeapNode *node) {
    if (!mixed(node))
        return;
    recycle_tree(heap, node->left);
    recycle_tree(heap, node->right);
    recycle_node(heap, node);
}

LoaderHeapNode *set_ownership(LoaderHeap &heap, LoaderHeapNode *node, Range region,
                              Range change, LoaderHeapNode *value) {
    if (node == value || change.begin >= region.end || change.end <= region.begin)
        return node;
    if (change.begin <= region.begin && change.end >= region.end) {
        recycle_tree(heap, node);
        return value;
    }
    if (!mixed(node)) {
        auto children = heap.free_nodes;
        heap.free_nodes = children->left;
        --heap.available;
        *children = {node, node};
        node = children;
    }
    const auto middle = (region.begin + region.end) / 2;
    node->left = set_ownership(heap, node->left, {region.begin, middle}, change, value);
    node->right = set_ownership(heap, node->right, {middle, region.end}, change, value);
    if (node->left != node->right)
        return node;
    const auto uniform = node->left;
    recycle_node(heap, node);
    return uniform;
}

bool owns_range(LoaderHeapNode *node, Range region, Range request) {
    if (request.begin >= region.end || request.end <= region.begin || node == owned())
        return true;
    if (!node || (request.begin <= region.begin && request.end >= region.end))
        return false;
    const auto middle = (region.begin + region.end) / 2;
    return owns_range(node->left, {region.begin, middle}, request) &&
           owns_range(node->right, {middle, region.end}, request);
}

uintptr_t next_owned(LoaderHeapNode *node, Range region, uintptr_t address) {
    if (!node || address >= region.end)
        return window_end;
    if (node == owned())
        return address > region.begin ? address : region.begin;
    const auto middle = (region.begin + region.end) / 2;
    const auto left = next_owned(node->left, {region.begin, middle}, address);
    return left != window_end ? left : next_owned(node->right, {middle, region.end}, address);
}

Range query_placeholder(const AgentState &state, uintptr_t address) {
    struct RegionInformation {
        uintptr_t base;
        ULONG protection;
        ULONG type;
        SIZE_T size;
        SIZE_T commit;
        ULONG_PTR extended[2];
    } info{};
    if (state.api.query_memory(current_process(), reinterpret_cast<void *>(address),
                               memory_region_information_ex, &info, sizeof(info), nullptr) < 0 ||
        !(info.type & placeholder_reservation) || info.base < window_begin || info.base > address ||
        info.size > window_end - info.base || info.size <= address - info.base)
        return {};
    return {info.base, info.base + info.size};
}

bool split_at(AgentState &state, HANDLE process, Range range) {
    PVOID base = reinterpret_cast<void *>(range.begin);
    SIZE_T size = range.end - range.begin;
    return state.api.free(process, &base, &size, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) >= 0;
}

bool isolate_placeholder(AgentState &state, HANDLE process, Range owner, Range cut) {
    if ((owner.begin == cut.begin && owner.end == cut.end) || split_at(state, process, cut))
        return true;
    // If an interior split is unavailable, cut at the two boundaries.
    return cut.begin != owner.begin && cut.end != owner.end &&
           split_at(state, process, {owner.begin, cut.begin}) &&
           split_at(state, process, cut);
}

Range request_range(uintptr_t base, SIZE_T size) {
    if (!base || (base & allocation_mask) || !size || base >= window_end ||
        size > UINTPTR_MAX - base - page_mask)
        return {};
    const auto end = (base + size + page_mask) & ~page_mask;
    return end > window_begin ? Range{base, end} : Range{};
}

bool loader_heap_self(const AgentState &state, HANDLE process) {
    if (process == current_process())
        return true;
    PROCESS_BASIC_INFORMATION target{};
    return state.api.query_process(process, ProcessBasicInformation, &target, sizeof(target), nullptr) >= 0 &&
           target.UniqueProcessId == state.local.loader_heap.pid;
}

NTSTATUS reserve_placeholder(AgentState &state, Range range) {
    auto &heap = state.local.loader_heap;
    if (!prepare_nodes(state))
        return status_unsuccessful;
    PVOID base = reinterpret_cast<void *>(range.begin);
    SIZE_T size = range.end - range.begin;
    const auto status = state.api.allocate_ex(current_process(), &base, &size,
                                               MEM_RESERVE | MEM_RESERVE_PLACEHOLDER,
                                               PAGE_NOACCESS, nullptr, 0);
    if (status < 0)
        return status;

    // Verify region query support once, on the first reservation we created.
    const auto region = heap.root ? range : query_placeholder(state, range.begin);
    if (reinterpret_cast<uintptr_t>(base) != range.begin || size != range.end - range.begin ||
        region.begin != range.begin || region.end != range.end) {
        size = 0;
        state.api.free(current_process(), &base, &size, MEM_RELEASE);
        return status_not_supported;
    }
    heap.root = set_ownership(heap, heap.root, {0, window_end}, range, owned());
    return status;
}

void release_owned(AgentState &state, HANDLE process, Range request) {
    auto &heap = state.local.loader_heap;
    auto cursor = request.begin;
    while ((cursor = next_owned(heap.root, {0, window_end}, cursor)) < request.end) {
        const auto owner = query_placeholder(state, cursor);
        if (!owner.begin || !owns_range(heap.root, {0, window_end}, owner) || !prepare_nodes(state))
            return;
        const Range cut{cursor, request.end < owner.end ? request.end : owner.end};
        cursor = cut.end;
        if (!isolate_placeholder(state, process, owner, cut))
            return;
        PVOID base = reinterpret_cast<void *>(cut.begin);
        SIZE_T size = 0;
        if (state.api.free(process, &base, &size, MEM_RELEASE) < 0)
            return;
        heap.root = set_ownership(heap, heap.root, {0, window_end}, cut, nullptr);
    }
}

enum class Replacement { not_attempted, succeeded, rejected };
struct AllocationHandoff {
    Replacement result;
    NTSTATUS status;
};

AllocationHandoff handoff_allocation(AgentState &state, HANDLE process, PVOID *base, PSIZE_T size,
                                     ULONG type, ULONG protection, bool can_replace) {
    constexpr AllocationHandoff original{Replacement::not_attempted, status_success};
    auto &heap = state.local.loader_heap;
    if (!heap.active || !(type & MEM_RESERVE) || (type & ~(MEM_RESERVE | MEM_COMMIT)) ||
        !base || !size || base == reinterpret_cast<PVOID *>(size))
        return original;
    const auto &api = state.api;
    uintptr_t address = 0;
    SIZE_T extent = 0;
    if (api.read(current_process(), base, &address, sizeof(address), nullptr) < 0 ||
        !address || address >= window_end ||
        api.read(current_process(), size, &extent, sizeof(extent), nullptr) < 0)
        return original;
    const auto range = request_range(address, extent);
    if (!range.begin || !loader_heap_self(state, process))
        return original;

    OwnershipLock lock(heap);
    const auto at = next_owned(heap.root, {0, window_end}, range.begin);
    if (at >= range.end)
        return original;
    if (can_replace && at == range.begin && range.end - range.begin == extent) {
        const auto owner = query_placeholder(state, at);
        if (!owner.begin || !owns_range(heap.root, {0, window_end}, owner))
            return original;
        if (range.end <= owner.end) {
            if (!prepare_nodes(state) || !isolate_placeholder(state, process, owner, range))
                return original;
            const auto status = api.allocate_ex(process, base, size, type | MEM_REPLACE_PLACEHOLDER,
                                                protection, nullptr, 0);
            if (status < 0)
                return {Replacement::rejected, status};
            heap.root = set_ownership(heap, heap.root, {0, window_end}, range, nullptr);
            return {Replacement::succeeded, status};
        }
    }
    // A replacement must match one placeholder exactly. Requests that cannot
    // use that API keep the original arguments and use the fixed-address handoff.
    release_owned(state, process, range);
    return original;
}
} // namespace

bool reserve_loader_heap(AgentState &state) {
    auto &heap = state.local.loader_heap;
    auto status = reserve_placeholder(state, {window_begin, window_end});
    if (status == status_conflicting_addresses) {
        for (auto cursor = window_begin; cursor < window_end;) {
            MEMORY_BASIC_INFORMATION info{};
            if (state.api.query_memory(current_process(), reinterpret_cast<void *>(cursor), 0,
                                       &info, sizeof(info), nullptr) < 0)
                break;
            const auto base = reinterpret_cast<uintptr_t>(info.BaseAddress);
            if (info.RegionSize > UINTPTR_MAX - base || base + info.RegionSize <= cursor)
                break;
            const auto end = base + info.RegionSize < window_end ? base + info.RegionSize : window_end;
            const auto start = (cursor + allocation_mask) & ~allocation_mask;
            if (info.State == MEM_FREE && start < end) {
                status = reserve_placeholder(state, {start, end});
                if (status == status_not_supported || status == status_unsuccessful)
                    break;
            }
            cursor = end;
        }
    }
    heap.active = heap.root != nullptr;
    if (heap.active)
        heap.pid = reinterpret_cast<ULONG_PTR>(NtReadCurrentTebPVOID(teb_process_id));
    else
        agent_log(state, "loader heap reservation unavailable", static_cast<ULONG>(status));
    return heap.active;
}

void handoff_loader_view(AgentState &state, HANDLE process, uintptr_t address, SIZE_T extent) {
    const auto range = request_range(address, extent);
    if (!range.begin || !loader_heap_self(state, process))
        return;
    OwnershipLock lock(state.local.loader_heap);
    release_owned(state, process, range);
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_allocate(
    HANDLE process, PVOID *base, ULONG_PTR zero, PSIZE_T size, ULONG type, ULONG protection) {
    auto &state = g_agent_state;
    register_unwind();
    const auto handoff = handoff_allocation(state, process, base, size, type, protection, zero == 0);
    if (handoff.result != Replacement::not_attempted)
        return handoff.status;
    return state.api.allocate(process, base, zero, size, type, protection);
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_allocate_ex(
    HANDLE process, PVOID *base, PSIZE_T size, ULONG type, ULONG protection,
    PMEM_EXTENDED_PARAMETER parameters, ULONG count) {
    auto &state = g_agent_state;
    register_unwind();
    const auto handoff = handoff_allocation(state, process, base, size, type, protection, count == 0);
    if (handoff.result != Replacement::not_attempted)
        return handoff.status;
    return state.api.allocate_ex(process, base, size, type, protection, parameters, count);
}
