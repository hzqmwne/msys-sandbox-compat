#include "agent_runtime.h"
#include <intrin.h>

using namespace msys_sandbox_compat;

namespace msys_sandbox_compat {
struct LoaderHeapNode {
    uintptr_t begin;
    uintptr_t end;
    LoaderHeapNode *left;
    LoaderHeapNode *right;
};
} // namespace msys_sandbox_compat

namespace {

constexpr uintptr_t window_begin = msys_heap_base;
constexpr uintptr_t window_end = msys_heap_base + msys_heap_extent;
constexpr uintptr_t allocation_mask = 0xffff;
constexpr uintptr_t page_bytes = 0x1000;
constexpr size_t teb_process_id = 0x40;
constexpr ULONG memory_region_information_ex = 7;
constexpr ULONG placeholder_reservation = 0x100;

struct Range {
    uintptr_t begin;
    uintptr_t end;
};

// Only callers changing the owned placeholder tree take this lock.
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

bool prepare_nodes(AgentState &state, size_t needed) {
    auto &heap = state.local.loader_heap;
    if (heap.available >= needed)
        return true;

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

LoaderHeapNode *make_node(LoaderHeap &heap, Range range) {
    auto node = heap.free_nodes;
    heap.free_nodes = node->left;
    --heap.available;
    *node = {range.begin, range.end, nullptr, nullptr};
    return node;
}

void recycle_node(LoaderHeap &heap, LoaderHeapNode *node) {
    node->left = heap.free_nodes;
    heap.free_nodes = node;
    ++heap.available;
}

// Mix the page number so sequential and regularly spaced cuts balance alike.
uint32_t priority(const LoaderHeapNode *node) {
    auto value = static_cast<uint32_t>(node->begin / page_bytes);
    value = (value ^ (value >> 16)) * 0x7feb352du;
    value = (value ^ (value >> 15)) * 0x846ca68bu;
    return value ^ (value >> 16);
}

LoaderHeapNode *insert(LoaderHeapNode *root, LoaderHeapNode *node) {
    if (!root)
        return node;
    if (node->begin < root->begin) {
        root->left = insert(root->left, node);
        auto child = root->left;
        if (priority(child) > priority(root)) {
            root->left = child->right;
            child->right = root;
            return child;
        }
    } else {
        root->right = insert(root->right, node);
        auto child = root->right;
        if (priority(child) > priority(root)) {
            root->right = child->left;
            child->left = root;
            return child;
        }
    }
    return root;
}

LoaderHeapNode *join(LoaderHeapNode *left, LoaderHeapNode *right) {
    if (!left || !right)
        return left ? left : right;
    if (priority(left) > priority(right)) {
        left->right = join(left->right, right);
        return left;
    }
    right->left = join(left, right->left);
    return right;
}

LoaderHeapNode *remove(LoaderHeapNode *root, uintptr_t begin) {
    if (begin == root->begin)
        return join(root->left, root->right);
    if (begin < root->begin)
        root->left = remove(root->left, begin);
    else
        root->right = remove(root->right, begin);
    return root;
}

LoaderHeapNode *first_owned(LoaderHeapNode *root, uintptr_t address) {
    LoaderHeapNode *found = nullptr;
    while (root) {
        if (root->end <= address) {
            root = root->right;
        } else {
            found = root;
            root = root->left;
        }
    }
    return found;
}

bool is_placeholder(const AgentState &state, Range range) {
    struct RegionInformation {
        uintptr_t base;
        ULONG protection;
        ULONG type;
        SIZE_T size;
        SIZE_T commit;
        ULONG_PTR extended[2];
    } info{};
    return state.api.query_memory(current_process(), reinterpret_cast<void *>(range.begin),
                                  memory_region_information_ex, &info, sizeof(info), nullptr) >= 0 &&
           (info.type & placeholder_reservation) && info.base == range.begin &&
           info.size == range.end - range.begin;
}

bool split(AgentState &state, HANDLE process, LoaderHeapNode *owner, Range cut) {
    auto &heap = state.local.loader_heap;
    if (owner->begin == cut.begin && owner->end == cut.end)
        return true;
    if (!prepare_nodes(state, 2))
        return false;

    PVOID base = reinterpret_cast<void *>(cut.begin);
    SIZE_T size = cut.end - cut.begin;
    if (state.api.free(process, &base, &size, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) < 0)
        return false;

    const Range before{owner->begin, owner->end};
    heap.root = remove(heap.root, before.begin);
    *owner = {cut.begin, cut.end, nullptr, nullptr};
    heap.root = insert(heap.root, owner);
    if (before.begin < cut.begin)
        heap.root = insert(heap.root, make_node(heap, {before.begin, cut.begin}));
    if (cut.end < before.end)
        heap.root = insert(heap.root, make_node(heap, {cut.end, before.end}));
    return true;
}

LoaderHeapNode *isolate(AgentState &state, HANDLE process, LoaderHeapNode *owner, Range cut) {
    if (split(state, process, owner, cut))
        return owner;
    if (cut.begin == owner->begin || cut.end == owner->end ||
        !split(state, process, owner, {owner->begin, cut.begin}))
        return nullptr;
    // The first split is already reflected in the tree even if the second fails.
    owner = first_owned(state.local.loader_heap.root, cut.begin);
    return split(state, process, owner, cut) ? owner : nullptr;
}

Range request_range(uintptr_t base, SIZE_T size) {
    if (!base || (base & allocation_mask) || !size || base >= window_end ||
        size > UINTPTR_MAX - base - (page_bytes - 1))
        return {};
    const auto end = (base + size + page_bytes - 1) & ~(page_bytes - 1);
    return end > window_begin ? Range{base, end} : Range{};
}

bool loader_heap_self(const AgentState &state, HANDLE process) {
    if (process == current_process())
        return true;
    PROCESS_BASIC_INFORMATION target{};
    return state.api.query_process(process, ProcessBasicInformation, &target, sizeof(target), nullptr) >= 0 &&
           target.UniqueProcessId == state.local.loader_heap.pid;
}

NTSTATUS reserve_placeholder(AgentState &state, HANDLE process, Range range) {
    PVOID base = reinterpret_cast<void *>(range.begin);
    SIZE_T size = range.end - range.begin;
    return state.api.allocate_ex(process, &base, &size, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER,
                                 PAGE_NOACCESS, nullptr, 0);
}

NTSTATUS reserve_owned(AgentState &state, Range range) {
    if (!prepare_nodes(state, 1))
        return status_unsuccessful;
    const auto status = reserve_placeholder(state, current_process(), range);
    if (status >= 0) {
        auto &heap = state.local.loader_heap;
        if (!heap.root && !is_placeholder(state, range)) {
            PVOID base = reinterpret_cast<void *>(range.begin);
            SIZE_T size = 0;
            state.api.free(current_process(), &base, &size, MEM_RELEASE);
            return status_not_supported;
        }
        heap.root = insert(heap.root, make_node(heap, range));
    }
    return status;
}

void release_owned(AgentState &state, HANDLE process, Range request,
                   LoaderHeapNode *owner, bool checked = false) {
    auto &heap = state.local.loader_heap;
    auto cursor = request.begin;
    while (owner && owner->begin < request.end) {
        if (!checked && !is_placeholder(state, {owner->begin, owner->end}))
            return;
        checked = false;
        const Range cut{owner->begin > cursor ? owner->begin : cursor,
                        request.end < owner->end ? request.end : owner->end};
        owner = isolate(state, process, owner, cut);
        if (!owner)
            return;
        PVOID base = reinterpret_cast<void *>(cut.begin);
        SIZE_T size = 0;
        if (state.api.free(process, &base, &size, MEM_RELEASE) < 0)
            return;
        heap.root = remove(heap.root, cut.begin);
        recycle_node(heap, owner);
        cursor = cut.end;
        owner = first_owned(heap.root, cursor);
    }
}

enum class Replacement { not_attempted, succeeded, rejected };
struct AllocationHandoff {
    Replacement result;
    NTSTATUS status;
};

AllocationHandoff handoff_allocation(AgentState &state, HANDLE process, PVOID *base, PSIZE_T size,
                                     ULONG type, ULONG protection, ULONG_PTR zero,
                                     PMEM_EXTENDED_PARAMETER parameters, ULONG count) {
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
    if (!range.begin || !within_zero_bits(address, range.end - address, zero) ||
        !loader_heap_self(state, process) || !compatible_address_parameters(api, parameters, count))
        return original;

    OwnershipLock lock(heap);
    auto owner = first_owned(heap.root, range.begin);
    if (!owner || owner->begin >= range.end || !is_placeholder(state, {owner->begin, owner->end}))
        return original;
    if (owner->begin <= range.begin && range.end <= owner->end && range.end - range.begin == extent) {
        owner = isolate(state, process, owner, range);
        if (!owner)
            return original;
        const auto status = api.allocate_ex(process, base, size, type | MEM_REPLACE_PLACEHOLDER,
                                            protection, parameters, count);
        if (status < 0)
            return {Replacement::rejected, status};
        heap.root = remove(heap.root, owner->begin);
        recycle_node(heap, owner);
        return {Replacement::succeeded, status};
    }
    release_owned(state, process, range, owner, true);
    return original;
}
} // namespace

bool reserve_loader_heap(AgentState &state) {
    auto &heap = state.local.loader_heap;
    auto status = reserve_owned(state, {window_begin, window_end});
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
                status = reserve_owned(state, {start, end});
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
    auto &heap = state.local.loader_heap;
    OwnershipLock lock(heap);
    release_owned(state, process, range, first_owned(heap.root, range.begin));
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_allocate(
    HANDLE process, PVOID *base, ULONG_PTR zero, PSIZE_T size, ULONG type, ULONG protection) {
    auto &state = g_agent_state;
    register_unwind();
    const auto handoff = handoff_allocation(state, process, base, size, type, protection, zero, nullptr, 0);
    if (handoff.result != Replacement::not_attempted)
        return handoff.status;
    return state.api.allocate(process, base, zero, size, type, protection);
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_allocate_ex(
    HANDLE process, PVOID *base, PSIZE_T size, ULONG type, ULONG protection,
    PMEM_EXTENDED_PARAMETER parameters, ULONG count) {
    auto &state = g_agent_state;
    register_unwind();
    const auto handoff = handoff_allocation(state, process, base, size, type, protection, 0, parameters, count);
    if (handoff.result != Replacement::not_attempted)
        return handoff.status;
    return state.api.allocate_ex(process, base, size, type, protection, parameters, count);
}
