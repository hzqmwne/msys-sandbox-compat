#include "msys_sandbox_compat/agent.h"
#include "msys_sandbox_compat/object_security.h"
#include "msys_sandbox_compat/pe_view.h"

namespace msys_sandbox_compat {
namespace {
constexpr ULONG_PTR process_memory_reserve = 0x20007;

struct CreateAttribute {
    ULONG_PTR type;
    SIZE_T size;
    const void *value;
    SIZE_T *return_size;
};

void *reserve_heap(const NativeApi &api, NativeBuffer &storage, void *attributes) {
    struct ReserveRange { void *base; SIZE_T size; };
    constexpr size_t tail = sizeof(CreateAttribute) + sizeof(ReserveRange);
    SIZE_T bytes = sizeof(SIZE_T);
    if (attributes &&
        (api.read(current_process(), attributes, &bytes, sizeof(bytes), nullptr) < 0 ||
         bytes < sizeof(bytes) || (bytes - sizeof(bytes)) % sizeof(CreateAttribute) ||
         bytes > SIZE_MAX - tail))
        return attributes;
    if (!storage.allocate(bytes + tail))
        return attributes;
    auto total = storage.as<SIZE_T>();
    if (attributes &&
        (api.read(current_process(), attributes, total, bytes, nullptr) < 0 || *total != bytes))
        return attributes;
    const auto count = (bytes - sizeof(bytes)) / sizeof(CreateAttribute);
    auto entries = reinterpret_cast<CreateAttribute *>(total + 1);
    for (size_t index = 0; index < count; ++index)
        if (entries[index].type == process_memory_reserve)
            return attributes;
    auto range = reinterpret_cast<ReserveRange *>(entries + count + 1);
    *range = {reinterpret_cast<void *>(creation_window_base), msys_window_end - creation_window_base};
    entries[count] = {process_memory_reserve, sizeof(*range), range, nullptr};
    *total = bytes + sizeof(CreateAttribute);
    return total;
}

struct ProcessObjectAttributes {
    explicit ProcessObjectAttributes(const NativeApi &api) : security(api) {}
    NTSTATUS adapt(POBJECT_ATTRIBUTES &input, AgentState &state) {
        if (!input || state.api.read(current_process(), input, &copy, sizeof(copy), nullptr) < 0 ||
            copy.Length != sizeof(copy))
            return status_success;
        const auto status = security.descriptor(copy.SecurityDescriptor, state);
        if (auto replacement = security.adapted_descriptor()) {
            copy.SecurityDescriptor = replacement;
            input = &copy;
        }
        return status;
    }

    SecurityAdaptation security;
    OBJECT_ATTRIBUTES copy;
};
} // namespace

NTSTATUS create_with_policy(
    AgentState &state, CreateUserProcess create, PHANDLE process, PHANDLE thread,
    ACCESS_MASK process_access, ACCESS_MASK thread_access, POBJECT_ATTRIBUTES process_attributes,
    POBJECT_ATTRIBUTES thread_attributes, ULONG process_flags, ULONG thread_flags,
    PRTL_USER_PROCESS_PARAMETERS parameters, void *create_info, void *attributes, bool &reserved) {
    const auto &api = state.api;
    ProcessObjectAttributes process_security(api), thread_security(api);
    if (state.enabled(Module::process_dacl)) {
        auto status = process_security.adapt(process_attributes, state);
        if (status >= 0)
            status = thread_security.adapt(thread_attributes, state);
        if (status < 0)
            return status;
    }
    NativeBuffer serial(api);
    if (state.creation_policy() & bit(Module::serial_loader))
        parameters = serial_loader_parameters(state, serial, parameters);
    const auto call = [&](void *list) {
        return create(process, thread, process_access, thread_access, process_attributes,
                      thread_attributes, process_flags, thread_flags, parameters, create_info, list);
    };
    reserved = false;
    if (!state.enabled(Module::heap_window))
        return call(attributes);

    NativeBuffer storage(api);
    auto list = reserve_heap(api, storage, attributes);
    if (list == attributes)
        return call(attributes);

    // PS_CREATE_INFO is in/out. Restore its input state before the second call.
    alignas(SIZE_T) BYTE initial[0x58];
    SIZE_T received = 0;
    if (api.read(current_process(), create_info, initial, sizeof(initial), &received) < 0 ||
        received != sizeof(initial) || *reinterpret_cast<const SIZE_T *>(initial) != sizeof(initial))
        return call(attributes);
    const auto status = call(list);
    if (status == status_conflicting_addresses) {
        const auto restored = api.write(current_process(), create_info, initial, sizeof(initial), nullptr);
        if (restored < 0)
            return restored;
        agent_log(state, "heap window conflict; retry without reservation", static_cast<ULONG>(status));
        return call(attributes);
    }
    reserved = status >= 0;
    return status;
}

void capture_parent_image(const NativeApi &api, uintptr_t base, ParentStartData &image) {
    image.image_base = base;
    image.path_chars = 0;
    constexpr auto capacity = sizeof(UNICODE_STRING) + sizeof(image.image_path);
    NativeBuffer storage(api, capacity);
    auto name = storage.as<UNICODE_STRING>();
    if (!name)
        return;
    ULONG bytes = 0;
    const auto status = api.query_process(current_process(), static_cast<PROCESSINFOCLASS>(27),
                                          name, capacity, &bytes);
    const auto start = reinterpret_cast<uintptr_t>(name);
    const auto text = reinterpret_cast<uintptr_t>(name->Buffer);
    if (status >= 0 && text >= start + sizeof(*name) && text - start < capacity &&
        !(name->Length % sizeof(wchar_t)) && name->Length < sizeof(image.image_path) &&
        name->Length <= capacity - (text - start)) {
        memcpy(image.image_path, name->Buffer, name->Length);
        image.path_chars = name->Length / sizeof(wchar_t);
        image.image_path[image.path_chars] = 0;
    }
}

namespace {
NTSTATUS map_exe(const NativeApi &api, const ParentStartData &image, uintptr_t target) {
    if (!image.path_chars)
        return status_invalid_image;
    const auto bytes = static_cast<USHORT>(image.path_chars * sizeof(wchar_t));
    UNICODE_STRING name{bytes, bytes, const_cast<PWSTR>(image.image_path)};
    OBJECT_ATTRIBUTES attributes{};
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    IO_STATUS_BLOCK io{};
    HANDLE file = nullptr;
    auto status = api.open_file(&file, FILE_READ_DATA | FILE_EXECUTE | SYNCHRONIZE, &attributes,
                                &io, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE);
    if (status < 0)
        return status;
    HANDLE section = nullptr;
    status = api.create_section(&section, SECTION_MAP_READ | SECTION_MAP_EXECUTE, nullptr, nullptr,
                                PAGE_READONLY, SEC_IMAGE, file);
    api.close(file);
    if (status < 0)
        return status;
    auto address = reinterpret_cast<void *>(target);
    SIZE_T extent = 0;
    const auto process = current_process();
    status = api.map_section(section, process, &address, 0, 0, nullptr, &extent, 2, 0, PAGE_READONLY);
    api.close(section);
    if (status < 0)
        return status;
    if (address != reinterpret_cast<void *>(target)) {
        if (address && address != reinterpret_cast<void *>(image.image_base))
            api.unmap_section(process, address);
        return status_unsuccessful;
    }

    return status_success;
}
} // namespace

void prepare_exe_layout(AgentState &state, BYTE *peb, uintptr_t *saved_entry, uintptr_t &base,
                        const ImageRecord &image) {
    auto &current = state.local.image;
    const auto preferred = image.dynamic_base ? 0 : image.preferred_base;
    if (!state.propagate && !state.parent.path_chars && (!preferred || preferred == base))
        return;
    capture_parent_image(state.api, base, current);
    const bool same_path = state.parent.path_chars &&
        wide_equal(current.image_path, current.path_chars, state.parent.image_path, state.parent.path_chars);
    const auto target = same_path ? state.parent.image_base : preferred;
    if (!target || target == base || image.entry_rva >= image.image_size ||
        !saved_entry || *saved_entry != base + image.entry_rva)
        return;

    const auto status = map_exe(state.api, current, target);
    if (status < 0) {
        agent_log(state, "preferred EXE mapping skipped", static_cast<ULONG>(status));
        return;
    }
    // Windows still uses the original view even after its loader switches bases.
    base = target;
    memcpy(peb + 0x10, &base, sizeof(base));
    *saved_entry = base + image.entry_rva;
    current.image_base = base;
    agent_log(state, "preferred EXE mapped", base);
}

NTSTATUS release_heap_reservation(const NativeApi &api, HANDLE process, const AgentState &state) {
    PVOID base = reinterpret_cast<void *>(creation_window_base);
    SIZE_T size = 0;
    const auto status = api.free(process, &base, &size, MEM_RELEASE);
    if (status >= 0)
        agent_log(state, "released MSYS heap window", creation_window_base);
    return status;
}

} // namespace msys_sandbox_compat
