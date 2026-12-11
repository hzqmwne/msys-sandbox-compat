#include "msys_sandbox_compat/agent.h"

namespace msys_sandbox_compat {
namespace {
// Normalized 64-bit Windows process parameters. RuntimeData is opaque binary data.
struct Header {
    ULONG capacity, length, flags;
};
struct DriveDirectory {
    ULONG flags_and_length, timestamp;
    UNICODE_STRING path;
};
struct Parameters {
    Header header;
    BYTE startup[0x38 - sizeof(Header)];
    UNICODE_STRING directory;
    HANDLE directory_handle;
    UNICODE_STRING dll_path, image_path, command_line;
    void *environment;
    ULONG window[9];
    UNICODE_STRING title, desktop, shell, runtime_data;
    DriveDirectory drives[32];
    SIZE_T environment_size, environment_version;
    void *package;
    ULONG group, loader_threads;
    UNICODE_STRING redirection, heap_partition;
    ULONG_PTR *cpu_masks;
    ULONG mask_count, thread_maximum, heap_flags;
};
static_assert(offsetof(Parameters, image_path) == offsetof(RTL_USER_PROCESS_PARAMETERS, ImagePathName));
static_assert(offsetof(Parameters, runtime_data) == 0xe0);
static_assert(offsetof(Parameters, loader_threads) == 0x40c);
static_assert(sizeof(Parameters) == 0x448);

bool read_exact(const NativeApi &api, const void *source, void *target, SIZE_T bytes) {
    SIZE_T read = 0;
    return api.read(current_process(), source, target, bytes, &read) >= 0 && read == bytes;
}

bool relocate(Parameters &copy, uintptr_t original) {
    const auto length = copy.header.length;
    // External buffers retain their original lifetime through the synchronous call.
    auto move = [&](auto *&pointer, SIZE_T bytes) {
        if (!pointer)
            return bytes == 0;
        auto address = reinterpret_cast<uintptr_t>(pointer);
        if (address < original || address - original >= copy.header.capacity)
            return true;
        const auto offset = address - original;
        if (offset < sizeof(Parameters) || offset > length || bytes > length - offset)
            return false;
        using Pointer = std::remove_reference_t<decltype(pointer)>;
        pointer = reinterpret_cast<Pointer>(reinterpret_cast<uintptr_t>(&copy) + offset);
        return true;
    };
    auto string = [&](UNICODE_STRING &value) {
        return value.Length <= value.MaximumLength && move(value.Buffer, value.Length);
    };
    for (auto &drive : copy.drives)
        if (!string(drive.path))
            return false;
    return string(copy.directory) && string(copy.dll_path) && string(copy.image_path) &&
           string(copy.command_line) && string(copy.title) && string(copy.desktop) &&
           string(copy.shell) && string(copy.runtime_data) && string(copy.redirection) &&
           string(copy.heap_partition) && move(copy.environment, copy.environment_size) &&
           move(copy.package, copy.package ? 1 : 0) && move(copy.cpu_masks, SIZE_T(copy.mask_count) * sizeof(ULONG_PTR));
}
} // namespace

PRTL_USER_PROCESS_PARAMETERS serial_loader_parameters(const AgentState &state, NativeBuffer &storage,
                                                      PRTL_USER_PROCESS_PARAMETERS input) {
    const auto &api = state.api;
    const auto base = reinterpret_cast<uintptr_t>(input);
    Header header{};
    ULONG threads = 0;
    if (!input || !read_exact(api, input, &header, sizeof(header)) ||
        header.length < sizeof(Parameters) || header.capacity < header.length ||
        header.capacity > 1024 * 1024 || base > UINTPTR_MAX - header.capacity ||
        !(header.flags & 1) ||
        !read_exact(api, reinterpret_cast<void *>(base + offsetof(Parameters, loader_threads)),
                    &threads, sizeof(threads))) {
        agent_log(state, "serial-loader unsupported parameters");
        return input;
    }
    if (threads) {
        agent_log(state, "serial-loader caller threads", threads);
        return input;
    }
    if (!storage.allocate(header.capacity)) {
        agent_log(state, "serial-loader allocation failed");
        return input;
    }
    auto copy = storage.as<Parameters>();
    if (!read_exact(api, input, copy, header.length) || copy->header.capacity != header.capacity ||
        copy->header.length != header.length || copy->header.flags != header.flags ||
        copy->loader_threads || !relocate(*copy, base)) {
        agent_log(state, "serial-loader skipped parameter copy");
        return input;
    }
    copy->loader_threads = 1;
    agent_log(state, "serial-loader requested threads", 1);
    return reinterpret_cast<PRTL_USER_PROCESS_PARAMETERS>(copy);
}
} // namespace msys_sandbox_compat
