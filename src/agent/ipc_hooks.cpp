#include "agent_runtime.h"

#include "msys_sandbox_compat/pe_view.h"
#include "msys_sandbox_compat/object_security.h"
#include <stdlib.h>
#include <string.h>

using namespace msys_sandbox_compat;

namespace {

bool starts_with(const wchar_t *value, size_t size, const wchar_t *prefix) {
    size_t index = 0;
    for (; prefix[index]; ++index)
        if (index >= size || wide_lower(value[index]) != wide_lower(prefix[index]))
            return false;
    return true;
}

bool is_runtime_dll_open(AgentState &state, POBJECT_ATTRIBUTES attributes) {
    OBJECT_ATTRIBUTES object{};
    UNICODE_STRING name{};
    const auto self = current_process();
    const auto &api = state.api;
    if (!attributes || api.read(self, attributes, &object, sizeof(object), nullptr) < 0 ||
        object.Length != sizeof(object) || !object.ObjectName ||
        api.read(self, object.ObjectName, &name, sizeof(name), nullptr) < 0 ||
        !name.Buffer || name.Length % sizeof(wchar_t))
        return false;

    constexpr wchar_t msys[] = L"msys-2.0.dll";
    constexpr wchar_t cygwin[] = L"cygwin1.dll";
    const bool is_cygwin = state.local.runtime == RuntimeKind::cygwin;
    const auto wanted = is_cygwin ? cygwin : msys;
    const size_t count = is_cygwin ? _countof(cygwin) - 1 : _countof(msys) - 1;
    const size_t chars = name.Length / sizeof(wchar_t);
    if (chars < count)
        return false;

    wchar_t tail[_countof(msys)]{};
    const size_t prefix = chars > count ? 1 : 0;
    if (api.read(self, name.Buffer + chars - count - prefix, tail,
                 (count + prefix) * sizeof(wchar_t), nullptr) < 0 ||
        (prefix && tail[0] != L'\\' && tail[0] != L'/'))
        return false;
    return wide_equal(tail + prefix, count, wanted, count);
}

void release_on_runtime_open(AgentState &state, POBJECT_ATTRIBUTES attributes) {
    auto &reservation = state.local.diagnostic_openfile_reservation;
    const auto owned = _InterlockedCompareExchangePointer(&reservation, nullptr, nullptr);
    if (!owned || !is_runtime_dll_open(state, attributes) ||
        _InterlockedCompareExchangePointer(&reservation, nullptr, owned) != owned)
        return;

    const auto pid = reinterpret_cast<ULONG_PTR>(NtReadCurrentTebPVOID(0x40));
    agent_log(state, state.local.runtime == RuntimeKind::cygwin
                       ? "openfile matched cygwin1.dll pid" : "openfile matched msys-2.0.dll pid", pid);
    auto *base = owned;
    SIZE_T size = 0;
    const auto status = state.api.free(current_process(), &base, &size, MEM_RELEASE);
    if (status < 0) {
        _InterlockedCompareExchangePointer(&reservation, owned, nullptr);
        agent_log(state, "openfile reservation release failed pid", pid);
        agent_log(state, "openfile reservation release status", static_cast<ULONG>(status));
    } else {
        agent_log(state, "openfile reservation released pid", pid);
    }
}

constexpr wchar_t npfs_root[] = L"\\Device\\NamedPipe";

bool is_npfs_root(const UNICODE_STRING &root) {
    constexpr size_t root_chars = _countof(npfs_root) - 1;
    const size_t chars = root.Length / sizeof(wchar_t);
    return root.Buffer &&
           (chars == root_chars || (chars == root_chars + 1 && root.Buffer[root_chars] == L'\\')) &&
           wide_equal(root.Buffer, root_chars, npfs_root, root_chars);
}

bool runtime_relative_pipe(const wchar_t *value, size_t count) {
    // The runtime's native pipe path is relative to its NPFS root handle.
    // It starts with the 16-digit installation key, then the PID and pipe ID.
    if (count <= 17 || value[16] != L'-')
        return false;
    for (size_t i = 0; i < 16; ++i) {
        const auto ch = wide_lower(value[i]);
        if (!(ch >= L'0' && ch <= L'9') && !(ch >= L'a' && ch <= L'f'))
            return false;
    }
    size_t pid_end = 17;
    while (pid_end < count && value[pid_end] >= L'0' && value[pid_end] <= L'9')
        ++pid_end;
    return pid_end > 17 && starts_with(value + pid_end, count - pid_end, L"-pipe-nt-");
}

// Keep the server and both client paths on the same name. As in MSYS2 runtime
// PR #403, use the LOCAL prefix that NPFS maps into the caller's package namespace.
class LocalPipeName {
  public:
    explicit LocalPipeName(POBJECT_ATTRIBUTES original) {
        if (!original || original->Length != sizeof(*original) || !original->ObjectName)
            return;
        const auto input = original->ObjectName;
        constexpr wchar_t local[] = L"LOCAL\\";
        constexpr size_t local_chars = _countof(local) - 1;
        size_t count = input->Length / sizeof(wchar_t);
        const auto value = input->Buffer;
        if (!value || !count || (input->Length & 1) || count + local_chars >= _countof(text_))
            return;

        size_t prefix = 0;
        if (original->RootDirectory) {
            if (!runtime_relative_pipe(value, count))
                return;
        } else {
            constexpr wchar_t device[] = L"\\Device\\NamedPipe\\";
            constexpr wchar_t dos[] = L"\\??\\pipe\\";
            if (starts_with(value, count, device))
                prefix = _countof(device) - 1;
            else if (starts_with(value, count, dos))
                prefix = _countof(dos) - 1;
            else
                return;
            const auto runtime =
                g_agent_state.local.runtime == RuntimeKind::cygwin ? L"cygwin-" : L"msys-";
            if (!starts_with(value + prefix, count - prefix, runtime))
                return;
        }
        for (size_t i = prefix; i < count; ++i)
            if (!value[i] || value[i] == L'\\' || value[i] == L'/')
                return;

        auto &state = g_agent_state;
        const ObjectSecurityContext *context = nullptr;
        if (get_object_security(state, context) < 0 || !context->appcontainer)
            return;
        if (original->RootDirectory) {
            struct {
                UNICODE_STRING name;
                wchar_t path[32];
            } root{};
            if (state.api.query_object(original->RootDirectory, 1, &root, sizeof(root), nullptr) < 0 ||
                !is_npfs_root(root.name))
                return;
        }
        memcpy(text_, value, prefix * sizeof(wchar_t));
        memcpy(text_ + prefix, local, local_chars * sizeof(wchar_t));
        memcpy(text_ + prefix + local_chars, value + prefix, (count - prefix) * sizeof(wchar_t));
        count += local_chars;
        text_[count] = 0;
        name_ = {static_cast<USHORT>(count * sizeof(wchar_t)),
                 static_cast<USHORT>((count + 1) * sizeof(wchar_t)), text_};
        attributes_ = *original;
        attributes_.ObjectName = &name_;
    }

    POBJECT_ATTRIBUTES get(POBJECT_ATTRIBUTES original) {
        return attributes_.ObjectName ? &attributes_ : original;
    }

  private:
    wchar_t text_[MAX_PATH + 6];
    UNICODE_STRING name_{};
    OBJECT_ATTRIBUTES attributes_{};
};

// Each call owns its attributes and temporary name storage until return;
// there is no persistent scratch allocation or cross-thread reuse.
enum class ObjectKind { object, directory, pipe, event };

struct ObjectCall {
    OBJECT_ATTRIBUTES attributes{};
    UNICODE_STRING name{};
    PVOID scratch = nullptr;
    bool matched = false;
    SecurityAdaptation security{g_agent_state.api};
    NTSTATUS status = status_success;

    bool storage() {
        SIZE_T bytes = 4096;
        return g_agent_state.api.allocate(current_process(), &scratch, 0, &bytes,
                                          MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) >= 0;
    }

    explicit ObjectCall(POBJECT_ATTRIBUTES original, ObjectKind kind = ObjectKind::object) {
        register_unwind();
        if (!original)
            return;
        attributes = *original;
        auto input = original->ObjectName;
        if (kind == ObjectKind::pipe && (!input || !input->Length)) {
            matched = true;
            return;
        }
        if (!input || !input->Buffer || (input->Length & 1))
            return;
        auto &state = g_agent_state;
        const bool cygwin = state.local.runtime == RuntimeKind::cygwin;
        const auto directory_prefix = cygwin ? L"cygwin1S" : L"msys-";
        size_t count = input->Length / 2;
        auto value = input->Buffer;
        if (kind == ObjectKind::event) {
            matched = attributes.SecurityDescriptor && starts_with(value, count, L"cygtty.");
            return;
        }
        if (!state.root_chars && kind != ObjectKind::pipe)
            return;
        constexpr wchar_t global[] = L"\\BaseNamedObjects\\";
        constexpr wchar_t session[] = L"\\Sessions\\BNOLINKS\\";
        constexpr wchar_t marker[] = L"session-";
        constexpr size_t global_length = _countof(global) - 1;
        constexpr size_t session_length = _countof(session) - 1;
        size_t suffix = 0, session_end = 0;
        if (kind == ObjectKind::directory && starts_with(value, count, global) &&
            starts_with(value + global_length, count - global_length, directory_prefix)) {
            suffix = global_length;
        } else if (kind == ObjectKind::directory && starts_with(value, count, session)) {
            session_end = session_length;
            while (session_end < count && value[session_end] != L'\\')
                ++session_end;
            if (session_end == count ||
                !starts_with(value + session_end + 1, count - session_end - 1, directory_prefix))
                return;
            suffix = session_end + 1;
        } else if (original->RootDirectory && count && value[0] != L'\\') {
            if (!storage())
                return;
            auto queried =
                state.api.query_object(original->RootDirectory, 1, scratch, 4096, nullptr);
            if (queried < 0)
                return;
            auto root = static_cast<UNICODE_STRING *>(scratch);
            size_t chars = root->Length / 2;
            matched =
                state.root_chars && chars > state.root_chars + 6 &&
                wide_equal(root->Buffer, state.root_chars, state.object_root, state.root_chars) &&
                root->Buffer[state.root_chars] == L'\\' &&
                (starts_with(root->Buffer + state.root_chars + 1, chars - state.root_chars - 1,
                             directory_prefix) ||
                 starts_with(root->Buffer + state.root_chars + 1, chars - state.root_chars - 1,
                             L"session-"));
            if (kind == ObjectKind::pipe && is_npfs_root(*root))
                matched = true;
            return;
        } else {
            if (kind == ObjectKind::pipe)
                matched = starts_with(value, count, cygwin ? L"\\Device\\NamedPipe\\cygwin-"
                                                          : L"\\Device\\NamedPipe\\msys-") ||
                          starts_with(value, count, cygwin ? L"\\??\\pipe\\cygwin-"
                                                          : L"\\??\\pipe\\msys-");
            return;
        }

        // Only a matching directory needs a rewritten name. Keep its buffer
        // off the runtime's small, guarded secondary-thread stacks.
        size_t prefix = state.root_chars + 1;
        if (session_end)
            prefix += _countof(marker) + session_end - session_length;
        if (prefix + count - suffix + 1 > 2048)
            return;
        if (!storage())
            return;
        auto text = static_cast<wchar_t *>(scratch);
        memcpy(text, state.object_root, state.root_chars * sizeof(wchar_t));
        size_t used = state.root_chars;
        text[used++] = L'\\';
        if (session_end) {
            memcpy(text + used, marker, (_countof(marker) - 1) * sizeof(wchar_t));
            used += _countof(marker) - 1;
            for (size_t i = session_length; i < session_end; ++i)
                text[used++] = value[i];
            text[used++] = L'-';
        }
        memcpy(text + used, value + suffix, (count - suffix) * sizeof(wchar_t));
        used += count - suffix;
        text[used] = 0;
        name = {static_cast<USHORT>(used * sizeof(wchar_t)),
                static_cast<USHORT>((used + 1) * sizeof(wchar_t)), text};
        attributes.ObjectName = &name;
        attributes.RootDirectory = nullptr;
        matched = true;
    }

    POBJECT_ATTRIBUTES get(POBJECT_ATTRIBUTES original) {
        if (!matched)
            return original;
        status = security.descriptor(attributes.SecurityDescriptor, g_agent_state);
        if (security.adapted_descriptor())
            attributes.SecurityDescriptor = security.adapted_descriptor();
        return &attributes;
    }
    ~ObjectCall() {
        if (scratch) {
            SIZE_T bytes = 0;
            g_agent_state.api.free(current_process(), &scratch, &bytes, MEM_RELEASE);
        }
    }
};
} // namespace

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_directory(PHANDLE handle, ACCESS_MASK access,
                                                               POBJECT_ATTRIBUTES attributes) {
    ObjectCall call(attributes, ObjectKind::directory);
    auto adjusted = call.get(attributes);
    return call.status < 0 ? call.status
                           : g_agent_state.api.create_directory(handle, access, adjusted);
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_section(PHANDLE handle, ACCESS_MASK access,
                                                             POBJECT_ATTRIBUTES attributes,
                                                             PLARGE_INTEGER size, ULONG protection,
                                                             ULONG allocation, HANDLE file) {
    ObjectCall call(attributes);
    auto adjusted = call.get(attributes);
    return call.status < 0 ? call.status
                           : g_agent_state.api.create_section(handle, access, adjusted, size,
                                                              protection, allocation, file);
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_mutant(PHANDLE handle, ACCESS_MASK access,
                                                            POBJECT_ATTRIBUTES attributes,
                                                            BOOLEAN owner) {
    ObjectCall call(attributes);
    auto adjusted = call.get(attributes);
    return call.status < 0 ? call.status
                           : g_agent_state.api.create_mutant(handle, access, adjusted, owner);
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_link(PHANDLE handle, ACCESS_MASK access,
                                                          POBJECT_ATTRIBUTES attributes,
                                                          PUNICODE_STRING target) {
    ObjectCall call(attributes);
    auto adjusted = call.get(attributes);
    return call.status < 0 ? call.status
                           : g_agent_state.api.create_link(handle, access, adjusted, target);
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_event(PHANDLE handle, ACCESS_MASK access,
                                                             POBJECT_ATTRIBUTES attributes,
                                                             ULONG type, BOOLEAN initial_state) {
    ObjectCall call(attributes, ObjectKind::event);
    auto adjusted = call.get(attributes);
    return call.status < 0
               ? call.status
               : g_agent_state.api.create_event(handle, access, adjusted, type, initial_state);
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI
hook_pipe(PHANDLE handle, ULONG access, POBJECT_ATTRIBUTES attributes, PIO_STATUS_BLOCK io,
          ULONG share, ULONG disposition, ULONG options, ULONG type, ULONG read_mode,
          ULONG completion, ULONG maximum, ULONG inbound, ULONG outbound, PLARGE_INTEGER timeout) {
    ObjectCall call(attributes, ObjectKind::pipe);
    auto adjusted = call.get(attributes);
    if (call.status < 0)
        return call.status;
    LocalPipeName local(adjusted);
    return g_agent_state.api.create_pipe(handle, access, local.get(adjusted), io, share,
                                         disposition, options, type, read_mode, completion,
                                         maximum, inbound, outbound, timeout);
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI
hook_open_pipe(PHANDLE handle, ACCESS_MASK access, POBJECT_ATTRIBUTES attributes, PIO_STATUS_BLOCK io,
               ULONG share, ULONG options) {
    register_unwind();
    LocalPipeName local(attributes);
    auto &state = g_agent_state;
    const auto status = state.api.open_file(handle, access, local.get(attributes), io, share, options);
    if (state.diagnostic_openfile_handoff && status >= 0 && status != 0x103)
        release_on_runtime_open(state, attributes);
    return status;
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI
hook_connect_pipe(PHANDLE handle, ACCESS_MASK access, POBJECT_ATTRIBUTES attributes,
                  PIO_STATUS_BLOCK io, PLARGE_INTEGER size, ULONG file_attributes, ULONG share,
                  ULONG disposition, ULONG options, PVOID ea, ULONG ea_length) {
    register_unwind();
    LocalPipeName local(disposition == FILE_OPEN ? attributes : nullptr);
    return g_agent_state.api.create_file(handle, access, local.get(attributes), io, size,
                                         file_attributes, share, disposition, options, ea, ea_length);
}
