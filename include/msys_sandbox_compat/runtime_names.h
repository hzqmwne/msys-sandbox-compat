#pragma once

#include "identify.h"
#include "pe_view.h"

namespace msys_sandbox_compat {

inline bool starts_with(const wchar_t *value, size_t size, const wchar_t *prefix) {
    size_t index = 0;
    for (; prefix[index]; ++index)
        if (index >= size || wide_lower(value[index]) != wide_lower(prefix[index]))
            return false;
    return true;
}

inline bool single_component(const wchar_t *value, size_t count) {
    for (size_t i = 0; i < count; ++i)
        if (!value[i] || value[i] == L'\\' || value[i] == L'/')
            return false;
    return count != 0;
}

inline bool runtime_prefix(RuntimeKind runtime, const wchar_t *value, size_t count, bool pipe) {
    if (runtime == RuntimeKind::native && !single_component(value, count))
        return false;
    return ((runtime == RuntimeKind::msys || runtime == RuntimeKind::native) &&
            starts_with(value, count, L"msys-")) ||
           ((runtime == RuntimeKind::cygwin || runtime == RuntimeKind::native) &&
            starts_with(value, count, pipe ? L"cygwin-" : L"cygwin1S"));
}

inline bool runtime_parent(RuntimeKind runtime, const wchar_t *value, size_t count) {
    if (!starts_with(value, count, L"session-"))
        return runtime_prefix(runtime, value, count, false);
    if (runtime != RuntimeKind::native)
        return true;
    size_t i = 8;
    while (i < count && value[i] >= L'0' && value[i] <= L'9')
        ++i;
    return i > 8 && i < count && value[i] == L'-' &&
           runtime_prefix(runtime, value + i + 1, count - i - 1, false);
}

inline size_t absolute_pipe_prefix(RuntimeKind runtime, const wchar_t *value, size_t count) {
    constexpr wchar_t device[] = L"\\Device\\NamedPipe\\";
    constexpr wchar_t dos[] = L"\\??\\pipe\\";
    const size_t prefix = starts_with(value, count, device) ? sizeof(device) / sizeof(wchar_t) - 1
                        : starts_with(value, count, dos) ? sizeof(dos) / sizeof(wchar_t) - 1 : 0;
    return prefix && runtime_prefix(runtime, value + prefix, count - prefix, true) ? prefix : 0;
}

} // namespace msys_sandbox_compat
