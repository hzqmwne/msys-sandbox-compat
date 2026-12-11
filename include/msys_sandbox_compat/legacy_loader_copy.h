#pragma once
#include "msys_sandbox_compat/native_buffer.h"

namespace msys_sandbox_compat {
// Diagnostic for the pinned x64 Git package on Win11, normalized 64-bit
// parameters only. The caller retains its buffer and all external storage.
// Do not use this fixed layout as a general process parameter serializer.
inline PRTL_USER_PROCESS_PARAMETERS legacy_loader_copy(const NativeApi &api, NativeBuffer &storage,
                                                     PRTL_USER_PROCESS_PARAMETERS input) {
    static_assert(sizeof(void *) == 8);
    ULONG header[3]{};
    SIZE_T received = 0;
    if (!input || api.read(current_process(), input, header, sizeof(header), &received) < 0 ||
        received != sizeof(header) || header[1] < 0x448 || header[0] < header[1] ||
        header[0] > 1024 * 1024 || !(header[2] & 1) || !storage.allocate(header[0]))
        return input;
    auto bytes = storage.as<BYTE>();
    if (api.read(current_process(), input, bytes, header[1], &received) < 0 ||
        received != header[1] || *reinterpret_cast<ULONG *>(bytes) != header[0] ||
        *reinterpret_cast<ULONG *>(bytes + 4) != header[1] ||
        *reinterpret_cast<ULONG *>(bytes + 8) != header[2])
        return input;
    auto &threads = *reinterpret_cast<ULONG *>(bytes + 0x40c);
    if (threads)
        return input;
    const auto original = reinterpret_cast<uintptr_t>(input);
    auto rebase = [&](size_t offset) {
        auto &pointer = *reinterpret_cast<uintptr_t *>(bytes + offset);
        if (pointer >= original && pointer - original < header[1])
            pointer = reinterpret_cast<uintptr_t>(bytes) + (pointer - original);
    };
    // Current directory, DLL/image/command paths, environment, startup strings
    // (including the MSYS RuntimeData payload), package, redirection, heap
    // partition and CPU masks. The drive directory entries follow RuntimeData.
    constexpr size_t pointers[] = {0x40, 0x58, 0x68, 0x78, 0x80, 0xb8, 0xc8, 0xd8, 0xe8,
                                   0x400, 0x418, 0x428, 0x430};
    for (auto offset : pointers)
        rebase(offset);
    for (size_t i = 0; i < 32; ++i)
        rebase(0x100 + 24 * i);
    threads = 1;
    return reinterpret_cast<PRTL_USER_PROCESS_PARAMETERS>(bytes);
}
} // namespace msys_sandbox_compat
