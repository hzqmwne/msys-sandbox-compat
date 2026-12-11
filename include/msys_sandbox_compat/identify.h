#pragma once

#include "native_api.h"
#include <stdint.h>

namespace msys_sandbox_compat {

constexpr size_t image_path_chars = 1024;

enum class RuntimeKind : uint32_t { native, msys, cygwin };

struct ImageRecord {
    uint32_t image_size;
    uint32_t entry_rva;
    bool dynamic_base;
    RuntimeKind runtime;
    uintptr_t preferred_base = 0;
    bool owns_child_preparation = false;
};

NTSTATUS identify_process(const NativeApi &api, HANDLE process, ImageRecord &image);
NTSTATUS query_wow64_process(const NativeApi &api, HANDLE process, bool &wow64);
NTSTATUS identify_executable(const NativeApi &api, HANDLE process, const void *base,
                             ImageRecord &image, bool scan_imports = true,
                             bool check_launcher = false);

} // namespace msys_sandbox_compat
