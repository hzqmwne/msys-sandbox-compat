#pragma once

#include "native_api.h"
#include <stdint.h>

namespace msys_sandbox_compat {

constexpr size_t image_path_chars = 1024;

enum class RuntimeKind : uint32_t { native, msys, cygwin };

struct ImageRecord {
    uint32_t image_size;
    uint32_t entry_rva;
    uint32_t timestamp;
    uint32_t checksum;
    bool dynamic_base;
    RuntimeKind runtime;
    uint16_t machine = IMAGE_FILE_MACHINE_UNKNOWN;
};

NTSTATUS identify_process(const NativeApi &api, HANDLE process, ImageRecord &image);
NTSTATUS query_wow64_process(const NativeApi &api, HANDLE process, bool &wow64);
bool identify_file(const NativeApi &api, const wchar_t *path, size_t chars, ImageRecord &image);
NTSTATUS identify_executable(const NativeApi &api, HANDLE process, const void *base,
                             ImageRecord &image);

} // namespace msys_sandbox_compat
