#pragma once

#include "native_buffer.h"
#include "pe_view.h"

namespace msys_sandbox_compat {

class ProcessNtdll {
  public:
    explicit ProcessNtdll(const NativeApi &api) : api_(api), image_(api) {}
    NTSTATUS open(HANDLE process, uintptr_t hint);
    ImageAbi abi() const { return abi_; }
    uintptr_t base() const { return base_; }
    uintptr_t entry(const char *name) const { return entry(name, abi_); }
    uintptr_t entry(const char *name, ImageAbi instructions) const;

  private:
    const NativeApi &api_;
    NativeBuffer image_;
    uintptr_t base_ = 0;
    size_t size_ = 0;
    ImageAbi abi_ = ImageAbi::unknown;
};
} // namespace msys_sandbox_compat
