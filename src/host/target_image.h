#pragma once

#include "msys_sandbox_compat/process_ntdll.h"

namespace msys_sandbox_compat {

class TargetNtdll {
  public:
    explicit TargetNtdll(HANDLE process);

    ImageAbi abi() const { return abi_; }
    uintptr_t base() const { return base_; }
    uintptr_t entry(const char *name) const;
    uintptr_t x64_entry(const char *name) const { return mapped_.entry(name, ImageAbi::x64); }

  private:
    HMODULE local_;
    uintptr_t base_;
    ImageAbi abi_ = ImageAbi::x64;
    NativeApi native_{};
    ProcessNtdll mapped_{native_};
};

} // namespace msys_sandbox_compat
