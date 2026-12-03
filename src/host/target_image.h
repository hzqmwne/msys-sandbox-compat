#pragma once

#include "msys_sandbox_compat/process_ntdll.h"

namespace msys_sandbox_compat {

class TargetNtdll {
  public:
    explicit TargetNtdll(HANDLE process);

    ImageAbi abi() const { return abi_; }
    uintptr_t base() const { return base_; }
    uintptr_t entry(const char *name) const;

  private:
    HMODULE local_;
    uintptr_t base_;
    ImageAbi abi_ = ImageAbi::x64;
    NativeApi native_{};
    ProcessNtdll mapped_{native_};
};

} // namespace msys_sandbox_compat
