#pragma once

#include "msys_sandbox_compat/pe_view.h"
#include <vector>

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
    std::vector<BYTE> mapped_;
};

} // namespace msys_sandbox_compat
