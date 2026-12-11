#pragma once

#include "msys_sandbox_compat/agent_payload.h"
#include <filesystem>
#include <vector>

namespace msys_sandbox_compat {
struct AgentImage : AgentLayout {
    std::vector<BYTE> mapped;
};

std::vector<BYTE> read_agent_file(const std::filesystem::path &path);
AgentImage load_agent_image(const std::filesystem::path &path, uint32_t required_hooks,
                            ImageAbi abi = ImageAbi::x64);
AgentImage load_agent_image(const BYTE *bytes, size_t size, uint32_t required_hooks,
                            ImageAbi abi = ImageAbi::x64);
} // namespace msys_sandbox_compat
