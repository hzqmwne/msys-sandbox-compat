#include "agent_image.h"
#include <fstream>
#include <stdexcept>

namespace msys_sandbox_compat {
namespace {
void require(bool condition, const char *message) {
    if (!condition)
        throw std::runtime_error(message);
}
} // namespace

std::vector<BYTE> read_agent_file(const std::filesystem::path &path) {
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    require(input.good(), "open agent DLL");
    const auto bytes = static_cast<std::streamoff>(input.tellg());
    require(bytes > 0, "agent DLL file size");
    std::vector<BYTE> raw(static_cast<size_t>(bytes));
    input.seekg(0);
    require(static_cast<bool>(input.read(reinterpret_cast<char *>(raw.data()), bytes)),
            "read agent DLL");
    return raw;
}

AgentImage load_agent_image(const std::filesystem::path &path, uint32_t required_hooks, ImageAbi abi) {
    const auto raw = read_agent_file(path);
    return load_agent_image(raw.data(), raw.size(), required_hooks, abi);
}

AgentImage load_agent_image(const BYTE *raw, size_t raw_size, uint32_t required_hooks, ImageAbi abi) {
    const auto size = agent_image_size(raw, raw_size);
    require(size != 0, "agent DLL header and image sizes");
    AgentImage result;
    result.mapped.resize(size);
    if (const auto error = map_agent_image(raw, raw_size, result.mapped.data(), size,
                                           required_hooks, abi, result))
        throw std::runtime_error(std::string("agent DLL image validation: ") + error);
    return result;
}

} // namespace msys_sandbox_compat
