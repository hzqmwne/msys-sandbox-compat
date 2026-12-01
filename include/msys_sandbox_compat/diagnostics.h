#pragma once
#include <windows.h>
#include <cstdarg>
#include <cstdio>
#include <filesystem>
#include <iterator>
#include <memory>
#include <optional>
#include <string_view>

namespace msys_sandbox_compat {

enum class LogLevel { off, error, warning, info, trace };
inline constexpr const wchar_t *log_names[] = {L"off", L"error", L"warning", L"info", L"trace"};

inline std::optional<LogLevel> find_log_level(std::wstring_view value) {
    for (size_t i = 0; i < std::size(log_names); ++i)
        if (value == log_names[i])
            return static_cast<LogLevel>(i);
    return std::nullopt;
}

class DiagnosticLog {
public:
    bool configure(LogLevel level, const std::filesystem::path &path) {
        level_ = level;
        if (level == LogLevel::off || path.empty())
            return true;
        const auto handle = CreateFileW(path.c_str(), FILE_APPEND_DATA | SYNCHRONIZE,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                                        FILE_ATTRIBUTE_NORMAL, nullptr);
        if (handle == INVALID_HANDLE_VALUE)
            return false;
        file_.reset(handle);
        return true;
    }

    bool enabled(LogLevel level) const { return level_ >= level; }
    HANDLE file() const { return file_.get(); }

    void write(FILE *fallback, const char *format, va_list args) const {
        if (!file_) {
            vfprintf(fallback, format, args);
            return;
        }
        char line[4096];
        const int count = vsnprintf(line, sizeof(line), format, args);
        if (count > 0) {
            const auto size = static_cast<size_t>(count);
            DWORD written = 0;
            ::WriteFile(file_.get(), line,
                        static_cast<DWORD>(size < sizeof(line) ? size : sizeof(line) - 1),
                        &written, nullptr);
        }
    }

private:
    LogLevel level_ = LogLevel::off;
    std::unique_ptr<void, decltype(&CloseHandle)> file_{nullptr, CloseHandle};
};

} // namespace msys_sandbox_compat
