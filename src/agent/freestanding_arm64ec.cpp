#include <windows.h>
#include <stddef.h>

namespace {
struct LoadConfiguration {
    DWORD size;
    BYTE reserved[offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, CHPEMetadataPointer) - sizeof(DWORD)];
    const void *hybrid;
};
static_assert(offsetof(LoadConfiguration, hybrid) ==
              offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, CHPEMetadataPointer));
}

// As with the CRT load configuration, the linker supplies the CHPE metadata.
// This image has no CRT and needs only the prefix through its CHPE pointer.
extern "C" const BYTE __chpe_metadata;
extern "C" const LoadConfiguration _load_config_used{sizeof(LoadConfiguration), {}, &__chpe_metadata};
