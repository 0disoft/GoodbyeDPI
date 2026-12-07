#include "divert.h"
#include "windows-library.h"

struct divert_api divert;

bool divert_load(void) {
    HMODULE module = load_bundled_library(L"WinDivert.dll");
    if (!module)
        return false;

    // Use the declarations from windivert.h when converting each GetProcAddress result.
    struct divert_api loaded = {
#define RESOLVE_DIVERT_FUNCTION(member, symbol) \
        .member = (__typeof__(divert.member))(void (*)(void))GetProcAddress(module, #symbol),
        DIVERT_FUNCTIONS(RESOLVE_DIVERT_FUNCTION)
#undef RESOLVE_DIVERT_FUNCTION
    };

#define MISSING_DIVERT_FUNCTION(member, symbol) !loaded.member ||
    if (DIVERT_FUNCTIONS(MISSING_DIVERT_FUNCTION) false) {
        FreeLibrary(module);
        return false;
    }
#undef MISSING_DIVERT_FUNCTION

    divert = loaded;
    return true;
}
