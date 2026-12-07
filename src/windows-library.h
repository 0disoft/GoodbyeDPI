#ifndef GOODBYEDPI_WINDOWS_LIBRARY_H
#define GOODBYEDPI_WINDOWS_LIBRARY_H

#include <windows.h>

HMODULE load_bundled_library(const wchar_t *filename);
HMODULE load_system_library(const wchar_t *filename);

#endif
