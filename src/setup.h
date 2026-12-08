#ifndef GOODBYEDPI_SETUP_H
#define GOODBYEDPI_SETUP_H

#include <stdbool.h>
#include <windows.h>

bool setup_first_run(void);
void setup_show(HWND parent);
void setup_print_json(void);
int setup_preview_config(int argc, char *argv[]);
DWORD setup_launch(HWND parent, bool install, bool graphical);

#endif
