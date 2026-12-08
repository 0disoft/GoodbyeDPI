#ifndef GOODBYEDPI_DIAGNOSTICS_H
#define GOODBYEDPI_DIAGNOSTICS_H

#include <stdbool.h>
#include <windows.h>

struct service_check {
    SERVICE_STATUS_PROCESS status;
    DWORD error;
};

struct file_check {
    const char *state;
    DWORD error;
};

struct local_diagnostics {
    struct service_check bfe;
    struct service_check windivert;
    struct file_check engine;
    struct file_check dll;
    struct file_check driver;
    struct file_check manager;
    struct file_check manifest;
    const char *architecture;
    const char *driver_name;
    bool elevated;
    DWORD elevation_error;
};

DWORD query_service_status(const char *name, SERVICE_STATUS_PROCESS *status);
void read_local_diagnostics(struct local_diagnostics *report);

#endif
