#ifndef GOODBYEDPI_RUNTIME_H
#define GOODBYEDPI_RUNTIME_H

#include <stdbool.h>
#include <winsock2.h>
#include "windivert.h"

struct app_config;

struct runtime {
    SRWLOCK lock;
    LONG stopping;
    HANDLE receive;
    HANDLE filters[3];
    size_t filter_count;
    unsigned long long send_failures;
    DWORD last_send_error;
};

bool runtime_stopping(struct runtime *runtime);
void runtime_request_stop(struct runtime *runtime);
int runtime_open(struct runtime *runtime, const struct app_config *config);
void runtime_close(struct runtime *runtime);
BOOL runtime_recv(struct runtime *runtime, void *packet, UINT capacity, UINT *length,
                  WINDIVERT_ADDRESS *address);
BOOL runtime_send(struct runtime *runtime, const void *packet, UINT length,
                  const WINDIVERT_ADDRESS *address);
void flush_dns_cache(void);
int app_run(int argc, char *argv[], struct runtime *runtime, void (*ready)(void *), void *context);

#endif
