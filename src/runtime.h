#ifndef GOODBYEDPI_RUNTIME_H
#define GOODBYEDPI_RUNTIME_H

#include <stdbool.h>
#include "divert.h"
#include "profile.h"
#include "status.h"

struct app_config;

struct status_writer {
    SRWLOCK lock;
    CONDITION_VARIABLE available;
    HANDLE thread;
    bool pending;
    bool stopping;
    struct status_snapshot latest;
};

struct runtime {
    SRWLOCK lock;
    LONG stopping;
    HANDLE receive;
    HANDLE filters[3];
    size_t filter_count;
    bool publish_status;
    const struct tls_observation *tls_observation;
    struct deployment deployment;
    struct compatibility_settings policy_settings;
    uint32_t policy_rules;
    bool policy_valid;
    char profile[PROFILE_NAME_MAX + 1];
    unsigned long long received;
    unsigned long long sent;
    unsigned long long consumed;
    unsigned long long send_failures;
    DWORD last_send_error;
    DWORD last_error;
    enum status_error_stage error_stage;
    uint64_t status_started_at;
    LSTATUS status_store_error;
    bool status_store_writing;
    struct status_writer writer;
};

bool runtime_stopping(struct runtime *runtime);
void runtime_request_stop(struct runtime *runtime);
int runtime_open(struct runtime *runtime, const struct app_config *config);
void runtime_close(struct runtime *runtime);
BOOL runtime_recv(struct runtime *runtime, void *packet, UINT capacity, UINT *length,
                  WINDIVERT_ADDRESS *address);
struct send_result {
    BOOL complete;
    DWORD error;
};
struct send_result runtime_transmit(struct runtime *runtime, const void *packet, UINT length,
                                    const WINDIVERT_ADDRESS *address);
BOOL runtime_record_send(struct runtime *runtime, struct send_result result);
BOOL runtime_send(struct runtime *runtime, const void *packet, UINT length,
                  const WINDIVERT_ADDRESS *address);
void flush_dns_cache(void);
int app_run(int argc, char *argv[], struct runtime *runtime, void (*ready)(void *), void *context);

#endif
