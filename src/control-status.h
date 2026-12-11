#ifndef GOODBYEDPI_CONTROL_STATUS_H
#define GOODBYEDPI_CONTROL_STATUS_H

#include <windows.h>
#include "status.h"

struct control_status {
    SERVICE_STATUS_PROCESS service;
    DWORD error;
    bool has_legacy;
    bool has_record;
    bool has_tls;
    bool managed_identity_verified;
    struct status_record record;
    struct tls_status_record tls;
    struct deployment configured;
    struct status_snapshot managed;
    uint32_t activation;
    bool has_activation_metrics;
    struct activation_metrics activation_metrics;
    char legacy[GOODBYEDPI_STATUS_TEXT_CAPACITY];
};

const char *control_service_state_name(DWORD error, DWORD state);
void control_status_read(struct control_status *view);
void control_status_format(const struct control_status *view, char *text, size_t capacity);
bool control_status_engine_ready(const struct control_status *view);
void control_status_write_tls_json(const struct tls_observation *counts);
void control_status_write_json(const struct control_status *view);
bool control_status_write_legacy_json(const struct control_status *view);

#endif
