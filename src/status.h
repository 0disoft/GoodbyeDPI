#ifndef GOODBYEDPI_STATUS_H
#define GOODBYEDPI_STATUS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "compatibility.h"
#include "deployment.h"
#include "tls-observer.h"

#define GOODBYEDPI_SERVICE_NAME "GoodbyeDPI"
#define GOODBYEDPI_STATUS_KEY "SOFTWARE\\0disoft\\GoodbyeDPI"
#define GOODBYEDPI_STATUS_VALUE "ServiceStatusV1"
#define GOODBYEDPI_STATUS_RECORD_VALUE "ServiceStatusV2"
#define GOODBYEDPI_TLS_RECORD_VALUE "TlsObservationV1"
#define GOODBYEDPI_COMPATIBILITY_VALUE "ServiceCompatibilityV1"
#define GOODBYEDPI_MANAGED_STATUS_VALUE "ManagedStatusV2"
#define GOODBYEDPI_ACTIVATION_STATUS_VALUE "PolicyActivationResultV1"
#define GOODBYEDPI_ACTIVATION_REPORT_VALUE "PolicyActivationReportV1"

enum { GOODBYEDPI_STATUS_TEXT_CAPACITY = 640 };

#define GOODBYEDPI_STATUS_LINE_END "\r\n"
#define GOODBYEDPI_STATUS_ENGINE_FIELD GOODBYEDPI_STATUS_LINE_END "Engine: "
#define GOODBYEDPI_STATUS_PID_FIELD GOODBYEDPI_STATUS_LINE_END "PID: "
#define GOODBYEDPI_STATUS_EXIT_FIELD GOODBYEDPI_STATUS_LINE_END "Exit code: "
#define GOODBYEDPI_STATUS_STOPPED "stopped"
#define GOODBYEDPI_STATUS_FAILED "failed"

enum status_phase { STATUS_STARTING = 1, STATUS_READY, STATUS_STOPPED, STATUS_FAILED };
enum status_error_stage {
    STATUS_ERROR_NONE, STATUS_ERROR_CONFIG, STATUS_ERROR_TRACKER, STATUS_ERROR_FILTER,
    STATUS_ERROR_RECEIVE, STATUS_ERROR_SEND
};

enum { STATUS_RECORD_VERSION = 2 };

struct status_record {
    uint64_t started_at;
    uint64_t received;
    uint64_t sent;
    uint64_t consumed;
    uint64_t send_failures;
    uint32_t schema;
    uint32_t pid;
    uint32_t result;
    uint32_t last_error;
    uint32_t phase;
    uint32_t error_stage;
    char app_version[24];
    char profile[64];
};

_Static_assert(offsetof(struct status_record, schema) == 40 &&
               offsetof(struct status_record, app_version) == 64 &&
               sizeof(struct status_record) == 152, "Stable V2 registry layout");

struct tls_status_record {
    uint64_t started_at, received;
    uint32_t pid, phase;
    struct tls_observation counts;
};

_Static_assert(offsetof(struct tls_status_record, counts) == 24 &&
               sizeof(struct tls_status_record) == 120, "Stable TLS observation registry layout");

struct status_snapshot {
    struct status_record status;
    struct tls_status_record tls;
    struct deployment deployment;
    struct compatibility_settings settings;
    uint32_t schema, rule_count, settings_valid;
};

_Static_assert(offsetof(struct status_snapshot, deployment) == 272 &&
               offsetof(struct status_snapshot, schema) == 408 &&
               sizeof(struct status_snapshot) == 424, "Stable managed snapshot layout");

enum activation_result {
    ACTIVATION_APPLIED = 1,
    ACTIVATION_LOAD_FAILED,
    ACTIVATION_RESTART_REQUIRED,
    ACTIVATION_SLOTS_FULL,
    ACTIVATION_NO_MEMORY
};

struct activation_status {
    struct deployment request;
    uint64_t started_at;
    uint32_t pid;
    uint32_t result;
};

_Static_assert(offsetof(struct activation_status, started_at) == 80 &&
               sizeof(struct activation_status) == 96, "Stable activation result registry layout");

struct activation_metrics {
    uint64_t processing_us, prepare_us, lock_wait_us, lock_held_us;
    uint64_t tracker_store_failures;
    uint32_t slots_in_use, slot_capacity, tracker_capacity, tracker_scan_entries;
};

struct activation_report {
    struct activation_status status;
    struct activation_metrics metrics;
};

_Static_assert(offsetof(struct activation_report, metrics) == 96 &&
               sizeof(struct activation_report) == 152, "Stable activation report layout");

const char *activation_result_name(uint32_t result);

struct compatibility_record {
    uint64_t started_at;
    uint32_t pid;
    struct compatibility_settings settings;
    uint32_t reserved;
};

_Static_assert(offsetof(struct compatibility_record, settings) == 12 &&
               sizeof(struct compatibility_record) == 72, "Stable compatibility registry layout");

const char *status_phase_name(uint32_t phase);
const char *status_error_stage_name(uint32_t stage);
bool status_record_valid(const struct status_record *record);
int status_format_text(char *text, size_t capacity, const struct status_record *record);
bool tls_status_matches(const struct tls_status_record *tls, const struct status_record *status);
int status_format_tls(char *text, size_t capacity, const struct tls_observation *counts);

struct runtime;
void status_publish(struct runtime *runtime, enum status_phase phase, int result);
void status_publish_compatibility(struct runtime *runtime, const struct app_config *config);
void status_publish_activation(uint64_t started_at, const struct deployment *request,
                               enum activation_result result, const struct activation_metrics *metrics);
bool status_writer_start(struct runtime *runtime);
void status_writer_offer(struct runtime *runtime);
void status_writer_stop(struct runtime *runtime);

#endif
