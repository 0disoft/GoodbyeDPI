#include "service-state.h"

enum service_state service_state_from_query(DWORD error, DWORD state) {
    if (error == ERROR_SERVICE_DOES_NOT_EXIST)
        return SERVICE_STATE_NOT_INSTALLED;
    if (error)
        return SERVICE_STATE_UNKNOWN;
    switch (state) {
        case SERVICE_STOPPED: return SERVICE_STATE_STOPPED;
        case SERVICE_START_PENDING: return SERVICE_STATE_STARTING;
        case SERVICE_STOP_PENDING: return SERVICE_STATE_STOPPING;
        case SERVICE_RUNNING: return SERVICE_STATE_RUNNING;
        case SERVICE_PAUSED: return SERVICE_STATE_PAUSED;
        default: return SERVICE_STATE_TRANSITIONING;
    }
}

const char *service_state_name(enum service_state state) {
    static const char *const names[] = {
        [SERVICE_STATE_UNKNOWN] = "unknown",
        [SERVICE_STATE_NOT_INSTALLED] = "not_installed",
        [SERVICE_STATE_STOPPED] = "stopped",
        [SERVICE_STATE_RUNNING] = "running",
        [SERVICE_STATE_STARTING] = "starting",
        [SERVICE_STATE_STOPPING] = "stopping",
        [SERVICE_STATE_PAUSED] = "paused",
        [SERVICE_STATE_TRANSITIONING] = "transitioning"
    };
    return (unsigned)state < _countof(names) ? names[state] : NULL;
}
