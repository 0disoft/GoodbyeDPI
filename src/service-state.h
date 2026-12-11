#ifndef GOODBYEDPI_SERVICE_STATE_H
#define GOODBYEDPI_SERVICE_STATE_H

#include <windows.h>

enum service_state {
    SERVICE_STATE_UNOBSERVED = 0,
    SERVICE_STATE_UNKNOWN = 1,
    SERVICE_STATE_NOT_INSTALLED = 2,
    SERVICE_STATE_STOPPED = 3,
    SERVICE_STATE_RUNNING = 4,
    SERVICE_STATE_STARTING = 5,
    SERVICE_STATE_STOPPING = 6,
    SERVICE_STATE_PAUSED = 7,
    SERVICE_STATE_TRANSITIONING = 8
};

enum service_state service_state_from_query(DWORD error, DWORD state);
const char *service_state_name(enum service_state state);

#endif
