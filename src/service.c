#include <stdio.h>
#include "config.h"
#include "runtime.h"
#include "service.h"
#include "status.h"

#define SERVICE_WAIT_MS 10000

struct service_context {
    int argc;
    char **argv;
    int result;
    struct runtime runtime;
    SRWLOCK lock;
    SERVICE_STATUS_HANDLE handle;
    DWORD state;
};

// The service callbacks can still be unwinding after reporting SERVICE_STOPPED.
static struct service_context process_service;

static void report_status(struct service_context *service, DWORD state, int result) {
    SERVICE_STATUS status = {
        .dwServiceType = SERVICE_WIN32_OWN_PROCESS,
        .dwCurrentState = state,
        .dwControlsAccepted = state == SERVICE_RUNNING
            ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0,
        .dwWin32ExitCode = result ? ERROR_SERVICE_SPECIFIC_ERROR : NO_ERROR,
        .dwServiceSpecificExitCode = (DWORD)result,
        .dwCheckPoint = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING ? 1 : 0,
        .dwWaitHint = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING
            ? SERVICE_WAIT_MS : 0
    };
    service->state = state;
    if (!SetServiceStatus(service->handle, &status))
        fprintf(stderr, "Cannot report service status (Windows error %lu).\n",
                (unsigned long)GetLastError());
}

static DWORD WINAPI service_control(DWORD control, DWORD event_type, void *event_data, void *context) {
    (void)event_type;
    (void)event_data;
    struct service_context *service = context;
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        AcquireSRWLockExclusive(&service->lock);
        if (service->state == SERVICE_RUNNING) {
            report_status(service, SERVICE_STOP_PENDING, 0);
            runtime_request_stop(&service->runtime);
        }
        ReleaseSRWLockExclusive(&service->lock);
        return NO_ERROR;
    }
    return control == SERVICE_CONTROL_INTERROGATE ? NO_ERROR : ERROR_CALL_NOT_IMPLEMENTED;
}

static void service_ready(void *context) {
    struct service_context *service = context;
    AcquireSRWLockExclusive(&service->lock);
    report_status(service, SERVICE_RUNNING, 0);
    ReleaseSRWLockExclusive(&service->lock);
}

static void WINAPI service_main(DWORD argc, LPSTR *argv) {
    (void)argc;
    (void)argv;
    struct service_context *service = &process_service;
    service->handle = RegisterServiceCtrlHandlerExA(GOODBYEDPI_SERVICE_NAME, service_control, service);
    if (!service->handle) {
        fprintf(stderr, "Cannot register service control handler (Windows error %lu).\n",
                (unsigned long)GetLastError());
        service->result = ERROR_SERVICE;
        return;
    }

    AcquireSRWLockExclusive(&service->lock);
    report_status(service, SERVICE_START_PENDING, 0);
    ReleaseSRWLockExclusive(&service->lock);
    service->result = app_run(service->argc, service->argv, &service->runtime, service_ready, service);
    AcquireSRWLockExclusive(&service->lock);
    report_status(service, SERVICE_STOPPED, service->result);
    ReleaseSRWLockExclusive(&service->lock);
}

bool service_try_run(int argc, char *argv[], int *result) {
    process_service = (struct service_context){
        .argc = argc,
        .argv = argv,
        .runtime = { .lock = SRWLOCK_INIT, .publish_status = true },
        .lock = SRWLOCK_INIT
    };
    SERVICE_TABLE_ENTRYA table[] = {
        {GOODBYEDPI_SERVICE_NAME, service_main},
        {NULL, NULL}
    };
    // The dispatcher blocks until the service has stopped, so the original argv remains valid.
    BOOL dispatched = StartServiceCtrlDispatcherA(table);
    DWORD error = dispatched ? NO_ERROR : GetLastError();
    if (error == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT)
        return false;
    if (!dispatched) {
        fprintf(stderr, "Cannot start the service dispatcher (Windows error %lu).\n",
                (unsigned long)error);
        *result = ERROR_SERVICE;
    } else {
        *result = process_service.result;
    }
    return true;
}
