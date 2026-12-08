#ifndef GOODBYEDPI_WINDOWS_STUBS_H
#define GOODBYEDPI_WINDOWS_STUBS_H

#include <winsock2.h>
#include "windivert.h"

HANDLE stub_open(const char *filter, WINDIVERT_LAYER layer, INT16 priority, UINT64 flags);
BOOL stub_recv(HANDLE handle, void *packet, UINT capacity, UINT *length,
               WINDIVERT_ADDRESS *address);
BOOL stub_send(HANDLE handle, const void *packet, UINT length, UINT *sent,
               const WINDIVERT_ADDRESS *address);
BOOL stub_shutdown(HANDLE handle, WINDIVERT_SHUTDOWN how);
BOOL stub_close(HANDLE handle);
BOOL WINAPI stub_start_dispatcher(const SERVICE_TABLE_ENTRYA *table);
SERVICE_STATUS_HANDLE WINAPI stub_register_handler(const char *name,
    LPHANDLER_FUNCTION_EX handler, void *context);
BOOL WINAPI stub_set_service_status(SERVICE_STATUS_HANDLE handle, SERVICE_STATUS *status);

#ifdef APP_TEST_APIS
ULONGLONG WINAPI stub_status_tick_count(void);
#define GetTickCount64 stub_status_tick_count
#endif

__typeof__(RegCreateKeyExA) stub_status_open_key;
__typeof__(RegSetValueExA) stub_status_write_key;
__typeof__(RegCloseKey) stub_status_close_key;
__typeof__(RegisterEventSourceA) stub_status_open_log;
__typeof__(ReportEventA) stub_status_report_event;
__typeof__(DeregisterEventSource) stub_status_close_log;

#ifdef STATUS_TEST_APIS
#define RegCreateKeyExA stub_status_open_key
#define RegSetValueExA stub_status_write_key
#define RegCloseKey stub_status_close_key
#define RegisterEventSourceA stub_status_open_log
#define ReportEventA stub_status_report_event
#define DeregisterEventSource stub_status_close_log
#endif

#define StartServiceCtrlDispatcherA stub_start_dispatcher
#define RegisterServiceCtrlHandlerExA stub_register_handler
#define SetServiceStatus stub_set_service_status

#endif
