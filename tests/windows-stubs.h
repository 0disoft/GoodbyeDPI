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

#define WinDivertOpen stub_open
#define WinDivertRecv stub_recv
#define WinDivertSend stub_send
#define WinDivertShutdown stub_shutdown
#define WinDivertClose stub_close
#define StartServiceCtrlDispatcherA stub_start_dispatcher
#define RegisterServiceCtrlHandlerExA stub_register_handler
#define SetServiceStatus stub_set_service_status

#endif
