#ifndef GOODBYEDPI_DIVERT_H
#define GOODBYEDPI_DIVERT_H

#include <stdbool.h>
#include <winsock2.h>
#include "windivert.h"

#define DIVERT_FUNCTIONS(X) \
    X(open, WinDivertOpen) \
    X(recv, WinDivertRecv) \
    X(send, WinDivertSend) \
    X(shutdown, WinDivertShutdown) \
    X(close, WinDivertClose) \
    X(parse_packet, WinDivertHelperParsePacket) \
    X(calc_checksums, WinDivertHelperCalcChecksums) \
    X(compile_filter, WinDivertHelperCompileFilter)

struct divert_api {
#define DECLARE_DIVERT_FUNCTION(member, symbol) __typeof__(&symbol) member;
    DIVERT_FUNCTIONS(DECLARE_DIVERT_FUNCTION)
#undef DECLARE_DIVERT_FUNCTION
};

extern struct divert_api divert;
bool divert_load(void);

#endif
