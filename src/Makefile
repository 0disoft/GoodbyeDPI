ifndef MSYSTEM
	CPREFIX = x86_64-w64-mingw32-
endif

WINDIVERTHEADERS = ../../../include
MINGWLIB = /usr/x86_64-w64-mingw32/lib/

TARGET = goodbyedpi.exe
CONTROL = goodbyedpi-control.exe
# Linking SSP does not work for some reason, the executable doesn't start.
LIBS = -lws2_32 -l:libssp.a
CC = $(CPREFIX)gcc

CCWINDRES = $(CPREFIX)windres
ifeq (, $(shell which $(CPREFIX)windres))
	CCWINDRES = windres
endif

CFLAGS = -std=c17 -pie -fPIE -pipe -I$(WINDIVERTHEADERS) \
         -O2 -D_FORTIFY_SOURCE=2 -fstack-protector \
         -Wall -Wextra -Wpedantic -Wformat=2 -Wformat-overflow=2 -Wformat-truncation=2 \
         -Wformat-security -Wno-format-nonliteral -Wshadow -Wstrict-aliasing=1 \
         -Wnull-dereference -Warray-bounds=2 -Wimplicit-fallthrough=3 \
         -Wstringop-overflow=4 \
         -Wformat-signedness -Wstrict-overflow=2 -Wcast-align=strict \
         -Wfloat-equal -Wcast-align -Wsign-conversion \
         #-fstack-protector-strong
LDFLAGS = -fstack-protector -Wl,-O1,-pie,--dynamicbase,--nxcompat,--sort-common,--as-needed \
-Wl,--disable-auto-image-base

ifdef BIT64
	LDFLAGS += -Wl,--high-entropy-va -Wl,--pic-executable,-e,mainCRTStartup
else
	CFLAGS += -m32
	LDFLAGS += -Wl,--pic-executable,-e,_mainCRTStartup -m32
endif

.PHONY: default all test-exe core-test packet-benchmark service-load-test probe-report-test clean

default: $(TARGET) $(CONTROL)
all: default

test-exe: goodbyedpi-test.exe
packet-benchmark: goodbyedpi-benchmark.exe
service-load-test: goodbyedpi-load-test.exe
probe-report-test: goodbyedpi-probe-report-test.exe

HOST_CC ?= cc
HOST_CFLAGS ?= -O2 -std=c17 -Wall -Wextra -Werror
CORE_TEST_SOURCES = ../tests/core.c protocol.c tls-observer.c dnsredir.c ttltrack.c tracker.c

core-test: goodbyedpi-core-test
	./goodbyedpi-core-test

CONFIG_OBJECTS = config.o config-preview.o capture-filters.o profile.o utils/repl_str.o \
                 divert.o windows-library.o fakepackets.o protocol.o blackwhitelist.o
CONTROL_SOURCES = control.c dashboard.c policy-editor.c control-status.c service-state.c setup.c diagnostics.c managed-profiles.c probe-batch.c probe.c probe-dialog.c probe-report.c
CONTROL_OBJECTS = $(CONTROL_SOURCES:.c=.o) compatibility.o deployment.o policy.o json.o status-record.o control-rc.o $(CONFIG_OBJECTS)
OBJECTS = $(patsubst %.c, %.o, $(filter-out $(CONTROL_SOURCES),$(wildcard *.c utils/*.c))) goodbyedpi-rc.o
HEADERS = $(wildcard *.h utils/*.h)
TEST_OBJECTS = $(filter-out goodbyedpi.o goodbyedpi-rc.o service.o status.o,$(OBJECTS)) \
               goodbyedpi-test.o service-test.o status-test.o windows-stubs.o

runtime-load-test.o: runtime.c $(HEADERS)
	$(CC) $(CFLAGS) -DGOODBYEDPI_LOAD_FIXTURE -c $< -o $@

goodbyedpi-load-test.exe: $(filter-out runtime.o,$(OBJECTS)) runtime-load-test.o Makefile
	$(CC) $(filter %.o,$^) $(LDFLAGS) $(LIBS) -s -o $@

goodbyedpi-core-test: $(CORE_TEST_SOURCES) $(HEADERS)
	$(HOST_CC) $(HOST_CFLAGS) -I. $(CORE_TEST_SOURCES) -lm -o $@

goodbyedpi-probe-report-test.exe: ../tests/probe-report.c probe-report.o probe.o service-state.o status-record.o json.o $(HEADERS) Makefile
	$(CC) $(CFLAGS) -I. $(filter %.c %.o,$^) $(LDFLAGS) -lwinhttp -lole32 $(LIBS) -o $@

goodbyedpi-benchmark.exe: ../tests/packet-benchmark.c ../tests/driver-tcp-benchmark.c $(HEADERS) divert.o windows-library.o runtime.o \
                         packet.o fakepackets.o protocol.o tls-observer.o ttltrack.o dnsredir.o tracker.o blackwhitelist.o \
                         config.o capture-filters.o profile.o policy.o policy-flows.o compatibility.o json.o utils/repl_str.o
	$(CC) $(CFLAGS) -I. $(filter %.c %.o,$^) $(LDFLAGS) $(LIBS) -lpsapi -o $@

%.o: %.c $(HEADERS)
	$(CC) $(CFLAGS) -c $< -o $@

goodbyedpi-test.o: goodbyedpi.c ../tests/windows-stubs.h $(HEADERS)
	$(CC) $(CFLAGS) -DAPP_TEST_APIS -Ddivert_load=stub_divert_load -Dflush_dns_cache=stub_flush_dns_cache \
	      -include ../tests/windows-stubs.h -c $< -o $@

service-test.o: service.c ../tests/windows-stubs.h $(HEADERS)
	$(CC) $(CFLAGS) -include ../tests/windows-stubs.h -c $< -o $@

status-test.o: status.c ../tests/windows-stubs.h $(HEADERS)
	$(CC) $(CFLAGS) -DSTATUS_TEST_APIS -Dstatus_publish=stubbed_status_publish \
	      -include ../tests/windows-stubs.h -c $< -o $@

windows-stubs.o: ../tests/windows-stubs.c ../tests/windows-stubs.h $(HEADERS)
	$(CC) $(CFLAGS) -c $< -o $@

goodbyedpi-test.exe: $(TEST_OBJECTS)
	$(CC) $(TEST_OBJECTS) $(LDFLAGS) $(LIBS) -o $@

goodbyedpi-rc.o: goodbyedpi-rc.rc goodbyedpi.exe.manifest version.h icon.ico
	$(CCWINDRES) goodbyedpi-rc.rc goodbyedpi-rc.o

control-rc.o: goodbyedpi-rc.rc control.exe.manifest version.h probe-dialog.h dashboard.h dashboard.rc icon.ico
	$(CCWINDRES) -D APP_CONTROL goodbyedpi-rc.rc control-rc.o

$(CONTROL): $(CONTROL_OBJECTS) Makefile
	$(CC) $(filter %.o,$^) $(LDFLAGS) -mwindows -ladvapi32 -lshell32 -lversion -lcomctl32 -lcomdlg32 -lgdi32 -lwinhttp -lole32 $(LIBS) -s -o $@

.PRECIOUS: $(TARGET) $(OBJECTS)

$(TARGET): $(OBJECTS)
	$(CC) $(OBJECTS) $(LDFLAGS) $(LIBS) -s -o $@

clean:
	-rm -f *.o utils/*.o
	-rm -f $(TARGET) $(CONTROL) goodbyedpi-test.exe goodbyedpi-core-test goodbyedpi-benchmark.exe goodbyedpi-load-test.exe goodbyedpi-probe-report-test.exe
