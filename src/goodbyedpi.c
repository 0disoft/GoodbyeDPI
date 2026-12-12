/* GoodbyeDPI application entry point and WinDivert receive loop. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "config.h"
#include "goodbyedpi.h"
#include "packet.h"
#include "policy.h"
#include "policy-reload.h"
#include "runtime.h"
#include "service.h"
#include "status.h"
#include "version.h"

static bool emit_packet(void *context, const void *buffer, UINT length, const WINDIVERT_ADDRESS *address) {
    return runtime_send(context, buffer, length, address);
}

static int run_packets(struct runtime *runtime, struct packet_engine *engine, bool snapshots, SRWLOCK *policy_lock) {
    const struct packet_sink sink = {.context = runtime, .send = emit_packet};
    uint64_t next_snapshot = snapshots ? GetTickCount64() + 1000 : 0;
    bool timed = engine->dns.capacity || engine->tcp.capacity || engine->tls.capture || snapshots || policy_lock;
    char packet[MAX_PACKET_SIZE];
    while (!runtime_stopping(runtime)) {
        WINDIVERT_ADDRESS address;
        UINT length;
        if (!runtime_recv(runtime, packet, sizeof(packet), &length, &address)) {
            DWORD error = GetLastError();
            if (runtime_stopping(runtime))
                break;
            if (policy_lock)
                AcquireSRWLockExclusive(policy_lock);
            runtime->last_error = error;
            runtime->error_stage = STATUS_ERROR_RECEIVE;
            if (policy_lock)
                ReleaseSRWLockExclusive(policy_lock);
            fprintf(stderr, "WinDivert receive failed (Windows error %lu).\n",
                    (unsigned long)error);
            return ERROR_DRIVER_RECV;
        }

        if (policy_lock)
            AcquireSRWLockExclusive(policy_lock);
        uint64_t now = timed ? GetTickCount64() : 0;
        enum packet_decision decision = packet_process(engine, &sink, packet, length, &address, now);
        if (decision != PACKET_CONSUMED) {
            // Evaluation is complete. Only the receive thread owns these bytes and
            // the service keeps its filter open until the receive loop returns.
            if (policy_lock)
                ReleaseSRWLockExclusive(policy_lock);
            if (decision == PACKET_FORWARD_UPDATED)
                divert.calc_checksums(packet, length, &address, 0);
            struct send_result sent = runtime_transmit(runtime, packet, length, &address);
            if (policy_lock)
                AcquireSRWLockExclusive(policy_lock);
            runtime_record_send(runtime, sent);
        }
        if (runtime->publish_status) {
            ++runtime->received;
            runtime->consumed += decision == PACKET_CONSUMED;
            if (snapshots && now >= next_snapshot) {
                status_writer_offer(runtime);
                next_snapshot = now + 1000;
            }
        }
        if (policy_lock)
            ReleaseSRWLockExclusive(policy_lock);
    }
    return 0;
}

int app_run(int argc, char *argv[], struct runtime *runtime, void (*ready)(void *), void *context) {
    struct app_config portable = {0};
    struct app_config *config = &portable;
    struct policy_set *policy = NULL;
    struct packet_engine engine = {0};
    struct policy_reload reload = {0};
    struct domain_pool domains = {0};
    bool managed = argc == 2 && !strcmp(argv[1], MANAGED_SERVICE_OPTION);
    char policy_file[MAX_PATH];
    int code = 0;
    if (managed && (!runtime->publish_status || !deployment_read_service(&runtime->deployment, NULL) ||
                    !deployment_policy_path(&runtime->deployment, policy_file, sizeof(policy_file)))) {
        fputs("The managed service activation does not match this executable.\n", stderr);
        return ERROR_CONFIG;
    }
    status_publish(runtime, STATUS_STARTING, 0);
    if (managed) {
        policy = calloc(1, sizeof(*policy));
        if (policy) {
            config = &policy->base;
            code = policy_load(policy, policy_file);
            runtime->policy_valid = code == 0;
            runtime->policy_rules = (uint32_t)(policy->count + (policy->imported_profile[0] != '\0'));
            runtime->policy_settings = compatibility_capture(config);
            memcpy(runtime->profile, policy->imported_profile, sizeof(runtime->profile));
        } else {
            code = ERROR_CONFIG;
        }
    } else {
        code = config_load(config, argc, argv);
        memcpy(runtime->profile, config->profile, sizeof(config->profile));
    }
    if (code) {
        runtime->error_stage = STATUS_ERROR_CONFIG;
        goto finished;
    }
    if (config->command == CONFIG_HELP) {
        config_print_help();
        goto finished;
    }
    if (config->command == CONFIG_VERSION) {
        puts(GOODBYEDPI_VERSION);
        goto finished;
    }
    if (config->command == CONFIG_LIST_PROFILES)
        goto finished;
    if (config->command == CONFIG_PREVIEW) {
        config_print_preview(config);
        goto finished;
    }

    printf("GoodbyeDPI " GOODBYEDPI_VERSION "\n");
    config_print(config);
    if (config->command == CONFIG_CHECK) {
        puts("Configuration is valid.");
        goto finished;
    }

    if (!packet_engine_init(&engine, config)) {
        fputs("Could not allocate connection tracking tables.\n", stderr);
        code = ERROR_CONFIG;
        runtime->error_stage = STATUS_ERROR_TRACKER;
        goto finished;
    }
    engine.policy = policy;
    if (engine.tls.capture)
        runtime->tls_observation = &engine.tls.counts;

    puts("Opening filters.");
    code = runtime_open(runtime, config);
    if (code)
        runtime->error_stage = STATUS_ERROR_FILTER;
    if (code || runtime_stopping(runtime))
        goto finished;

    if (config->debug_exit) {
        puts("Filter check finished.");
        goto finished;
    }

    if (config->do_dnsv4_redirect || config->do_dnsv6_redirect)
        flush_dns_cache();

    puts("Filters active. GoodbyeDPI is running.");
    status_publish(runtime, STATUS_READY, 0);
    if (!managed)
        status_publish_compatibility(runtime, config);
    bool snapshots = status_writer_start(runtime);
    if (policy && !policy->imported_profile[0]) {
        if (!snapshots || !policy_reload_start(&reload, runtime, policy, &domains)) {
            fputs("Cannot start managed policy monitoring.\n", stderr);
            runtime->error_stage = STATUS_ERROR_TRACKER;
            code = ERROR_CONFIG;
            goto finished;
        }
        engine.policy_flows = &reload.flows;
    }
    if (ready)
        ready(context);
    code = run_packets(runtime, &engine, snapshots, reload.worker ? &reload.lock : NULL);
    if (!runtime->publish_status && runtime->tls_observation) {
        char summary[512];
        status_format_tls(summary, sizeof(summary), runtime->tls_observation);
        fputs(summary, stdout);
    }

finished:
    policy_reload_stop(&reload);
    runtime_close(runtime);
    status_writer_stop(runtime);
    status_publish(runtime, code ? STATUS_FAILED : STATUS_STOPPED, code);
    runtime->tls_observation = NULL;
    packet_engine_release(&engine);
    if (policy) {
        policy_release(policy);
        free(policy);
    } else {
        config_release(&portable);
    }
    return code;
}

static struct runtime console_runtime = { .lock = SRWLOCK_INIT };

static BOOL WINAPI console_control(DWORD event) {
    if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT)
        return FALSE;
    runtime_request_stop(&console_runtime);
    return TRUE;
}

static void cancel_console_selection(void) {
    CONSOLE_SELECTION_INFO selection;
    if (GetConsoleSelectionInfo(&selection) && (selection.dwFlags & CONSOLE_SELECTION_IN_PROGRESS)) {
        HWND window = GetConsoleWindow();
        if (window)
            PostMessageW(window, WM_KEYDOWN, VK_ESCAPE, 1);
    }
}

static int run_application(int argc, char *argv[]) {
    SetDllDirectoryA("");
    SetSearchPathMode(BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE | BASE_SEARCH_PATH_PERMANENT);
    if (argc == 2 && !strcmp(argv[1], BUILTIN_PROFILES_OPTION))
        return config_print_builtin_profiles();
    if (!divert_load()) {
        fputs("Cannot load a compatible WinDivert.dll beside goodbyedpi.exe.\n", stderr);
        return ERROR_DRIVER_OPEN;
    }
    if (argc > 1 && policy_is_command(argv[1]))
        return policy_check_command(argc, argv);

    // A staged update must validate while the installed service is still running.
    if (argc > 1 && (!strcmp(argv[1], "--check-config") || !strcmp(argv[1], CONFIG_PREVIEW_OPTION) ||
                     !strcmp(argv[1], CONFIG_PREVIEW_JSON_OPTION) ||
                     !strcmp(argv[1], "--list-profiles") || !strcmp(argv[1], "--version") ||
                     !strcmp(argv[1], "--help") || !strcmp(argv[1], "-h")))
        return app_run(argc, argv, &console_runtime, NULL, NULL);

    int code;
    if (service_try_run(argc, argv, &code))
        return code;

    if (!SetConsoleCtrlHandler(console_control, TRUE)) {
        fprintf(stderr, "Could not register console control handler (Windows error %lu).\n",
                (unsigned long)GetLastError());
        return ERROR_SERVICE;
    }
    code = app_run(argc, argv, &console_runtime, NULL, NULL);
    SetConsoleCtrlHandler(console_control, FALSE);
    return code;
}

int main(int argc, char *argv[]) {
    // Quick Edit can block console output before WinDivert filters are opened.
    // Open the attached console even when stdin is redirected.
    HANDLE input = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, 0, NULL);
    DWORD mode;
    bool quick_edit_disabled = input != INVALID_HANDLE_VALUE && GetConsoleMode(input, &mode) &&
                               (mode & ENABLE_QUICK_EDIT_MODE) &&
                               SetConsoleMode(input, (mode | ENABLE_EXTENDED_FLAGS) & ~(DWORD)ENABLE_QUICK_EDIT_MODE);
    // Disabling Quick Edit leaves any existing selection in progress.
    if (input != INVALID_HANDLE_VALUE)
        cancel_console_selection();

    int code = run_application(argc, argv);

    if (quick_edit_disabled && GetConsoleMode(input, &mode))
        SetConsoleMode(input, mode | ENABLE_EXTENDED_FLAGS | ENABLE_QUICK_EDIT_MODE);
    if (input != INVALID_HANDLE_VALUE)
        CloseHandle(input);
    return code;
}
