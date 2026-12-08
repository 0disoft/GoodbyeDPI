#ifndef GOODBYEDPI_COMPATIBILITY_H
#define GOODBYEDPI_COMPATIBILITY_H

#include <stdint.h>

struct compatibility_settings {
    uint32_t flags;
    uint32_t http_bytes, persistent_http_bytes, https_bytes, max_payload;
    uint32_t include_count, exclude_count, custom_payload_count;
    uint32_t fake_ttl, fake_min_hops, fake_resend, auto_ttl_first, auto_ttl_second, auto_ttl_max;
};

struct app_config;
struct compatibility_settings compatibility_capture(const struct app_config *config);
void compatibility_write_json(const struct compatibility_settings *settings);

#endif
