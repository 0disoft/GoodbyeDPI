#ifndef GOODBYEDPI_FAKEPACKETS_H
#define GOODBYEDPI_FAKEPACKETS_H

#include "divert.h"

enum { FAKE_PAYLOAD_LIMIT = 30, FAKE_DEFAULT_RESEND = 1 };

struct packet_sink;

struct fake_payload {
    unsigned char *data;
    size_t size;
};

struct fake_payloads {
    struct fake_payload items[FAKE_PAYLOAD_LIMIT];
    int count;
    int resend;
};

void send_fake_requests(const struct fake_payloads *fakes, const struct packet_sink *sink,
                        PWINDIVERT_ADDRESS address, const char *packet, UINT length,
                        BOOL ipv6, BOOL https, BYTE ttl, BYTE checksum, BYTE seq);
int fake_load_from_hex(struct fake_payloads *fakes, const char *data);
int fake_load_from_sni(struct fake_payloads *fakes, const char *domain_name);
int fake_load_random(struct fake_payloads *fakes, unsigned int count, unsigned int maxsize);
void fake_clear(struct fake_payloads *fakes);

#endif
