#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "dnsredir.h"
#include "protocol.h"
#include "ttltrack.h"

static void test_bounded_tracker(void) {
    struct tracker table = {0};
    unsigned int value = 0;
    assert(tracker_init(&table, TRACKER_WAYS, 1, sizeof(value)));
    for (uint8_t key = 0; key < TRACKER_WAYS; ++key) {
        value = key;
        assert(tracker_store(&table, &key, 1, 0, 10, &value));
    }
    uint8_t extra = TRACKER_WAYS;
    assert(!tracker_store(&table, &extra, 1, 9, 10, &value));
    for (uint8_t key = 0; key < TRACKER_WAYS; ++key) {
        assert(tracker_lookup(&table, &key, 1, 9, &value, false));
        assert(value == key);
    }
    uint8_t first = 0;
    assert(tracker_lookup(&table, &first, 1, 9, &value, true));
    assert(!tracker_lookup(&table, &first, 1, 9, &value, false));
    uint8_t last = TRACKER_WAYS - 1;
    assert(tracker_lookup(&table, &last, 1, 9, &value, false) && value == last);
    assert(tracker_store(&table, &extra, 1, 9, 10, &value));
    uint8_t expired = 1;
    assert(!tracker_lookup(&table, &expired, 1, 10, &value, false));
    assert(tracker_store(&table, &expired, 1, 10, 10, &value));
    tracker_release(&table);
}

static struct endpoint make_endpoint(bool ipv6, uint8_t suffix, uint16_t port) {
    uint8_t address[16] = {192, 0, 2, suffix};
    if (ipv6) {
        memset(address, 0, sizeof(address));
        address[0] = 0x20;
        address[1] = 0x01;
        address[2] = 0x0d;
        address[3] = 0xb8;
        address[15] = suffix;
    }
    return endpoint_make(address, port, ipv6);
}

enum { DNS_QUESTION_SIZE = 24 };

static void dns_message(uint8_t message[DNS_QUESTION_SIZE], uint8_t id, uint8_t label, bool reply) {
    const uint8_t question[] = {0xab, id, reply ? 0x81 : 0x01, reply ? 0x80 : 0,
        0, 1, 0, 0, 0, 0, 0, 0, 1, label, 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1};
    memcpy(message, question, sizeof(question));
}

static void test_dns(bool ipv6) {
    struct tracker table = {0};
    struct endpoint client = make_endpoint(ipv6, 1, 53001);
    struct endpoint first = make_endpoint(ipv6, 2, 53);
    struct endpoint second = make_endpoint(ipv6, 3, 53);
    struct endpoint resolver = make_endpoint(ipv6, 4, 5353);
    struct endpoint wrong_port = resolver, original;
    ++wrong_port.port;
    uint8_t message[DNS_QUESTION_SIZE];

    assert(dns_tracker_init(&table, TRACKER_WAYS));
    dns_message(message, 1, 'A', false);
    assert(dns_track_query(&table, ipv6, &client, &first, &resolver, message, sizeof(message), 1) == DNS_REDIRECT);
    dns_message(message, 2, 'a', false);
    assert(dns_track_query(&table, ipv6, &client, &second, &resolver, message, sizeof(message), 2) == DNS_REDIRECT);
    dns_message(message, 1, 'b', false);
    assert(dns_track_query(&table, ipv6, &client, &second, &resolver, message, sizeof(message), 3) == DNS_REDIRECT);

    dns_message(message, 2, 'A', true);
    assert(!dns_track_reply(&table, ipv6, &client, &wrong_port, &resolver, message, sizeof(message), 4, &original));
    assert(!dns_track_reply(&table, !ipv6, &client, &resolver, &resolver, message, sizeof(message), 4, &original));
    message[23] = 2; // Same transaction and name, different class.
    assert(!dns_track_reply(&table, ipv6, &client, &resolver, &resolver, message, sizeof(message), 4, &original));
    message[23] = 1;
    assert(dns_track_reply(&table, ipv6, &client, &resolver, &resolver, message, sizeof(message), 4, &original));
    assert(endpoint_equal(&original, &second));
    assert(!dns_track_reply(&table, ipv6, &client, &resolver, &resolver, message, sizeof(message), 4, &original));

    dns_message(message, 1, 'b', true);
    assert(dns_track_reply(&table, ipv6, &client, &resolver, &resolver, message, sizeof(message), 5, &original));
    assert(endpoint_equal(&original, &second));
    dns_message(message, 1, 'a', true);
    assert(!dns_track_reply(&table, ipv6, &client, &resolver, &resolver, message, sizeof(message) - 1, 5, &original));
    assert(dns_track_reply(&table, ipv6, &client, &resolver, &resolver, message, sizeof(message), 5, &original));
    assert(endpoint_equal(&original, &first));

    dns_message(message, 3, 'c', false);
    assert(dns_track_query(&table, ipv6, &client, &first, &resolver, message, sizeof(message) - 1, 5) == DNS_FORWARD);
    message[12] = 0xc0;
    assert(dns_track_query(&table, ipv6, &client, &first, &resolver, message, sizeof(message), 5) == DNS_FORWARD);
    dns_message(message, 3, 'c', false);
    assert(dns_track_query(&table, ipv6, &client, &first, &resolver, message, sizeof(message), 5) == DNS_REDIRECT);
    assert(dns_track_query(&table, ipv6, &client, &first, &resolver, message, sizeof(message), 6) == DNS_REDIRECT);
    assert(dns_track_query(&table, ipv6, &client, &second, &resolver, message, sizeof(message), 7) == DNS_UNTRACKED);
    dns_message(message, 3, 'c', true);
    assert(!dns_track_reply(&table, ipv6, &client, &resolver, &resolver, message, sizeof(message), 8, &original));

    dns_message(message, 4, 'd', false);
    assert(dns_track_query(&table, ipv6, &client, &resolver, &resolver, message, sizeof(message), 8) == DNS_FORWARD);
    dns_message(message, 4, 'd', true);
    assert(!dns_track_reply(&table, ipv6, &client, &resolver, &resolver, message, sizeof(message), 9, &original));
    dns_message(message, 5, 'e', false);
    assert(dns_track_query(&table, ipv6, &client, &first, &resolver, message, sizeof(message), 10) == DNS_REDIRECT);
    dns_message(message, 5, 'e', true);
    assert(!dns_track_reply(&table, ipv6, &client, &resolver, &resolver, message, sizeof(message), 30010, &original));

    for (uint8_t id = 10; id < 10 + TRACKER_WAYS; ++id) {
        dns_message(message, id, 'a', false);
        assert(dns_track_query(&table, ipv6, &client, &first, &resolver, message, sizeof(message), 60000) == DNS_REDIRECT);
    }
    dns_message(message, 99, 'z', false);
    assert(dns_track_query(&table, ipv6, &client, &first, &resolver, message, sizeof(message), 60000) == DNS_UNTRACKED);
    tracker_release(&table);
}

static void test_tcp(bool ipv6) {
    struct tracker table = {0};
    struct endpoint client = make_endpoint(ipv6, 10, 50001);
    struct endpoint first = make_endpoint(ipv6, 11, 443);
    struct endpoint second = make_endpoint(ipv6, 11, 8443);
    uint8_t ttl;
    assert(tcp_tracker_init(&table, TRACKER_WAYS));
    assert(tcp_track_synack(&table, ipv6, &first, &client, 60, 8));
    assert(tcp_track_synack(&table, ipv6, &second, &client, 62, 9));
    assert(!tcp_track_take(&table, ipv6, &first, &client, 10, &ttl));
    assert(!tcp_track_take(&table, !ipv6, &client, &first, 10, &ttl));
    assert(tcp_track_take(&table, ipv6, &client, &second, 10, &ttl) && ttl == 62);
    assert(!tcp_track_take(&table, ipv6, &client, &second, 11, &ttl));
    assert(!tcp_track_take(&table, ipv6, &client, &first, 30008, &ttl));
    tracker_release(&table);
}

static void test_tracker_buckets(size_t buckets) {
    struct tracker table = {0};
    assert(tracker_init(&table, buckets * TRACKER_WAYS, 64, 1));
    uint8_t input[65] = {0};
    uint8_t *key = input + 1;
    for (size_t length = 1; length <= 64; ++length) {
        key[length / 2] ^= (uint8_t)length;
        uint32_t hash = UINT32_C(2166136261);
        for (size_t i = 0; i < length; ++i)
            hash = (hash ^ key[i]) * UINT32_C(16777619);
        struct tracker_slot slot = tracker_probe(&table, key, length, 1, NULL);
        assert(!slot.found && slot.index == hash % buckets * TRACKER_WAYS);
    }
    tracker_release(&table);
}

static void test_http(void) {
    const char fields[] = "GET / HTTP/1.1\r\nhOsT:\t Sub.Example.Test:80\r\n\r\nHost: body.test\r\n";
    const char body[] = "POST / HTTP/1.1\r\nFoo: bar\r\n\r\nHost: body.test\r\n";
    const char duplicate[] = "GET / HTTP/1.1\r\nHost: a.test\r\nHOST: b.test\r\n\r\n";
    const char incomplete[] = "GET / HTTP/1.1\r\nHost: example.test\r";
    struct http_field field;
    assert(http_find_field(fields, sizeof(fields) - 1, "Host", &field) == PARSE_FOUND);
    assert(field.value.length == strlen("Sub.Example.Test:80"));
    assert(!memcmp(field.value.data, "Sub.Example.Test:80", field.value.length));
    assert(http_find_field(body, sizeof(body) - 1, "Host", &field) == PARSE_ABSENT);
    assert(http_find_field(duplicate, sizeof(duplicate) - 1, "Host", &field) == PARSE_INVALID);
    assert(http_find_field(incomplete, sizeof(incomplete) - 1, "Host", &field) == PARSE_INCOMPLETE);
}

static void set16(uint8_t *p, size_t n) {
    p[0] = (uint8_t)(n >> 8);
    p[1] = (uint8_t)n;
}

static void set_hello_length(uint8_t *hello, size_t length) {
    set16(hello + 3, length - 5);
    set16(hello + 7, length - 9);
}

static void test_tls(void) {
    static const char hostname[] = "Sub.Example.Test";
    const size_t host_length = sizeof(hostname) - 1;
    uint8_t hello[128] = {[0] = 22, [1] = 3, [2] = 3, [5] = 1, [9] = 3, [10] = 3,
        [44] = 0, [45] = 2, [46] = 0x13, [47] = 1, [48] = 1, [49] = 0};
    const size_t extension_size = 9 + host_length, length = 52 + extension_size;
    struct text_span host;

    set_hello_length(hello, 50); // ClientHello with no extensions.
    assert(tls_find_sni(hello, 50, &host) == PARSE_ABSENT);
    set_hello_length(hello, length);
    set16(hello + 50, extension_size);
    set16(hello + 54, extension_size - 4);
    set16(hello + 56, extension_size - 6);
    set16(hello + 59, host_length);
    memcpy(hello + 61, hostname, host_length);

    for (size_t cut = 0; cut < length; ++cut)
        assert(tls_find_sni(hello, cut, &host) == PARSE_INCOMPLETE);
    assert(tls_find_sni(hello, length, &host) == PARSE_FOUND);
    assert(host.length == host_length && !memcmp(host.data, hostname, host_length));

    ++hello[60]; // The name cannot extend beyond its declared vector.
    assert(tls_find_sni(hello, length, &host) == PARSE_INVALID);
    --hello[60];
    memcpy(hello + length, hello + 52, extension_size);
    set16(hello + 50, 2 * extension_size);
    set_hello_length(hello, length + extension_size);
    assert(tls_find_sni(hello, length + extension_size, &host) == PARSE_INVALID);
}

static void test_auto_ttl(void) {
    assert(tcp_get_auto_ttl(61, 1, 4, 3, 10) == 2);
    assert(tcp_get_auto_ttl(125, 1, 4, 3, 10) == 2);
    assert(tcp_get_auto_ttl(55, 1, 20, 3, 10) == 0);
    assert(tcp_get_auto_ttl(49, 1, 20, 3, 10) == 0);
    assert(tcp_get_auto_ttl(62, 1, 4, 3, 10) == 0);
    assert(tcp_get_auto_ttl(50, 1, 4, 3, 5) == 5);
}

int main(void) {
    test_bounded_tracker();
    test_tracker_buckets(7);
    test_tracker_buckets(8);
    test_dns(false);
    test_dns(true);
    test_tcp(false);
    test_tcp(true);
    test_auto_ttl();
    test_http();
    test_tls();
    puts("Tracker, IPv4/IPv6 DNS and TCP, HTTP and TLS tests passed.");
    return 0;
}
