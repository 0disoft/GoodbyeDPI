#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "dnsredir.h"
#include "protocol.h"
#include "tls-observer.h"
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

static const char tls_hostname[] = "Sub.Example.Test";

static size_t make_client_hello(uint8_t *hello) {
    const size_t host_length = sizeof(tls_hostname) - 1;
    const uint8_t prefix[52] = {[0] = 22, [1] = 3, [2] = 3, [5] = 1, [9] = 3, [10] = 3,
        [44] = 0, [45] = 2, [46] = 0x13, [47] = 1, [48] = 1, [49] = 0};
    memcpy(hello, prefix, sizeof(prefix));
    const size_t extension_size = 9 + host_length, length = 52 + extension_size;
    set_hello_length(hello, length);
    set16(hello + 50, extension_size);
    set16(hello + 52, 0);
    set16(hello + 54, extension_size - 4);
    set16(hello + 56, extension_size - 6);
    hello[58] = 0;
    set16(hello + 59, host_length);
    memcpy(hello + 61, tls_hostname, host_length);
    return length;
}

static void assert_tls_name(struct tls_hello result) {
    assert(result.state == TLS_HELLO_NAME && result.name.length == sizeof(tls_hostname) - 1);
    assert(!memcmp(result.name.data, tls_hostname, result.name.length));
}

static size_t make_split_hello(uint8_t *split, const uint8_t *hello, size_t length, size_t cut) {
    size_t second = 5 + cut;
    memcpy(split, hello, second);
    set16(split + 3, cut);
    memcpy(split + second, hello, 5);
    set16(split + second + 3, length - second);
    memcpy(split + second + 5, hello + second, length - second);
    return length + 5;
}

static void test_tls(void) {
    uint8_t hello[128];
    size_t length = make_client_hello(hello), extension_size = length - 52;
    set_hello_length(hello, 50);
    assert(tls_classify_hello(hello, 50).state == TLS_HELLO_NO_NAME);
    set_hello_length(hello, length);
    const char other[] = "GET / HTTP/1.1\r\n";
    assert(tls_classify_hello(other, sizeof(other) - 1).state == TLS_NOT_CLIENT_HELLO);

    for (size_t cut = 0; cut < length; ++cut)
        assert(tls_classify_hello(hello, cut).state == TLS_HELLO_INCOMPLETE);
    assert_tls_name(tls_classify_hello(hello, length));

    uint8_t split[128], scratch[128];
    size_t needed;
    // Exercise both a handshake header and a hostname divided between records.
    const size_t cuts[] = {2, 61};
    for (size_t i = 0; i < sizeof(cuts) / sizeof(cuts[0]); ++i) {
        size_t split_length = make_split_hello(split, hello, length, cuts[i]);
        assert(tls_classify_hello(split, split_length).state == TLS_HELLO_INCOMPLETE);
        assert(tls_reassemble_hello(split, split_length - 1, scratch, sizeof(scratch), &needed).state ==
               TLS_HELLO_INCOMPLETE && needed == split_length);
        struct tls_hello joined = tls_reassemble_hello(split, split_length, scratch, sizeof(scratch), &needed);
        assert_tls_name(joined);
        assert(joined.multiple_records);
        split[5 + cuts[i]] = 23; // Application data cannot continue a ClientHello.
        assert(tls_reassemble_hello(split, split_length, scratch, sizeof(scratch), &needed).state ==
               TLS_HELLO_INVALID);
    }

    const uint8_t ech[] = {0xfe, 0x0d, 0, 10, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0};
    memcpy(hello + length, ech, sizeof(ech));
    set16(hello + 50, extension_size + sizeof(ech));
    set_hello_length(hello, length + sizeof(ech));
    struct tls_hello encrypted = tls_classify_hello(hello, length + sizeof(ech));
    assert_tls_name(encrypted);
    assert(encrypted.ech);
    set16(hello + 50, extension_size);
    set_hello_length(hello, length);

    ++hello[60]; // The name cannot extend beyond its declared vector.
    assert(tls_classify_hello(hello, length).state == TLS_HELLO_INVALID);
    --hello[60];
    memcpy(hello + length, hello + 52, extension_size);
    set16(hello + 50, 2 * extension_size);
    set_hello_length(hello, length + extension_size);
    assert(tls_classify_hello(hello, length + extension_size).state == TLS_HELLO_INVALID);
}

static void test_tls_observer(void) {
    struct tls_observer observer;
    assert(tls_observer_init(&observer));
    struct tls_flow_key key = {.interface_index = 1};
    uint8_t bytes[128];
    size_t length = make_client_hello(bytes);
    struct tls_hello result;
    const uint32_t base = UINT32_MAX - 12;

    for (unsigned int family = 4; family <= 6; family += 2) {
        key.endpoints[0] = (uint8_t)family;
        tls_observer_syn_ack(&observer, &key, base, 1);
        assert(!tls_observer_segment(&observer, &key, base + 19, bytes + 19, length - 19, 2, &result));
        assert(!tls_observer_segment(&observer, &key, base + 19, bytes + 19, length - 19, 3, &result));
        assert(tls_observer_segment(&observer, &key, base, bytes, 19, 4, &result));
        assert_tls_name(result);
        assert(!tls_observer_segment(&observer, &key, base, bytes, length, 5, &result));
    }
    assert(observer.counts.reassembled == 2);

    key.interface_index = 2;
    assert(!tls_observer_segment(&observer, &key, base, bytes, 15, 10, &result));
    uint8_t different = 0;
    assert(tls_observer_segment(&observer, &key, base, &different, 1, 11, &result));
    assert(result.state == TLS_HELLO_INVALID);

    key.interface_index = 3;
    assert(!tls_observer_segment(&observer, &key, base, bytes, 15, 20, &result));
    tls_observer_syn_ack(&observer, &key, base, 20 + TLS_OBSERVER_MS);
    assert(observer.counts.expired == 1);

    key.interface_index = 4;
    set16(bytes + 3, TLS_OBSERVER_BYTES);
    assert(!tls_observer_segment(&observer, &key, base, bytes, 15, 20 + TLS_OBSERVER_MS, &result));
    assert(observer.counts.limited == 1);

    for (uint32_t i = 30; i < 30 + TLS_OBSERVER_FLOWS + 1; ++i) {
        key.interface_index = i;
        tls_observer_syn_ack(&observer, &key, base, 21 + TLS_OBSERVER_MS);
    }
    assert(observer.counts.capacity > 0);
    assert(observer.counts.incomplete == 2);
    tls_observer_release(&observer);
}

static void test_tls_observer_initial_prefix(void) {
    struct tls_observer observer;
    assert(tls_observer_init(&observer));
    struct tls_flow_key key = {.interface_index = 1};
    uint8_t bytes[128];
    size_t length = make_client_hello(bytes);
    struct tls_hello result;

    assert(!tls_observer_segment(&observer, &key, 100, bytes, 19, 1, &result));
    assert(tls_observer_segment(&observer, &key, 118, bytes + 18, length - 18, 2, &result));
    assert_tls_name(result);
    assert(observer.counts.reassembled == 1);

    key.interface_index = 2;
    assert(!tls_observer_segment(&observer, &key, 100, bytes, 19, 3, &result));
    uint8_t conflict = bytes[18] ^ 1;
    assert(tls_observer_segment(&observer, &key, 118, &conflict, 1, 4, &result));
    assert(result.state == TLS_HELLO_INVALID);
    tls_observer_release(&observer);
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
    test_tls_observer();
    test_tls_observer_initial_prefix();
    puts("Tracker, IPv4/IPv6 DNS and TCP, HTTP and TLS tests passed.");
    return 0;
}
