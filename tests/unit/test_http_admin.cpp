#include <string>

#include "http_admin.hpp"
#include "metrics.hpp"
#include "test_harness.hpp"

VELADNS_TEST(http_admin_parser_rfc_checks) {
    veladns::http_request_head head;

    // Incomplete head -> need_input.
    ASSERT_EQ(veladns::parse_http_request_head("GET /metrics HTTP/1.1\r\nHost: x\r\n", head), veladns::http_parse_status::need_input);

    // Valid GET with query string.
    ASSERT_EQ(veladns::parse_http_request_head("GET /metrics?format=prom HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", head), veladns::http_parse_status::complete);
    ASSERT_EQ(head.method_, std::string("GET"));
    ASSERT_EQ(head.path_, std::string("/metrics"));

    // Bare LF must be rejected (RFC 9112).
    ASSERT_EQ(veladns::parse_http_request_head("GET /metrics HTTP/1.1\nHost: x\n\n", head), veladns::http_parse_status::bad_request);

    // Embedded NUL must be rejected.
    std::string with_nul = "GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n";
    with_nul[6] = '\0';
    ASSERT_EQ(veladns::parse_http_request_head(with_nul, head), veladns::http_parse_status::bad_request);

    // Oversize head rejected without unbounded buffering.
    const std::string huge(veladns::max_admin_http_head_bytes + 64, 'a');
    ASSERT_EQ(veladns::parse_http_request_head(huge, head), veladns::http_parse_status::header_too_large);
}

VELADNS_TEST(http_admin_dispatch_endpoints) {
    veladns::metrics_registry reg;
    reg.doh_bridge_up_ = true;
    reg.unbound_secure_up_ = true;
    reg.unbound_recursive_up_ = true;
    reg.inc_decision(veladns::decision_kind::hosts);
    reg.inc_decision(veladns::decision_kind::direct);
    reg.inc_decision(veladns::decision_kind::direct);
    reg.inc_decision(veladns::decision_kind::realip);
    reg.inc_decision(veladns::decision_kind::secure_listener_rejected_private);

    veladns::http_request_head req{"GET", "/metrics", "/metrics"};
    const std::string prom = veladns::dispatch_admin_http(req, reg);
    ASSERT_TRUE(prom.find("HTTP/1.1 200 OK\r\n") == 0);
    ASSERT_TRUE(prom.find("veladns_decisions_total{decision=\"hosts\"} 1\n") != std::string::npos);
    ASSERT_TRUE(prom.find("veladns_decisions_total{decision=\"direct\"} 2\n") != std::string::npos);
    ASSERT_TRUE(prom.find("veladns_decisions_total{decision=\"realip\"} 1\n") != std::string::npos);
    ASSERT_TRUE(prom.find("veladns_decisions_total{decision=\"secure_listener_rejected_private\"} 1\n") != std::string::npos);

    req = {"GET", "/readyz", "/readyz"};
    const std::string ready = veladns::dispatch_admin_http(req, reg);
    ASSERT_TRUE(ready.find("HTTP/1.1 200 OK\r\n") == 0);
    ASSERT_TRUE(ready.find("\r\n\r\nok\n") != std::string::npos);

    req = {"HEAD", "/livez", "/livez"};
    const std::string head_resp = veladns::dispatch_admin_http(req, reg);
    ASSERT_TRUE(head_resp.find("HTTP/1.1 200 OK\r\n") == 0);
    ASSERT_TRUE(head_resp.ends_with("\r\n\r\n"));

    req = {"GET", "/dependencies", "/dependencies"};
    const std::string deps = veladns::dispatch_admin_http(req, reg);
    ASSERT_TRUE(deps.find("HTTP/1.1 200 OK\r\n") == 0);
    ASSERT_TRUE(deps.find("\"unbound_secure\":{\"enabled\":true,\"up\":true}") != std::string::npos);

    req = {"POST", "/metrics", "/metrics"};
    const std::string method_err = veladns::dispatch_admin_http(req, reg);
    ASSERT_TRUE(method_err.find("HTTP/1.1 405 Method Not Allowed\r\n") == 0);
    ASSERT_TRUE(method_err.find("Allow: GET, HEAD\r\n") != std::string::npos);

    req = {"GET", "/unknown", "/unknown"};
    const std::string not_found = veladns::dispatch_admin_http(req, reg);
    ASSERT_TRUE(not_found.find("HTTP/1.1 404 Not Found\r\n") == 0);
}
