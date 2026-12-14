#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include <asio.hpp>
#include <asio/posix/stream_descriptor.hpp>
#include <curl/curl.h>

namespace veladns {

struct http_post_result final {
    bool ok_{false};
    bool canceled_{false};
    long http_status_{0};
    CURLcode curl_code_{CURLE_OK};
    std::string error_{};
    std::vector<std::uint8_t> body_{};
};

// Single-threaded libcurl curl_multi driver integrated directly into an Asio io_context
// (zero extra threads, zero locks, HTTP/2 multiplexing + connection reuse).
class curl_multi_asio final {
public:
    explicit curl_multi_asio(asio::io_context& io);
    ~curl_multi_asio();

    curl_multi_asio(const curl_multi_asio&) = delete;
    curl_multi_asio& operator=(const curl_multi_asio&) = delete;

    void stop() noexcept;

    [[nodiscard]] asio::awaitable<http_post_result> async_post_doh(std::string url, std::string connect_to_entry, std::vector<std::uint8_t> wire_query, std::chrono::milliseconds connect_timeout, std::chrono::milliseconds total_timeout);

private:
    struct socket_entry final {
        curl_socket_t sockfd_{};
        asio::posix::stream_descriptor desc_;
        int current_action_{CURL_POLL_NONE};
        bool reading_{false};
        bool writing_{false};
        bool removed_{false};

        socket_entry(asio::io_context& io, curl_socket_t s) :
            sockfd_(s),
            desc_(io, s) {}
    };

    struct transfer final {
        CURL* easy_{nullptr};
        curl_slist* headers_{nullptr};
        curl_slist* connect_to_list_{nullptr};
        std::vector<std::uint8_t> request_body_{};
        http_post_result result_{};
        bool done_{false};
        asio::steady_timer wakeup_;

        explicit transfer(asio::io_context& io) :
            wakeup_(io) {}
        ~transfer();
    };

    static int socket_cb(CURL* easy, curl_socket_t s, int what, void* userp, void* socketp);
    static int timer_cb(CURLM* multi, long timeout_ms, void* userp);
    static std::size_t write_cb(char* ptr, std::size_t size, std::size_t nmemb, void* userdata);

    void update_socket(curl_socket_t s, int what);
    void arm_socket_waits(const std::shared_ptr<socket_entry>& entry);
    void on_socket_event(const std::shared_ptr<socket_entry>& entry, int ev_bitmask, const std::error_code& ec);
    void on_timeout(const std::error_code& ec);
    void check_multi_info();

    asio::io_context& io_;
    CURLM* multi_{nullptr};
    asio::steady_timer timer_;
    std::string ca_bundle_path_{};
    bool stopping_{false};
    std::shared_ptr<bool> alive_{std::make_shared<bool>(true)};
    std::unordered_map<curl_socket_t, std::shared_ptr<socket_entry>> sockets_{};
    std::unordered_map<CURL*, std::shared_ptr<transfer>> transfers_{};
};

}  // namespace veladns
