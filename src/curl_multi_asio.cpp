#include "curl_multi_asio.hpp"

#include <cstdlib>
#include <filesystem>
#include <utility>

namespace veladns {

namespace {

constexpr std::size_t max_doh_response_bytes = 65535;

std::string detect_ca_bundle_path() {
    auto is_usable_file = [](const char* path) -> bool {
        if (path == nullptr || *path == '\0') {
            return false;
        }
        std::error_code ec;
        return std::filesystem::is_regular_file(path, ec) && !ec;
    };

    if (const char* env_ca = std::getenv("SSL_CERT_FILE"); is_usable_file(env_ca)) {
        return std::string(env_ca);
    }
    for (const char* candidate : {
             "/etc/ssl/certs/ca-certificates.crt",
             "/etc/ssl/cert.pem",
             "/etc/pki/tls/certs/ca-bundle.crt",
         }) {
        if (is_usable_file(candidate)) {
            return std::string(candidate);
        }
    }
    return {};
}

}  // namespace

curl_multi_asio::transfer::~transfer() {
    if (easy_ != nullptr) {
        curl_easy_cleanup(easy_);
        easy_ = nullptr;
    }
    if (headers_ != nullptr) {
        curl_slist_free_all(headers_);
        headers_ = nullptr;
    }
    if (connect_to_list_ != nullptr) {
        curl_slist_free_all(connect_to_list_);
        connect_to_list_ = nullptr;
    }
}

curl_multi_asio::curl_multi_asio(asio::io_context& io) :
    io_(io),
    timer_(io),
    ca_bundle_path_(detect_ca_bundle_path()) {
    multi_ = curl_multi_init();
    if (multi_ != nullptr) {
        curl_multi_setopt(multi_, CURLMOPT_SOCKETFUNCTION, &curl_multi_asio::socket_cb);
        curl_multi_setopt(multi_, CURLMOPT_SOCKETDATA, this);
        curl_multi_setopt(multi_, CURLMOPT_TIMERFUNCTION, &curl_multi_asio::timer_cb);
        curl_multi_setopt(multi_, CURLMOPT_TIMERDATA, this);
        curl_multi_setopt(multi_, CURLMOPT_PIPELINING, CURLPIPE_MULTIPLEX);
        curl_multi_setopt(multi_, CURLMOPT_MAXCONNECTS, 16L);
    }
}

curl_multi_asio::~curl_multi_asio() {
    stop();
}

void curl_multi_asio::stop() noexcept {
    if (stopping_) {
        return;
    }
    *alive_ = false;
    stopping_ = true;
    timer_.cancel();

    for (auto& [easy, tr] : transfers_) {
        if (multi_ != nullptr && easy != nullptr) {
            curl_multi_remove_handle(multi_, easy);
        }
        tr->done_ = true;
        tr->result_.canceled_ = true;
        tr->wakeup_.cancel();
    }
    transfers_.clear();

    for (auto& [fd, entry] : sockets_) {
        entry->removed_ = true;
        std::error_code ec;
        entry->desc_.cancel(ec);
        entry->desc_.release();
    }
    sockets_.clear();

    if (multi_ != nullptr) {
        curl_multi_cleanup(multi_);
        multi_ = nullptr;
    }
}

int curl_multi_asio::socket_cb(CURL*, curl_socket_t s, int what, void* userp, void*) {
    auto* self = static_cast<curl_multi_asio*>(userp);
    if (self == nullptr || self->stopping_) {
        return 0;
    }
    self->update_socket(s, what);
    return 0;
}

int curl_multi_asio::timer_cb(CURLM*, long timeout_ms, void* userp) {
    auto* self = static_cast<curl_multi_asio*>(userp);
    if (self == nullptr || self->stopping_) {
        return 0;
    }
    self->timer_.cancel();
    if (timeout_ms < 0) {
        return 0;
    }
    auto alive = self->alive_;
    if (timeout_ms == 0) {
        asio::post(self->io_, [self, alive]() {
            if (*alive && !self->stopping_ && self->multi_ != nullptr) {
                int running = 0;
                curl_multi_socket_action(self->multi_, CURL_SOCKET_TIMEOUT, 0, &running);
                self->check_multi_info();
            }
        });
        return 0;
    }
    self->timer_.expires_after(std::chrono::milliseconds(timeout_ms));
    self->timer_.async_wait([self, alive](const std::error_code& ec) {
        if (*alive) {
            self->on_timeout(ec);
        }
    });
    return 0;
}

std::size_t curl_multi_asio::write_cb(char* ptr, std::size_t size, std::size_t nmemb, void* userdata) {
    auto* tr = static_cast<transfer*>(userdata);
    const std::size_t total = size * nmemb;
    if (tr->result_.body_.size() + total > max_doh_response_bytes) {
        return 0;
    }
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(ptr);
    tr->result_.body_.insert(tr->result_.body_.end(), bytes, bytes + total);
    return total;
}

void curl_multi_asio::update_socket(curl_socket_t s, int what) {
    if (what == CURL_POLL_REMOVE) {
        auto it = sockets_.find(s);
        if (it != sockets_.end()) {
            auto entry = it->second;
            entry->removed_ = true;
            entry->current_action_ = CURL_POLL_NONE;
            std::error_code ec;
            entry->desc_.cancel(ec);
            // Release without closing: libcurl owns socket lifetime.
            entry->desc_.release();
            sockets_.erase(it);
        }
        return;
    }

    auto it = sockets_.find(s);
    std::shared_ptr<socket_entry> entry;
    if (it == sockets_.end()) {
        entry = std::make_shared<socket_entry>(io_, s);
        sockets_.emplace(s, entry);
    } else {
        entry = it->second;
    }
    entry->current_action_ = what;
    arm_socket_waits(entry);
}

void curl_multi_asio::arm_socket_waits(const std::shared_ptr<socket_entry>& entry) {
    if (stopping_ || entry->removed_) {
        return;
    }
    const bool want_read = (entry->current_action_ == CURL_POLL_IN || entry->current_action_ == CURL_POLL_INOUT);
    const bool want_write = (entry->current_action_ == CURL_POLL_OUT || entry->current_action_ == CURL_POLL_INOUT);

    auto alive = alive_;
    if (want_read && !entry->reading_) {
        entry->reading_ = true;
        entry->desc_.async_wait(asio::posix::stream_descriptor::wait_read, [this, alive, entry](const std::error_code& ec) {
            entry->reading_ = false;
            if (*alive) {
                on_socket_event(entry, CURL_CSELECT_IN, ec);
            }
        });
    }
    if (want_write && !entry->writing_) {
        entry->writing_ = true;
        entry->desc_.async_wait(asio::posix::stream_descriptor::wait_write, [this, alive, entry](const std::error_code& ec) {
            entry->writing_ = false;
            if (*alive) {
                on_socket_event(entry, CURL_CSELECT_OUT, ec);
            }
        });
    }
}

void curl_multi_asio::on_socket_event(const std::shared_ptr<socket_entry>& entry, int ev_bitmask, const std::error_code& ec) {
    if (stopping_ || entry->removed_ || multi_ == nullptr) {
        return;
    }
    if (ec == asio::error::operation_aborted) {
        return;
    }
    const int mask = ec ? CURL_CSELECT_ERR : ev_bitmask;
    int running = 0;
    curl_multi_socket_action(multi_, entry->sockfd_, mask, &running);
    check_multi_info();
    if (!entry->removed_ && !stopping_) {
        arm_socket_waits(entry);
    }
}

void curl_multi_asio::on_timeout(const std::error_code& ec) {
    if (ec || stopping_ || multi_ == nullptr) {
        return;
    }
    int running = 0;
    curl_multi_socket_action(multi_, CURL_SOCKET_TIMEOUT, 0, &running);
    check_multi_info();
}

void curl_multi_asio::check_multi_info() {
    if (multi_ == nullptr) {
        return;
    }
    int msgs_left = 0;
    while (CURLMsg* msg = curl_multi_info_read(multi_, &msgs_left)) {
        if (msg->msg != CURLMSG_DONE) {
            continue;
        }
        CURL* easy = msg->easy_handle;
        const CURLcode code = msg->data.result;
        auto it = transfers_.find(easy);
        if (it == transfers_.end()) {
            curl_multi_remove_handle(multi_, easy);
            continue;
        }
        auto tr = it->second;
        transfers_.erase(it);
        curl_multi_remove_handle(multi_, easy);

        long status = 0;
        curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &status);
        tr->result_.curl_code_ = code;
        tr->result_.http_status_ = status;
        if (code == CURLE_OK) {
            tr->result_.ok_ = true;
        } else {
            tr->result_.ok_ = false;
            tr->result_.error_ = curl_easy_strerror(code);
        }
        tr->done_ = true;
        tr->wakeup_.cancel();
    }
}

asio::awaitable<http_post_result> curl_multi_asio::async_post_doh(std::string url, std::string connect_to_entry, std::vector<std::uint8_t> wire_query, std::chrono::milliseconds connect_timeout, std::chrono::milliseconds total_timeout) {
    http_post_result out;
    if (stopping_ || multi_ == nullptr) {
        out.canceled_ = true;
        co_return out;
    }

    auto tr = std::make_shared<transfer>(io_);
    tr->easy_ = curl_easy_init();
    if (tr->easy_ == nullptr) {
        out.error_ = "curl_easy_init failed";
        co_return out;
    }
    tr->request_body_ = std::move(wire_query);

    tr->headers_ = curl_slist_append(tr->headers_, "Accept: application/dns-message");
    tr->headers_ = curl_slist_append(tr->headers_, "Content-Type: application/dns-message");
    tr->headers_ = curl_slist_append(tr->headers_, "Expect:");

    if (!connect_to_entry.empty()) {
        tr->connect_to_list_ = curl_slist_append(tr->connect_to_list_, connect_to_entry.c_str());
        curl_easy_setopt(tr->easy_, CURLOPT_CONNECT_TO, tr->connect_to_list_);
    }

    curl_easy_setopt(tr->easy_, CURLOPT_URL, url.c_str());
    curl_easy_setopt(tr->easy_, CURLOPT_POST, 1L);
    curl_easy_setopt(tr->easy_, CURLOPT_POSTFIELDS, tr->request_body_.data());
    curl_easy_setopt(tr->easy_, CURLOPT_POSTFIELDSIZE, static_cast<long>(tr->request_body_.size()));
    curl_easy_setopt(tr->easy_, CURLOPT_HTTPHEADER, tr->headers_);
    curl_easy_setopt(tr->easy_, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_2TLS);
    curl_easy_setopt(tr->easy_, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(tr->easy_, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(tr->easy_, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
    if (!ca_bundle_path_.empty()) {
        curl_easy_setopt(tr->easy_, CURLOPT_CAINFO, ca_bundle_path_.c_str());
    }
    curl_easy_setopt(tr->easy_, CURLOPT_PROXY, "");
    curl_easy_setopt(tr->easy_, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V4);
    curl_easy_setopt(tr->easy_, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(tr->easy_, CURLOPT_CONNECTTIMEOUT_MS, static_cast<long>(connect_timeout.count()));
    curl_easy_setopt(tr->easy_, CURLOPT_TIMEOUT_MS, static_cast<long>(total_timeout.count()));
    curl_easy_setopt(tr->easy_, CURLOPT_WRITEFUNCTION, &curl_multi_asio::write_cb);
    curl_easy_setopt(tr->easy_, CURLOPT_WRITEDATA, tr.get());

    transfers_.emplace(tr->easy_, tr);
    const CURLMcode mc = curl_multi_add_handle(multi_, tr->easy_);
    if (mc != CURLM_OK) {
        transfers_.erase(tr->easy_);
        out.error_ = curl_multi_strerror(mc);
        co_return out;
    }

    int running = 0;
    curl_multi_socket_action(multi_, CURL_SOCKET_TIMEOUT, 0, &running);
    check_multi_info();

    auto alive = alive_;
    if (!tr->done_) {
        tr->wakeup_.expires_after(total_timeout + std::chrono::milliseconds(500));
        std::error_code ec;
        co_await tr->wakeup_.async_wait(asio::redirect_error(asio::use_awaitable, ec));
    }

    if (!*alive) {
        out.canceled_ = true;
        out.error_ = "canceled";
        co_return out;
    }

    if (!tr->done_) {
        if (multi_ != nullptr && tr->easy_ != nullptr) {
            auto it = transfers_.find(tr->easy_);
            if (it != transfers_.end()) {
                curl_multi_remove_handle(multi_, tr->easy_);
                transfers_.erase(it);
            }
        }
        tr->done_ = true;
        out.canceled_ = true;
        out.error_ = "canceled";
        co_return out;
    }

    out = std::move(tr->result_);
    co_return out;
}

}  // namespace veladns
