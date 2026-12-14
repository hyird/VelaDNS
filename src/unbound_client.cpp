#include "unbound_client.hpp"

#include <cstdlib>
#include <memory>
#include <utility>

namespace veladns {

namespace {

bool set_opt(ub_ctx* ctx, const char* key, const std::string& value, std::string& error) {
    const int rc = ub_ctx_set_option(ctx, key, value.c_str());
    if (rc != 0) {
        error = std::string("ub_ctx_set_option(") + key + "=" + value + "): " + ub_strerror(rc);
        return false;
    }
    return true;
}

}  // namespace

unbound_client::unbound_client(asio::io_context& io, const logger& log) :
    io_(io),
    log_(log) {}

unbound_client::~unbound_client() {
    stop();
}

bool unbound_client::init(const unbound_options& cfg, std::string& error) {
    ctx_ = ub_ctx_create();
    if (ctx_ == nullptr) {
        error = "ub_ctx_create failed";
        return false;
    }

    auto apply_common = [&]() -> bool {
        if (!set_opt(ctx_, "verbosity:", std::to_string(cfg.verbosity_), error)) {
            return false;
        }
        if (!set_opt(ctx_, "use-syslog:", "no", error)) {
            return false;
        }
        if (!set_opt(ctx_, "do-ip4:", "yes", error)) {
            return false;
        }
        if (!set_opt(ctx_, "do-ip6:", "no", error)) {
            return false;
        }
        if (!set_opt(ctx_, "do-udp:", "yes", error)) {
            return false;
        }
        if (!set_opt(ctx_, "do-tcp:", "yes", error)) {
            return false;
        }
        if (!set_opt(ctx_, "prefer-ip6:", "no", error)) {
            return false;
        }
        if (!set_opt(ctx_, "edns-buffer-size:", "1232", error)) {
            return false;
        }
        if (!set_opt(ctx_, "max-udp-size:", "1232", error)) {
            return false;
        }
        // libunbound defaults to only 16 UDP slots in library mode. Size the pool
        // for its own query scheduler rather than imposing a second, smaller limit.
        char* slots = nullptr;
        const int rc = ub_ctx_get_option(ctx_, "num-queries-per-thread", &slots);
        if (rc != 0) {
            error = std::string("ub_ctx_get_option(num-queries-per-thread): ") + ub_strerror(rc);
            return false;
        }
        const std::unique_ptr<char, decltype(&std::free)> query_slots(slots, &std::free);
        if (!set_opt(ctx_, "outgoing-range:", query_slots.get(), error)) {
            return false;
        }
        if (!set_opt(ctx_, "msg-cache-size:", std::to_string(cfg.msg_cache_mb_) + "m", error)) {
            return false;
        }
        if (!set_opt(ctx_, "rrset-cache-size:", std::to_string(cfg.rrset_cache_mb_) + "m", error)) {
            return false;
        }
        if (!set_opt(ctx_, "infra-cache-numhosts:", "2048", error)) {
            return false;
        }
        if (!set_opt(ctx_, "harden-glue:", "yes", error)) {
            return false;
        }
        if (!set_opt(ctx_, "harden-below-nxdomain:", "yes", error)) {
            return false;
        }
        if (!set_opt(ctx_, "harden-large-queries:", "yes", error)) {
            return false;
        }
        if (!set_opt(ctx_, "harden-short-bufsize:", "yes", error)) {
            return false;
        }
        if (!set_opt(ctx_, "harden-referral-path:", "no", error)) {
            return false;
        }
        if (!set_opt(ctx_, "qname-minimisation:", "yes", error)) {
            return false;
        }
        if (!set_opt(ctx_, "qname-minimisation-strict:", "no", error)) {
            return false;
        }
        if (!set_opt(ctx_, "prefetch:", "yes", error)) {
            return false;
        }
        // libunbound applies TTL limits process-wide at each context's first query.
        // Keep the stricter limits on both channels; only the client timeout is per context.
        if (!set_opt(ctx_, "cache-min-ttl:", "0", error) ||
            !set_opt(ctx_, "cache-max-ttl:", "600", error) ||
            !set_opt(ctx_, "cache-max-negative-ttl:", "60", error) ||
            !set_opt(ctx_, "serve-expired:", cfg.serve_expired_ ? "yes" : "no", error) ||
            !set_opt(ctx_, "serve-expired-ttl:", "3600", error) ||
            !set_opt(ctx_, "serve-expired-reply-ttl:", "30", error) ||
            !set_opt(ctx_, "serve-expired-client-timeout:", std::to_string(cfg.serve_expired_client_timeout_ms_), error)) {
            return false;
        }

        for (const char* priv : {
                 "10.0.0.0/8",
                 "100.64.0.0/10",
                 "127.0.0.0/8",
                 "169.254.0.0/16",
                 "172.16.0.0/12",
                 "192.168.0.0/16",
                 "::1/128",
                 "fc00::/7",
                 "fe80::/10",
             }) {
            if (!set_opt(ctx_, "private-address:", priv, error)) {
                return false;
            }
        }
        return true;
    };

    if (!apply_common()) {
        ub_ctx_delete(ctx_);
        ctx_ = nullptr;
        return false;
    }

    if (cfg.validating_) {
        if (!set_opt(ctx_, "module-config:", "validator iterator", error) ||
            !set_opt(ctx_, "key-cache-size:", std::to_string(cfg.key_cache_mb_) + "m", error) ||
            !set_opt(ctx_, "val-clean-additional:", "yes", error) ||
            !set_opt(ctx_, "harden-dnssec-stripped:", "yes", error) ||
            !set_opt(ctx_, "harden-algo-downgrade:", "yes", error) ||
            !set_opt(ctx_, "aggressive-nsec:", "yes", error) ||
            !set_opt(ctx_, "prefetch-key:", "yes", error) ||
            !set_opt(ctx_, "unwanted-reply-threshold:", "100000", error)) {
            ub_ctx_delete(ctx_);
            ctx_ = nullptr;
            return false;
        }
        if (!cfg.trust_anchor_file_.empty()) {
            const int rc = ub_ctx_add_ta_file(ctx_, cfg.trust_anchor_file_.c_str());
            if (rc != 0) {
                error = "ub_ctx_add_ta_file(" + cfg.trust_anchor_file_ + "): " + ub_strerror(rc);
                ub_ctx_delete(ctx_);
                ctx_ = nullptr;
                return false;
            }
        }
    } else {
        if (!set_opt(ctx_, "module-config:", "iterator", error) ||
            !set_opt(ctx_, "use-caps-for-id:", "no", error) ||
            !set_opt(ctx_, "unwanted-reply-threshold:", "10000000", error) ||
            !set_opt(ctx_, "outbound-msg-retry:", "2", error)) {
            ub_ctx_delete(ctx_);
            ctx_ = nullptr;
            return false;
        }
    }

    if (cfg.forward_port_ != 0) {
        if (!set_opt(ctx_, "do-not-query-localhost:", "no", error)) {
            ub_ctx_delete(ctx_);
            ctx_ = nullptr;
            return false;
        }
        const std::string fwd = "127.0.0.1@" + std::to_string(cfg.forward_port_);
        const int rc = ub_ctx_set_fwd(ctx_, fwd.c_str());
        if (rc != 0) {
            error = "ub_ctx_set_fwd(" + fwd + "): " + ub_strerror(rc);
            ub_ctx_delete(ctx_);
            ctx_ = nullptr;
            return false;
        }
    }

    const int rc = ub_ctx_async(ctx_, 1);
    if (rc != 0) {
        error = std::string("ub_ctx_async: ") + ub_strerror(rc);
        ub_ctx_delete(ctx_);
        ctx_ = nullptr;
        return false;
    }

    const int fd = ub_fd(ctx_);
    if (fd < 0) {
        error = "ub_fd returned invalid descriptor";
        ub_ctx_delete(ctx_);
        ctx_ = nullptr;
        return false;
    }

    fd_desc_ = std::make_unique<asio::posix::stream_descriptor>(io_, fd);
    ready_ = true;
    stopping_ = false;
    asio::co_spawn(io_, poll_loop(), asio::detached);
    return true;
}

void unbound_client::stop() noexcept {
    if (stopping_) {
        return;
    }
    *alive_ = false;
    stopping_ = true;
    ready_ = false;

    if (fd_desc_) {
        std::error_code ec;
        fd_desc_->cancel(ec);
        // Release without closing: ub_ctx_delete closes the descriptor.
        fd_desc_->release();
        fd_desc_.reset();
    }

    if (ctx_ != nullptr) {
        ub_ctx_delete(ctx_);
        ctx_ = nullptr;
    }

    for (auto& [raw, req] : in_flight_) {
        if (!req->completed_) {
            req->completed_ = true;
            req->result_.canceled_ = true;
            req->wakeup_.cancel();
        }
    }
    in_flight_.clear();
}

void unbound_client::on_ub_complete(void* mydata, int err, struct ub_result* result) {
    auto* req = static_cast<request*>(mydata);
    if (req != nullptr && !req->completed_) {
        if (err == 0 && result != nullptr) {
            req->result_.ok_ = true;
            req->result_.rcode_ = result->rcode;
            req->result_.havedata_ = (result->havedata != 0);
            req->result_.bogus_ = (result->bogus != 0);
            if (result->answer_packet != nullptr && result->answer_len > 0) {
                const auto* bytes = reinterpret_cast<const std::uint8_t*>(result->answer_packet);
                req->result_.answer_packet_.assign(bytes, bytes + result->answer_len);
            }
        }
        req->completed_ = true;
        req->wakeup_.cancel();
    }
    if (result != nullptr) {
        ub_resolve_free(result);
    }
}

asio::awaitable<void> unbound_client::poll_loop() {
    auto alive = alive_;
    while (*alive && !stopping_ && fd_desc_ && ctx_ != nullptr) {
        std::error_code ec;
        co_await fd_desc_->async_wait(asio::posix::stream_descriptor::wait_read, asio::redirect_error(asio::use_awaitable, ec));
        if (!*alive || ec || stopping_ || ctx_ == nullptr) {
            break;
        }
        const int rc = ub_process(ctx_);
        if (rc != 0 && *alive && !stopping_) {
            log_.warn("ub_process error: %s", ub_strerror(rc));
        }
    }
    co_return;
}

asio::awaitable<unbound_result> unbound_client::async_resolve(std::string qname, std::uint16_t qtype, std::uint16_t qclass, std::chrono::milliseconds timeout) {
    unbound_result res;
    if (!ready_ || stopping_ || ctx_ == nullptr) {
        res.ok_ = false;
        co_return res;
    }

    if (qname.empty()) {
        qname = ".";
    }

    auto alive = alive_;
    auto req = std::make_shared<request>(io_);
    in_flight_.emplace(req.get(), req);

    int async_id = 0;
    const int rc = ub_resolve_async(ctx_, qname.c_str(), static_cast<int>(qtype), static_cast<int>(qclass), req.get(), &unbound_client::on_ub_complete, &async_id);
    if (rc != 0) {
        in_flight_.erase(req.get());
        res.ok_ = false;
        co_return res;
    }

    req->wakeup_.expires_after(timeout);
    std::error_code ec;
    co_await req->wakeup_.async_wait(asio::redirect_error(asio::use_awaitable, ec));

    if (!*alive) {
        if (req->completed_) {
            co_return std::move(req->result_);
        }
        res.canceled_ = true;
        co_return res;
    }

    if (req->completed_) {
        in_flight_.erase(req.get());
        co_return std::move(req->result_);
    }

    req->completed_ = true;
    if (ctx_ != nullptr && !stopping_) {
        (void)ub_cancel(ctx_, async_id);
        (void)ub_process(ctx_);
    }
    in_flight_.erase(req.get());

    if (ec == asio::error::operation_aborted) {
        res.canceled_ = true;
    } else {
        res.timed_out_ = true;
    }
    co_return res;
}

}  // namespace veladns
