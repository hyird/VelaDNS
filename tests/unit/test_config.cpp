#include <sys/fsuid.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "config.hpp"
#include "rule_publisher.hpp"
#include "test_harness.hpp"

namespace {

namespace fs = std::filesystem;

struct data_volume final {
    veladns_test::temp_directory root_;
    fs::path data_{root_.path_ / "data"};
    fs::path defaults_{root_.path_ / "defaults"};
    veladns::config cfg_;

    data_volume() {
        fs::create_directory(data_);
        fs::create_directory(defaults_);
        cfg_.data_dir_ = data_.string();
        cfg_.defaults_dir_ = defaults_.string();
    }

    ~data_volume() {
        std::error_code ec;
        fs::permissions(data_, fs::perms::owner_all, fs::perm_options::add, ec);
        fs::permissions(defaults_, fs::perms::owner_all, fs::perm_options::add, ec);
    }
};

// Root otherwise bypasses directory write permissions in containerized test runs.
struct scoped_fsuid final {
    int previous_{::setfsuid(::geteuid() == 0 ? 65534 : ::geteuid())};

    ~scoped_fsuid() {
        ::setfsuid(static_cast<uid_t>(previous_));
    }
};

class scoped_env final {
public:
    scoped_env(const char* name, const char* value) :
        name_(name) {
        if (const char* old = std::getenv(name); old != nullptr) {
            old_value_ = std::string(old);
        }
        if (value != nullptr) {
            ::setenv(name_.c_str(), value, 1);
        } else {
            ::unsetenv(name_.c_str());
        }
    }

    ~scoped_env() {
        if (old_value_.has_value()) {
            ::setenv(name_.c_str(), old_value_->c_str(), 1);
        } else {
            ::unsetenv(name_.c_str());
        }
    }

    scoped_env(const scoped_env&) = delete;
    scoped_env& operator=(const scoped_env&) = delete;

private:
    std::string name_;
    std::optional<std::string> old_value_{};
};

}  // namespace

VELADNS_TEST(config_seeds_missing_files_and_preserves_user_rules) {
    data_volume volume;
    std::ofstream(volume.defaults_ / "direct.txt") << "default.test\n";
    std::ofstream(volume.defaults_ / "realip.txt") << "realip.test\n";
    std::ofstream(volume.data_ / "direct.txt") << "user.test\n";
    std::string err;
    ASSERT_TRUE(veladns::prepare_data_files(volume.cfg_, err));
    ASSERT_EQ(fs::file_size(volume.data_ / "hosts.txt"), 0u);
    ASSERT_EQ(fs::file_size(volume.data_ / "proxy.txt"), 0u);
    std::string line;
    ASSERT_TRUE(std::getline(std::ifstream(volume.data_ / "realip.txt"), line));
    ASSERT_EQ(line, std::string("realip.test"));
    ASSERT_TRUE(std::getline(std::ifstream(volume.data_ / "direct.txt"), line));
    ASSERT_EQ(line, std::string("user.test"));

    // A bad default is not a missing file or a read-only destination.
    fs::remove(volume.data_ / "hosts.txt");
    fs::create_directory(volume.defaults_ / "hosts.txt");
    ASSERT_FALSE(veladns::prepare_data_files(volume.cfg_, err));
    ASSERT_FALSE(err.empty());
}

VELADNS_TEST(config_initial_large_files_override_defaults) {
    data_volume volume;
    std::ofstream(volume.defaults_ / "realip.txt") << "default-realip.test\n";
    std::ofstream(volume.defaults_ / "proxy.txt") << "default-proxy.test\n";
    std::ofstream(volume.data_ / "direct.txt") << "direct.test\n#";
    std::ofstream(volume.data_ / "realip.txt") << "realip.test\n#";
    std::ofstream(volume.data_ / "hosts.txt") << "192.0.2.1 host.test\n#";
    std::ofstream(volume.data_ / "proxy.txt") << "";
    fs::resize_file(volume.data_ / "direct.txt", 1u << 20);
    fs::resize_file(volume.data_ / "realip.txt", (1u << 20) + 1);
    fs::resize_file(volume.data_ / "hosts.txt", (1u << 20) + 1);

    std::string err;
    ASSERT_TRUE(veladns::prepare_data_files(volume.cfg_, err));
    asio::io_context io;
    const veladns::logger log(veladns::log_level::error);
    veladns::rule_publisher publisher(io, volume.cfg_.data_dir_, log);
    std::shared_ptr<const veladns::rule_snapshot> snapshot;
    ASSERT_TRUE(publisher.load_initial(snapshot, err, volume.cfg_.defaults_dir_));
    ASSERT_TRUE(snapshot->direct_domains_->match("direct.test"));
    ASSERT_TRUE(snapshot->hosts_ && snapshot->hosts_->find_host("host.test"));
    ASSERT_TRUE(snapshot->realip_domains_->match("realip.test"));
    ASSERT_FALSE(snapshot->realip_domains_->match("default-realip.test"));
    ASSERT_FALSE(snapshot->user_proxy_domains_->match("default-proxy.test"));
    ASSERT_EQ(fs::file_size(volume.data_ / "realip.txt"), (1u << 20) + 1);
    ASSERT_EQ(fs::file_size(volume.data_ / "hosts.txt"), (1u << 20) + 1);
}

VELADNS_TEST(config_read_only_volume_uses_defaults_until_user_edits) {
    data_volume volume;
    std::ofstream(volume.data_ / "direct.txt") << "user-direct.test\n";
    std::ofstream(volume.data_ / "proxy.txt") << "user-proxy.test\n";
    std::ofstream(volume.defaults_ / "direct.txt") << "default-direct.test\n";
    std::ofstream(volume.defaults_ / "realip.txt") << "default-realip.test\n";
    const auto readable = fs::perms::owner_read | fs::perms::group_read | fs::perms::others_read;
    const auto searchable = readable | fs::perms::owner_exec | fs::perms::group_exec | fs::perms::others_exec;
    fs::permissions(volume.root_.path_, searchable, fs::perm_options::add);
    for (const auto& dir : {volume.data_, volume.defaults_}) {
        fs::permissions(dir, searchable);
        for (const auto& entry : fs::directory_iterator(dir)) {
            fs::permissions(entry.path(), readable);
        }
    }

    asio::io_context io;
    const veladns::logger log;
    veladns::rule_publisher publisher(io, volume.cfg_.data_dir_, log);
    std::shared_ptr<const veladns::rule_snapshot> snapshot;
    std::string err;
    {
        const scoped_fsuid unprivileged;
        ASSERT_TRUE(veladns::prepare_data_files(volume.cfg_, err));
        ASSERT_TRUE(publisher.load_initial(snapshot, err, volume.cfg_.defaults_dir_));
        ASSERT_TRUE(publisher.start(err));
    }
    ASSERT_FALSE(fs::exists(volume.data_ / "hosts.txt"));
    ASSERT_FALSE(fs::exists(volume.data_ / "realip.txt"));
    ASSERT_TRUE(snapshot->hosts_ && snapshot->hosts_->host_count() == 0);
    ASSERT_TRUE(snapshot->direct_domains_->match("user-direct.test"));
    ASSERT_FALSE(snapshot->direct_domains_->match("default-direct.test"));
    ASSERT_TRUE(snapshot->user_proxy_domains_->match("user-proxy.test"));
    ASSERT_TRUE(snapshot->realip_domains_->match("default-realip.test"));

    publisher.set_on_update([&](std::shared_ptr<const veladns::rule_snapshot> next) {
        snapshot = std::move(next);
        io.stop();
    });
    fs::permissions(volume.data_, fs::perms::owner_write, fs::perm_options::add);
    fs::remove(volume.data_ / "direct.txt");
    std::ofstream(volume.data_ / "direct.txt") << "large.test\n#";
    fs::resize_file(volume.data_ / "direct.txt", (1u << 20) + 1);
    std::ofstream(volume.data_ / "realip.txt") << "override.test\n";
    std::ofstream(volume.data_ / "hosts.txt") << "192.0.2.1 override.test\n";
    io.run_for(std::chrono::seconds(2));
    ASSERT_FALSE(snapshot->direct_domains_->match("user-direct.test"));
    ASSERT_TRUE(snapshot->direct_domains_->match("large.test"));
    ASSERT_TRUE(snapshot->hosts_->find_host("override.test"));
    ASSERT_TRUE(snapshot->realip_domains_->match("override.test"));
    ASSERT_FALSE(snapshot->realip_domains_->match("default-realip.test"));

    std::ofstream(volume.data_ / "direct.txt") << "recovered.test\n";
    fs::remove(volume.data_ / "realip.txt");
    fs::remove(volume.data_ / "hosts.txt");
    io.restart();
    io.run_for(std::chrono::seconds(2));
    ASSERT_TRUE(snapshot->direct_domains_->match("recovered.test"));
    ASSERT_FALSE(snapshot->direct_domains_->match("large.test"));
    ASSERT_EQ(snapshot->hosts_->host_count(), 0u);
    ASSERT_FALSE(snapshot->realip_domains_->match("override.test"));
    ASSERT_FALSE(snapshot->realip_domains_->match("default-realip.test"));
    publisher.stop();
}

VELADNS_TEST(config_parse_forward_endpoint) {
    std::string host;
    std::uint16_t port = 0;
    std::string err;

    ASSERT_TRUE(veladns::parse_forward_endpoint("172.16.0.10:5353", host, port, err));
    ASSERT_EQ(host, std::string("172.16.0.10"));
    ASSERT_EQ(port, static_cast<std::uint16_t>(5353));

    ASSERT_TRUE(veladns::parse_forward_endpoint("mihomo.internal", host, port, err));
    ASSERT_EQ(host, std::string("mihomo.internal"));
    ASSERT_EQ(port, static_cast<std::uint16_t>(53));

    ASSERT_FALSE(veladns::parse_forward_endpoint(":53", host, port, err));
    ASSERT_FALSE(veladns::parse_forward_endpoint("bad:notaport", host, port, err));
    ASSERT_FALSE(veladns::parse_forward_endpoint("bad:0", host, port, err));
    ASSERT_FALSE(veladns::parse_forward_endpoint("bad:65536", host, port, err));
    ASSERT_FALSE(veladns::parse_forward_endpoint("bad host:53", host, port, err));
    ASSERT_FALSE(veladns::parse_forward_endpoint("a:b:c", host, port, err));
}

VELADNS_TEST(config_parse_flags_and_modes) {
    bool flag = false;
    ASSERT_TRUE(veladns::parse_bool_flag("yes", flag));
    ASSERT_TRUE(flag);
    ASSERT_TRUE(veladns::parse_bool_flag("no", flag));
    ASSERT_FALSE(flag);
    ASSERT_FALSE(veladns::parse_bool_flag("true", flag));
    ASSERT_FALSE(veladns::parse_bool_flag("1", flag));

    veladns::log_level lvl = veladns::log_level::warn;
    ASSERT_TRUE(veladns::parse_log_level("debug", lvl));
    ASSERT_EQ(lvl, veladns::log_level::debug);
    ASSERT_TRUE(veladns::parse_log_level("info", lvl));
    ASSERT_EQ(lvl, veladns::log_level::info);
    ASSERT_TRUE(veladns::parse_log_level("warn", lvl));
    ASSERT_EQ(lvl, veladns::log_level::warn);
    ASSERT_TRUE(veladns::parse_log_level("error", lvl));
    ASSERT_EQ(lvl, veladns::log_level::error);
    ASSERT_FALSE(veladns::parse_log_level("verbose", lvl));

    veladns::ipv6_mode mode = veladns::ipv6_mode::no;
    ASSERT_TRUE(veladns::parse_ipv6_mode("no", mode));
    ASSERT_EQ(mode, veladns::ipv6_mode::no);
    ASSERT_TRUE(veladns::parse_ipv6_mode("yes", mode));
    ASSERT_EQ(mode, veladns::ipv6_mode::yes);
    ASSERT_TRUE(veladns::parse_ipv6_mode("only6", mode));
    ASSERT_EQ(mode, veladns::ipv6_mode::only6);
    ASSERT_TRUE(veladns::parse_ipv6_mode("yes_only6", mode));
    ASSERT_EQ(mode, veladns::ipv6_mode::yes_only6);
    ASSERT_TRUE(veladns::parse_ipv6_mode("raw", mode));
    ASSERT_EQ(mode, veladns::ipv6_mode::raw);
    ASSERT_FALSE(veladns::parse_ipv6_mode("invalid", mode));

    veladns::shuffle_mode smode = veladns::shuffle_mode::no;
    ASSERT_TRUE(veladns::parse_shuffle_mode("no", smode));
    ASSERT_EQ(smode, veladns::shuffle_mode::no);
    ASSERT_TRUE(veladns::parse_shuffle_mode("yes", smode));
    ASSERT_EQ(smode, veladns::shuffle_mode::yes);
    ASSERT_TRUE(veladns::parse_shuffle_mode("lite", smode));
    ASSERT_EQ(smode, veladns::shuffle_mode::lite);
    ASSERT_FALSE(veladns::parse_shuffle_mode("random", smode));
}

VELADNS_TEST(config_env_defaults_and_validation) {
    scoped_env e_af("AUTO_FORWARD", nullptr);
    scoped_env e_afc("AUTO_FORWARD_CHECK", nullptr);
    scoped_env e_cnf("CN_FALLBACK", nullptr);
    scoped_env e_v6("IPV6", nullptr);
    scoped_env e_sh("SHUFFLE", nullptr);
    scoped_env e_ll("LOG_LEVEL", nullptr);

    veladns::config cfg;
    std::string err;
    ASSERT_TRUE(veladns::load_config_from_env(cfg, err));
    ASSERT_FALSE(cfg.auto_enabled_);
    ASSERT_TRUE(cfg.auto_forward_check_);
    ASSERT_TRUE(cfg.cn_fallback_);
    ASSERT_EQ(cfg.ipv6_, veladns::ipv6_mode::yes_only6);
    ASSERT_EQ(cfg.shuffle_, veladns::shuffle_mode::no);
    ASSERT_EQ(cfg.level_, veladns::log_level::warn);

    {
        scoped_env bad("SHUFFLE", "fast");
        ASSERT_FALSE(veladns::load_config_from_env(cfg, err));
    }
    {
        scoped_env bad("CN_FALLBACK", "1");
        ASSERT_FALSE(veladns::load_config_from_env(cfg, err));
    }
    {
        scoped_env bad("AUTO_FORWARD_CHECK", "maybe");
        ASSERT_FALSE(veladns::load_config_from_env(cfg, err));
    }
}
