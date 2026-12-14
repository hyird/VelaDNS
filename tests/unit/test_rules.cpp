#include <array>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

#include "domain_rules.hpp"
#include "hosts_matcher.hpp"
#include "test_harness.hpp"

namespace {

std::string read_file_text(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

}  // namespace

VELADNS_TEST(domain_matcher_types_and_zero_alloc) {
    veladns::domain_matcher m;
    std::string err;
    ASSERT_TRUE(m.add_rule("domain:example.com", err));
    ASSERT_TRUE(m.add_rule("full:only.exact.test", err));
    ASSERT_TRUE(m.add_rule("keyword:mycdn", err));
    ASSERT_TRUE(m.add_rule("regexp:^video-[0-9]+\\.cdn\\.net$", err));
    m.finalize();

    ASSERT_TRUE(m.match("example.com"));
    ASSERT_TRUE(m.match("a.b.example.com."));
    ASSERT_FALSE(m.match("notexample.com"));

    ASSERT_TRUE(m.match("only.exact.test"));
    ASSERT_FALSE(m.match("sub.only.exact.test"));

    ASSERT_TRUE(m.match("edge.mycdn.org"));
    ASSERT_TRUE(m.match("video-42.cdn.net"));
    ASSERT_FALSE(m.match("video-abc.cdn.net"));
}

VELADNS_TEST(domain_matcher_label_boundaries_and_shared_paths) {
    std::string err;
    veladns::domain_matcher m;
    ASSERT_TRUE(m.add_rule("full:example.net", err));
    ASSERT_TRUE(m.add_rule("domain:images.example.net", err));
    ASSERT_TRUE(m.add_rule("full:assets.example.net", err));
    ASSERT_TRUE(m.add_rule("domain:assets.example.net", err));
    ASSERT_TRUE(m.add_rule("full:assets.example.net", err));

    // Different names with the same reversed FNV-1a fingerprint.
    ASSERT_TRUE(m.add_rule("domain:cmxmczurw.example", err));
    ASSERT_FALSE(m.match("lfkerowgm.example"));
    ASSERT_TRUE(m.add_rule("full:lfkerowgm.example", err));
    std::string deep = "z";
    for (int i = 0; i < 126; ++i) {
        deep += ".a";
    }
    ASSERT_TRUE(m.add_rule("full:" + deep, err));
    m.finalize();

    ASSERT_TRUE(m.match(deep));
    deep[0] = 'q';
    ASSERT_FALSE(m.match(deep));
    ASSERT_TRUE(m.match("example.net."));
    ASSERT_FALSE(m.match("net"));
    ASSERT_FALSE(m.match("sub.example.net"));
    ASSERT_FALSE(m.match("notimages.example.net"));
    ASSERT_TRUE(m.match("a.b.images.example.net"));
    ASSERT_TRUE(m.match("x.assets.example.net"));
    ASSERT_TRUE(m.match("cmxmczurw.example"));
    ASSERT_TRUE(m.match("sub.cmxmczurw.example"));
    ASSERT_TRUE(m.match("lfkerowgm.example"));
    ASSERT_FALSE(m.match("sub.lfkerowgm.example"));
}

VELADNS_TEST(domain_matcher_regexp_optional_atoms_and_alternatives) {
    struct example {
        const char* rule;
        const char* name;
    };
    for (const auto& [rule, name] : {
             example{R"(regexp:(^|\.)cdn[1-9][0-9]\.net$)", "a.cdn42.net"},
             example{R"(regexp:^node[0-9]?\.example$)", "node.example"},
             example{R"(regexp:^a[0-9]{0,2}bc$)", "abc"},
             example{R"(regexp:^abcdx*\.org$)", "abcd.org"},
             example{R"(regexp:^nevermatch$|^ok$)", "ok"},
             example{R"(regexp:^((ab|cd)\.)?ok$)", "ok"},
             example{R"(regexp:^([a-z]+)\.\1$)", "same.same"},
             example{R"(regexp:^a\x62c$)", "abc"},
             example{R"(regexp:^x(?=yz)yz$)", "xyz"},
             example{R"(regexp:^.+\.bucket\.[^\.]+\.example$)", "abc.bucket.zone.example"},
             example{R"(regexp:^[[:digit:]]+\.example$)", "77.example"},
             example{R"(regexp:^go\d$)", "go5"},
             example{R"(regexp:^a?$)", "a"},
         }) {
        std::string err;
        veladns::domain_matcher m;
        ASSERT_TRUE(m.add_rule(rule, err));
        m.finalize();
        ASSERT_TRUE(m.match(name));
        ASSERT_FALSE(m.match("unrelated.invalid"));
    }
}

VELADNS_TEST(domain_matcher_regexp_across_batches) {
    veladns::domain_matcher m;
    std::string err;
    for (int i = 0; i < 135; ++i) {
        ASSERT_TRUE(m.add_rule("regexp:^edge" + std::to_string(i) + R"(\.example$)", err));
    }
    m.finalize();
    for (int i : {0, 63, 64, 127, 128, 134}) {
        ASSERT_TRUE(m.match("edge" + std::to_string(i) + ".example"));
    }
    ASSERT_FALSE(m.match("edge135.example"));
    ASSERT_FALSE(m.match("x.edge128.example"));
}

VELADNS_TEST(rule_sanitization_and_nondestructive_reload) {
    std::string cleaned;
    veladns::rule_stats stats{};
    std::string err;

    const std::string raw =
        "# comment\n"
        "Example.COM.  # inline comment\n"
        "full:dns.google\n"
        "full:bad domain\n"
        "192.168.1.1\n"
        "bogus:example.org\n";
    veladns::sanitize_rules(raw, cleaned, stats);
    ASSERT_EQ(stats.meaningful_, static_cast<std::size_t>(5));
    ASSERT_EQ(stats.rejected_, static_cast<std::size_t>(3));
    ASSERT_EQ(cleaned, std::string("domain:example.com\nfull:dns.google\n"));

    // Non-destructive managed rule file preserves user comments and formatting on disk,
    // skips invalid lines with warnings, and preserves previous snapshot when all entries are invalid.
    const veladns_test::temp_directory dir;
    const auto path = (dir.path_ / "proxy.txt").string();
    const std::string initial_disk = "# keep user comment\nfull:valid.test\nfull:bad domain\n";
    {
        std::ofstream ofs(path);
        ofs << initial_disk;
    }

    veladns::managed_rule_file managed(path);
    std::shared_ptr<const veladns::domain_matcher> matcher;
    std::size_t accepted = 0;
    bool unchanged = false;
    std::string warning;
    ASSERT_TRUE(managed.reload(matcher, stats, accepted, unchanged, warning, err));
    ASSERT_EQ(accepted, static_cast<std::size_t>(1));
    ASSERT_EQ(stats.rejected_, static_cast<std::size_t>(1));
    ASSERT_FALSE(unchanged);
    ASSERT_TRUE(matcher && matcher->match("valid.test"));
    ASSERT_EQ(read_file_text(path), initial_disk);

    // Adding only comments/whitespace short-circuits without rebuilding matcher.
    const std::string commented_disk = "# keep user comment\n# extra comment\n\n  full:valid.test  \nfull:bad domain\n";
    {
        std::ofstream ofs(path);
        ofs << commented_disk;
    }
    std::shared_ptr<const veladns::domain_matcher> matcher_same;
    ASSERT_TRUE(managed.reload(matcher_same, stats, accepted, unchanged, warning, err));
    ASSERT_TRUE(unchanged);
    ASSERT_TRUE(matcher_same == nullptr);
    ASSERT_EQ(read_file_text(path), commented_disk);

    // Corrupt with all-invalid rules -> keeps previous matcher in memory and leaves disk untouched.
    const std::string bad_disk = "full:only bad line\n";
    {
        std::ofstream ofs(path);
        ofs << bad_disk;
    }
    std::shared_ptr<const veladns::domain_matcher> matcher2;
    ASSERT_TRUE(managed.reload(matcher2, stats, accepted, unchanged, warning, err));
    ASSERT_TRUE(unchanged);
    ASSERT_FALSE(warning.empty());
    ASSERT_TRUE(matcher2 == nullptr);
    ASSERT_EQ(read_file_text(path), bad_disk);
}

VELADNS_TEST(hosts_matcher_and_nondestructive_reload) {
    veladns::hosts_matcher hm;
    veladns::hosts_stats stats{};
    std::string canonical;
    std::string err;

    const std::string raw =
        "# Local LAN hosts\n"
        "192.168.1.10 nas.lan nas NAS.LAN. # inline comment\n"
        "fd00:0000::10 nas.lan\n"
        "fd00::10 NAS.lan\n"
        "invalid_ip bad.lan\n"
        "10.0.0.1\n";
    hm.load_text(raw, stats, canonical);
    ASSERT_EQ(stats.meaningful_, static_cast<std::size_t>(5));
    ASSERT_EQ(stats.accepted_, static_cast<std::size_t>(3));
    ASSERT_EQ(stats.rejected_, static_cast<std::size_t>(2));

    const auto* e = hm.find_host("nas.lan.");
    ASSERT_TRUE(e != nullptr);
    ASSERT_EQ(e->ipv4_.size(), static_cast<std::size_t>(1));
    ASSERT_EQ(e->ipv4_[0], (std::array<std::uint8_t, 4>{192, 168, 1, 10}));
    ASSERT_EQ(e->ipv6_.size(), static_cast<std::size_t>(1));
    ASSERT_EQ(e->ipv6_[0], (std::array<std::uint8_t, 16>{0xFD, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10}));

    const auto* alias = hm.find_host("nas");
    ASSERT_TRUE(alias != nullptr);
    ASSERT_EQ(alias->ipv4_.size(), static_cast<std::size_t>(1));

    const auto* ptr4 = hm.find_ptr("10.1.168.192.in-addr.arpa");
    ASSERT_TRUE(ptr4 != nullptr);
    ASSERT_EQ(ptr4->size(), static_cast<std::size_t>(2));
    ASSERT_EQ((*ptr4)[0], std::string("nas.lan"));
    ASSERT_EQ((*ptr4)[1], std::string("nas"));

    const auto* ptr6 = hm.find_ptr("0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa");
    ASSERT_TRUE(ptr6 != nullptr);
    ASSERT_EQ(ptr6->size(), 1u);
    ASSERT_EQ((*ptr6)[0], std::string("nas.lan"));

    const veladns_test::temp_directory dir;
    const auto path = (dir.path_ / "hosts.txt").string();
    {
        std::ofstream ofs(path);
        ofs << "# user header\n192.168.1.1 router.lan\n";
    }
    veladns::managed_hosts_file managed(path);
    std::shared_ptr<const veladns::hosts_matcher> h1;
    bool unchanged = false;
    std::string warning;
    ASSERT_TRUE(managed.reload(h1, stats, unchanged, warning, err));
    ASSERT_FALSE(unchanged);
    ASSERT_TRUE(h1 && h1->find_host("router.lan") != nullptr);

    // Rewriting with different spacing/comments keeps canonical unchanged.
    {
        std::ofstream ofs(path);
        ofs << "192.168.1.1    router.lan  # comment\n";
    }
    std::shared_ptr<const veladns::hosts_matcher> h2;
    ASSERT_TRUE(managed.reload(h2, stats, unchanged, warning, err));
    ASSERT_TRUE(unchanged);
    ASSERT_TRUE(h2 == nullptr);

    // Removing hosts file clears table cleanly.
    std::filesystem::remove(path);
    std::shared_ptr<const veladns::hosts_matcher> h3;
    ASSERT_TRUE(managed.reload(h3, stats, unchanged, warning, err));
    ASSERT_FALSE(unchanged);
    ASSERT_TRUE(h3 && h3->host_count() == 0);
}

VELADNS_TEST(managed_rules_large_file_long_regex_and_read_errors) {
    namespace fs = std::filesystem;
    const veladns_test::temp_directory dir;
    const auto path = (dir.path_ / "realip.txt").string();
    std::string disk = "#";
    disk.resize((1u << 20) + 1, 'x');
    disk += "\nfull:boundary.test\n";
    std::ofstream(path) << disk;

    veladns::managed_rule_file file(path);
    std::shared_ptr<const veladns::domain_matcher> next;
    veladns::rule_stats stats{};
    std::size_t accepted = 0;
    bool unchanged = false;
    std::string warning;
    std::string err;
    auto reload = [&]() {
        return file.reload(next, stats, accepted, unchanged, warning, err);
    };

    ASSERT_TRUE(reload());
    ASSERT_TRUE(next && next->match("boundary.test"));
    ASSERT_FALSE(unchanged);
    ASSERT_TRUE(warning.empty());
    ASSERT_EQ(read_file_text(path), disk);
    const auto previous = next;

    // A failed read is not a deletion. Restoring the same rules must remain a no-op.
    fs::remove(path);
    fs::create_directory(path);
    ASSERT_FALSE(reload());
    ASSERT_TRUE(!err.empty() && !next);
    fs::remove(path);
    std::ofstream(path) << "full:boundary.test\n";
    ASSERT_TRUE(reload());
    ASSERT_TRUE(unchanged && !next);
    ASSERT_TRUE(previous->match("boundary.test"));

    std::ofstream(path) << disk << "regexp:^[" << std::string(5000, 'a') << "z]\\.test$\n";
    ASSERT_TRUE(reload());
    ASSERT_TRUE(next && next->match("z.test") && !next->match("b.test"));
    ASSERT_EQ(accepted, 2u);
    ASSERT_TRUE(warning.empty());
    fs::resize_file(path, 0);
    ASSERT_TRUE(reload());
    ASSERT_TRUE(next && !next->match("boundary.test") && !next->match("z.test"));
}

VELADNS_TEST(managed_hosts_large_file_and_recovery) {
    namespace fs = std::filesystem;
    const veladns_test::temp_directory dir;
    const auto path = (dir.path_ / "hosts.txt").string();
    std::string disk = "#";
    disk.resize((1u << 20) + 1, 'x');
    disk += "\n192.0.2.1 boundary.test\n";
    std::ofstream(path) << disk;

    veladns::managed_hosts_file file(path);
    std::shared_ptr<const veladns::hosts_matcher> next;
    veladns::hosts_stats stats{};
    bool unchanged = false;
    std::string warning;
    std::string err;
    auto reload = [&]() {
        return file.reload(next, stats, unchanged, warning, err);
    };

    ASSERT_TRUE(reload());
    ASSERT_TRUE(next && next->find_host("boundary.test"));
    ASSERT_TRUE(next->find_ptr("1.2.0.192.in-addr.arpa"));
    ASSERT_FALSE(unchanged);
    ASSERT_TRUE(warning.empty());
    ASSERT_EQ(read_file_text(path), disk);

    std::ofstream(path) << "bad-ip bad.test\n";
    ASSERT_TRUE(reload());
    ASSERT_TRUE(unchanged && !next);
    ASSERT_FALSE(warning.empty());

    fs::remove(path);
    fs::create_directory(path);
    ASSERT_FALSE(reload());
    ASSERT_TRUE(!err.empty() && !next);
    fs::remove(path);
    std::ofstream(path) << "192.0.2.1 boundary.test\n";
    ASSERT_TRUE(reload());
    ASSERT_TRUE(unchanged && !next);

    std::ofstream(path) << "#" << std::string(1u << 20, 'x') << "\n192.0.2.2 recovered.test\n";
    ASSERT_TRUE(reload());
    ASSERT_TRUE(next && next->find_host("recovered.test") && !next->find_host("boundary.test"));
    ASSERT_TRUE(next->find_ptr("2.2.0.192.in-addr.arpa"));
    ASSERT_TRUE(warning.empty());
    fs::resize_file(path, 0);
    ASSERT_TRUE(reload());
    ASSERT_TRUE(next && next->host_count() == 0 && next->ptr_count() == 0);
}

VELADNS_TEST(private_domains_matcher_coverage) {
    const auto priv = veladns::build_private_domains_matcher();
    ASSERT_TRUE(priv.match("localhost"));
    ASSERT_TRUE(priv.match("router.lan"));
    ASSERT_TRUE(priv.match("printer.local"));
    ASSERT_TRUE(priv.match("pc.localdomain"));
    ASSERT_TRUE(priv.match("nas.home.arpa"));
    ASSERT_TRUE(priv.match("app.internal"));
    ASSERT_TRUE(priv.match("host.invalid"));
    ASSERT_TRUE(priv.match("hidden.onion"));

    // RFC 1918 / CGNAT / Fake-IP (198.18.0.0/15) / IPv6 ULA & Link-Local reverse PTRs.
    ASSERT_TRUE(priv.match("1.0.0.10.in-addr.arpa"));
    ASSERT_TRUE(priv.match("1.1.168.192.in-addr.arpa"));
    ASSERT_TRUE(priv.match("42.0.18.198.in-addr.arpa"));
    ASSERT_TRUE(priv.match("1.0.19.198.in-addr.arpa"));
    ASSERT_TRUE(priv.match("1.0.16.172.in-addr.arpa"));
    ASSERT_TRUE(priv.match("1.0.31.172.in-addr.arpa"));
    ASSERT_TRUE(priv.match("1.0.64.100.in-addr.arpa"));
    ASSERT_TRUE(priv.match("1.0.127.100.in-addr.arpa"));
    ASSERT_TRUE(priv.match("2.4.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.7.8.9.a.b.c.d.e.f.d.f.ip6.arpa"));
    ASSERT_TRUE(priv.match("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa"));
    ASSERT_TRUE(priv.match("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa"));
    ASSERT_TRUE(priv.match("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"));

    // Public domains, .test, and public PTRs must not be intercepted.
    ASSERT_FALSE(priv.match("example.com"));
    ASSERT_FALSE(priv.match("service.test"));
    ASSERT_FALSE(priv.match("1.1.1.1.in-addr.arpa"));
    ASSERT_FALSE(priv.match("1.0.15.172.in-addr.arpa"));
}
