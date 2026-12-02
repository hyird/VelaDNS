#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "domain_rules.hpp"
#include "test_harness.hpp"

VELADNS_TEST(domain_matcher_types_and_zero_alloc) {
    veladns::domain_matcher m;
    std::string err;
    ASSERT_TRUE(m.add_rule("domain:example.com", err));
    ASSERT_TRUE(m.add_rule("full:only.exact.test", err));
    ASSERT_TRUE(m.add_rule("keyword:mycdn", err));
    ASSERT_TRUE(m.add_rule("regexp:^video-[0-9]+\\.cdn\\.net$", err));

    ASSERT_TRUE(m.match("example.com"));
    ASSERT_TRUE(m.match("a.b.example.com."));
    ASSERT_FALSE(m.match("notexample.com"));

    ASSERT_TRUE(m.match("only.exact.test"));
    ASSERT_FALSE(m.match("sub.only.exact.test"));

    ASSERT_TRUE(m.match("edge.mycdn.org"));
    ASSERT_TRUE(m.match("video-42.cdn.net"));
    ASSERT_FALSE(m.match("video-abc.cdn.net"));
}

VELADNS_TEST(rule_sanitization_and_managed_restore) {
    std::vector<std::string> rules;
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
    ASSERT_TRUE(veladns::sanitize_rules(raw, rules, cleaned, stats, err));
    ASSERT_EQ(stats.meaningful_, static_cast<std::size_t>(5));
    ASSERT_EQ(stats.rejected_, static_cast<std::size_t>(3));
    ASSERT_EQ(rules.size(), static_cast<std::size_t>(2));
    ASSERT_EQ(cleaned, std::string("domain:example.com\nfull:dns.google\n"));

    // Managed rule file sanitizes on disk and restores last_good_ if all entries become invalid.
    const auto dir = std::filesystem::current_path() / "veladns_test_rules_tmp";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const auto path = (dir / "proxy.txt").string();
    {
        std::ofstream ofs(path);
        ofs << "full:valid.test\nfull:bad domain\n";
    }

    veladns::managed_rule_file managed(path);
    std::shared_ptr<const veladns::domain_matcher> matcher;
    std::size_t accepted = 0;
    bool unchanged = false;
    ASSERT_TRUE(managed.reload(matcher, stats, accepted, unchanged, err));
    ASSERT_EQ(accepted, static_cast<std::size_t>(1));
    ASSERT_FALSE(unchanged);
    ASSERT_TRUE(matcher && matcher->match("valid.test"));

    // Reloading unchanged sanitized content short-circuits without rebuilding matcher.
    std::shared_ptr<const veladns::domain_matcher> matcher_same;
    ASSERT_TRUE(managed.reload(matcher_same, stats, accepted, unchanged, err));
    ASSERT_TRUE(unchanged);
    ASSERT_TRUE(matcher_same == nullptr);

    // Corrupt with all-invalid rules -> must restore previous valid file.
    {
        std::ofstream ofs(path);
        ofs << "full:only bad line\n";
    }
    std::shared_ptr<const veladns::domain_matcher> matcher2;
    ASSERT_TRUE(managed.reload(matcher2, stats, accepted, unchanged, err));
    ASSERT_TRUE(unchanged);
    ASSERT_TRUE(matcher2 == nullptr);
    {
        std::ifstream ifs(path);
        std::ostringstream oss;
        oss << ifs.rdbuf();
        ASSERT_EQ(oss.str(), std::string("full:valid.test\n"));
    }

    std::filesystem::remove_all(dir);
}

VELADNS_TEST(private_domains_matcher_coverage) {
    auto priv = veladns::build_private_domains_matcher();
    ASSERT_TRUE(priv->match("localhost"));
    ASSERT_TRUE(priv->match("router.lan"));
    ASSERT_TRUE(priv->match("printer.local"));
    ASSERT_TRUE(priv->match("nas.home.arpa"));
    ASSERT_TRUE(priv->match("app.internal"));
    ASSERT_FALSE(priv->match("example.com"));
}
