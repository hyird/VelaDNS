//go:build linux

package configtest

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
)

func TestProxyMappingsNeverFallback(t *testing.T) {
	for _, mode := range []string{"auto", "secure"} {
		t.Run(mode, func(t *testing.T) {
			var realQueries, mihomoQueries, mihomoRcode atomic.Int32
			realAddr := mockResolver(t, "udp", dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				realQueries.Add(1)
				r := new(dns.Msg)
				r.SetReply(q)
				r.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("203.0.113.10"),
				}}
				_ = w.WriteMsg(r)
			}))
			mihomoAddr := mockResolver(t, "tcp", dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				mihomoQueries.Add(1)
				r := new(dns.Msg)
				r.SetRcode(q, int(mihomoRcode.Load()))
				if r.Rcode == dns.RcodeSuccess && q.Question[0].Name != "nodata.proxy.test." {
					hdr := dns.RR_Header{Name: q.Question[0].Name, Rrtype: q.Question[0].Qtype, Class: dns.ClassINET, Ttl: 60}
					if hdr.Rrtype == dns.TypeA {
						r.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.ParseIP("198.18.0.42")}}
					} else if hdr.Rrtype == dns.TypeTXT {
						r.Answer = []dns.RR{&dns.TXT{Hdr: hdr, Txt: []string{"from-mihomo"}}}
					}
				}
				_ = w.WriteMsg(r)
			}))
			instance := proxyTestRuntime(t, mode, realAddr, mihomoAddr)
			query := func(entry, name string, qtype uint16) (*dns.Msg, error) {
				t.Helper()
				q := new(dns.Msg)
				q.SetQuestion(name, qtype)
				qCtx := query_context.NewContext(q)
				// A previous real answer must never survive entry into the proxy path.
				stale := new(dns.Msg)
				stale.SetReply(q)
				stale.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("203.0.113.99"),
				}}
				if entry == "foreign_path" {
					qCtx.SetResponse(stale)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				err := instance.GetPlugin(entry).(sequence.Executable).Exec(ctx, qCtx)
				return qCtx.R(), err
			}

			// Warm the real cache first: strict proxy routing must ignore it.
			for _, name := range []string{"user.proxy.test.", "bundled.test."} {
				if r, err := query("secure_listener_path", name, dns.TypeA); err != nil || r == nil {
					t.Fatalf("warm real cache: response=%v err=%v", r, err)
				}
			}
			realBefore := realQueries.Load()
			for _, name := range []string{"user.proxy.test.", "bundled.test."} {
				for _, qtype := range []uint16{dns.TypeA, dns.TypeTXT} {
					r, err := query("main_sequence", name, qtype)
					if mode == "secure" {
						if err != nil || r == nil || r.Rcode != dns.RcodeServerFailure || len(r.Answer) != 0 {
							t.Fatalf("disabled proxy: response=%v err=%v", r, err)
						}
					} else if err != nil || r == nil || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 ||
						(qtype == dns.TypeA && r.Answer[0].(*dns.A).A.String() != "198.18.0.42") ||
						(qtype == dns.TypeTXT && r.Answer[0].(*dns.TXT).Txt[0] != "from-mihomo") {
						t.Fatalf("healthy proxy: response=%v err=%v", r, err)
					}
				}
			}
			if mode == "auto" {
				mihomoRcode.Store(dns.RcodeNameError)
				if r, err := query("main_sequence", "user.proxy.test.", dns.TypeA); err != nil || r == nil || r.Rcode != dns.RcodeNameError {
					t.Fatalf("proxy NXDOMAIN changed: response=%v err=%v", r, err)
				}
				mihomoRcode.Store(dns.RcodeSuccess)
				if r, err := query("main_sequence", "nodata.proxy.test.", dns.TypeA); err != nil || r == nil || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
					t.Fatalf("proxy NODATA changed: response=%v err=%v", r, err)
				}
				mihomoRcode.Store(dns.RcodeServerFailure)
				for _, entry := range []string{"foreign_path", "main_sequence"} {
					for _, qtype := range []uint16{dns.TypeA, dns.TypeTXT} {
						if r, err := query(entry, "user.proxy.test.", qtype); err == nil || r != nil {
							t.Fatalf("failed proxy retained an answer: response=%v err=%v", r, err)
						}
					}
				}
				before := mihomoQueries.Load()
				if r, err := query("main_sequence", "bundled.test.", dns.TypeA); err == nil || r != nil {
					t.Fatalf("open circuit retained an answer: response=%v err=%v", r, err)
				}
				if mihomoQueries.Load() != before {
					t.Fatal("open circuit did not suppress upstream queries")
				}
				mihomoRcode.Store(dns.RcodeSuccess)
				time.Sleep(1100 * time.Millisecond)
				if r, err := query("main_sequence", "bundled.test.", dns.TypeA); err != nil || r == nil || len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "198.18.0.42" {
					t.Fatalf("proxy failed to recover: response=%v err=%v", r, err)
				}
			} else if mihomoQueries.Load() != 0 {
				t.Fatal("secure mode unexpectedly queried Mihomo")
			}
			if realQueries.Load() != realBefore {
				t.Fatal("proxy mapping queried the real resolver")
			}
			if r, err := query("main_sequence", "direct.proxy.test.", dns.TypeA); err != nil || r == nil || len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "203.0.113.10" {
				t.Fatalf("explicit direct override stopped working: response=%v err=%v", r, err)
			}
			// Unknown names retain their existing encrypted fallback policy.
			mihomoRcode.Store(dns.RcodeServerFailure)
			if r, err := query("main_sequence", "unknown.test.", dns.TypeA); err != nil || r == nil || len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "203.0.113.10" {
				t.Fatalf("unknown-name fallback stopped working: response=%v err=%v", r, err)
			}
		})
	}
}

func proxyTestRuntime(t *testing.T, mode, realAddr, mihomoAddr string) *coremain.Mosdns {
	t.Helper()
	dir := t.TempDir()
	direct, proxy, bundled, cidr := filepath.Join(dir, "direct.txt"), filepath.Join(dir, "proxy.txt"), filepath.Join(dir, "bundled.txt"), filepath.Join(dir, "cncidr.txt")
	writeFile(t, direct, "full:direct.proxy.test\n")
	writeFile(t, proxy, "domain:proxy.test\n")
	writeFile(t, bundled, "full:bundled.test\n")
	writeFile(t, cidr, "1.0.1.0/24\n")
	foreignName := "foreign-secure.yaml"
	if mode == "auto" {
		foreignName = "foreign-mihomo.yaml.tmpl"
	}
	foreign := strings.NewReplacer(
		"__AUTO_FORWARD_ENDPOINT__", mihomoAddr,
		"127.0.0.1:5306", realAddr,
		"failure_threshold: 5", "failure_threshold: 1",
		"max_backoff_millis: 30000", "max_backoff_millis: 1000",
	).Replace(readFile(t, filepath.Join("..", "..", "config", foreignName)))
	foreignPath := filepath.Join(dir, "foreign.yaml")
	writeFile(t, foreignPath, foreign)
	main := strings.NewReplacer(
		"__LOG_LEVEL__", "error",
		"/run/veladns/foreign.yaml", foreignPath,
		"/run/veladns/supervisor.sock", filepath.Join(dir, "supervisor.sock"),
		"/data/direct.txt", direct,
		"/data/proxy.txt", proxy,
		"/usr/share/veladns/rules/proxy.txt", bundled,
		"/usr/share/veladns/rules/cncidr.txt", cidr,
		"127.0.0.1:5306", realAddr,
		"127.0.0.1:5305", realAddr,
		"http: '0.0.0.0:5308'", "http: ''",
		"listen: '0.0.0.0:53'", "listen: '127.0.0.1:0'",
		"listen: '0.0.0.0:5304'", "listen: '127.0.0.1:0'",
	).Replace(readFile(t, filepath.Join("..", "..", "config", "mosdns.yaml.tmpl")))
	mainPath := filepath.Join(dir, "mosdns.yaml")
	writeFile(t, mainPath, main)
	instance, err := coremain.NewMosdns(decodeConfig(t, mainPath))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		instance.CloseWithErr(nil)
		if err := instance.GetSafeClose().WaitClosed(); err != nil {
			t.Error(err)
		}
	})
	return instance
}

func mockResolver(t *testing.T, network string, handler dns.Handler) string {
	t.Helper()
	server := &dns.Server{Handler: handler}
	var addr string
	if network == "tcp" {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server.Listener = listener
		addr = listener.Addr().String()
	} else {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server.PacketConn = conn
		addr = conn.LocalAddr().String()
	}
	ready, done := make(chan struct{}), make(chan error, 1)
	server.NotifyStartedFunc = func() { close(ready) }
	go func() { done <- server.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() {
		if err := server.Shutdown(); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return addr
}
