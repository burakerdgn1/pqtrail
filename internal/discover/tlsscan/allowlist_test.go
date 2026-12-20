package tlsscan

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

type countingResolver struct {
	calls []string
	ips   []netip.Addr
}

func (r *countingResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.calls = append(r.calls, host)
	return r.ips, nil
}

// Without a valid allowlist nothing is looked up and nothing is contacted.
func TestScanWithoutAllowlistContactsNothing(t *testing.T) {
	good := Target{Host: "scan.pqtrail.test", Port: 443}
	cases := map[string]*Allowlist{
		"nil":               nil,
		"empty":             {},
		"no targets":        allow(),
		"no authorization":  {Version: AllowlistVersion, Targets: []Target{good}},
		"blank":             {Version: AllowlistVersion, Authorization: " \u200b\u3164 ", Targets: []Target{good}},
		"version":           {Version: "v1", Authorization: "x", Targets: []Target{good}},
		"wildcard":          allow(Target{Host: "*.pqtrail.test", Port: 443}),
		"network":           allow(Target{Host: "10.0.0.0/8", Port: 443}),
		"port zero":         allow(Target{Host: "scan.pqtrail.test"}),
		"one bad of two":    allow(good, Target{Host: "169.254.169.254", Port: 80}),
		"duplicate":         allow(good, good),
		"too many":          allow(make([]Target, MaxTargets+1)...),
		"bad server name":   allow(Target{Host: "127.0.0.1", Port: 443, ServerName: "a b"}),
		"mapped v4 address": allow(Target{Host: "::ffff:127.0.0.1", Port: 443}),
	}
	for name, a := range cases {
		t.Run(name, func(t *testing.T) {
			r := &countingResolver{ips: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
			dials := 0
			b, err := Scan(context.Background(), a, Options{Resolver: r, Dial: func(context.Context, string, string) (net.Conn, error) {
				dials++
				return nil, net.ErrClosed
			}})
			if err == nil || b != nil {
				t.Fatalf("Scan: %v, %v; want an error", b, err)
			}
			if dials != 0 || len(r.calls) != 0 {
				t.Fatalf("contacted: %d dials, lookups %v", dials, r.calls)
			}
		})
	}
}

// The package can reach the network only through Options.Dial and
// Options.Resolver, whose defaults are used in withDefaults alone. A new call
// of net or tls that connects, listens or looks up would be another path.
func TestNoOtherNetworkPath(t *testing.T) {
	forbidden := map[string][]string{
		"net":  {"Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "DialUnix", "Listen", "ListenPacket", "LookupHost", "LookupIP", "LookupAddr", "LookupCNAME", "Dialer", "Resolver", "DefaultResolver"},
		"tls":  {"Dial", "DialWithDialer", "Dialer", "Listen"},
		"http": {"Get", "Post", "Head", "DefaultClient", "DefaultTransport", "Client", "Transport"},
	}
	// The two defaults.
	expected := []string{"net.DefaultResolver", "net.Dialer"}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			if p := imp.Path.Value; p == `"net/http"` || p == `"os/exec"` || p == `"syscall"` && e.Name() != "probe.go" {
				t.Errorf("%s imports %s", e.Name(), p)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok {
				if x, ok := s.X.(*ast.Ident); ok && slices.Contains(forbidden[x.Name], s.Sel.Name) {
					found = append(found, x.Name+"."+s.Sel.Name)
				}
			}
			return true
		})
	}
	slices.Sort(found)
	found = slices.Compact(found)
	if !slices.Equal(found, expected) {
		t.Fatalf("network references %v, want %v", found, expected)
	}
}

const validAllowlist = `{"version":"pqtrail-targets/v0.1","authorization":"  owner   of the host, ticket 7 ",
"targets":[{"host":"WWW.Example.org","port":443},{"host":"192.0.2.1","port":8443,"serverName":"example.org"},{"host":"2001:DB8::1","port":1}]}`

func TestParseAllowlist(t *testing.T) {
	a, err := ParseAllowlist([]byte(validAllowlist))
	if err != nil {
		t.Fatal(err)
	}
	want := []Target{{"www.example.org", 443, "", false}, {"192.0.2.1", 8443, "example.org", false}, {"2001:db8::1", 1, "", false}}
	if !slices.Equal(a.Targets, want) || a.Authorization != "owner of the host, ticket 7" {
		t.Fatalf("%+v", a)
	}
}

func TestParseAllowlistRejects(t *testing.T) {
	entry := func(target string) string {
		return `{"version":"pqtrail-targets/v0.1","authorization":"x","targets":[` + target + `]}`
	}
	host := func(h string) string { return entry(`{"host":"` + h + `","port":443}`) }
	cases := []string{
		``, `null`, `[]`, `{}`, validAllowlist + `{}`,
		entry(``),
		strings.Replace(validAllowlist, `"authorization"`, `"Authorization"`, 1),
		strings.Replace(validAllowlist, `"version":`, `"extra":1,"version":`, 1),
		strings.Replace(validAllowlist, `"version":`, `"authorization":"y","version":`, 1),
		entry(`null`),
		entry(`{"host":"a.test"}`),
		entry(`{"host":"a.test","port":null}`),
		entry(`{"host":"a.test","port":443,"allowPrivate":"true"}`),
		entry(`{"host":"a.test","port":"443"}`),
		entry(`{"host":"a.test","port":"1-1000"}`),
		entry(`{"host":"a.test","port":65536}`),
		entry(`{"host":"a.test","port":-1}`),
		entry(`{"host":"a.test","port":443,"serverName":""}`),
		entry(`{"host":"a.test","port":443,"ports":[1]}`),
		host(""), host("*"), host("*.example.org"), host("10.0.0.0/24"), host("10.0.0.1-9"), host("10.0.0.*"),
		host("https://example.org"), host("user@example.org"), host("example.org:443"), host("example.org."),
		host("127.1"), host("0x7f000001"), host("2130706433"), host("0.0.0.0"), host("::"), host("224.0.0.1"),
		host("255.255.255.255"), host("169.254.169.254"), host("fe80::1"), host("fe80::1%25eth0"), host("exämple.org"),
		`{"version":"pqtrail-targets/v0.1","authorization":"x","targets":[` + strings.Repeat(" ", MaxAllowlistBytes) + `]}`,
		`{"version":"pqtrail-targets/v0.1","authorization":"` + strings.Repeat("x", MaxAuthorizationBytes+1) + `","targets":[{"host":"a.test","port":1}]}`,
	}
	for _, c := range cases {
		if a, err := ParseAllowlist([]byte(c)); err == nil {
			t.Errorf("accepted %.200q: %+v", c, a)
		}
	}
}

func FuzzParseAllowlist(f *testing.F) {
	f.Add([]byte(validAllowlist))
	f.Add([]byte(`{"version":"pqtrail-targets/v0.1","authorization":"x","targets":[{"host":"*","port":0}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		a, err := ParseAllowlist(raw)
		if err != nil {
			return
		}
		if len(a.Targets) == 0 || len(a.Targets) > MaxTargets || a.Authorization == "" {
			t.Fatalf("%+v", a)
		}
		for _, x := range a.Targets {
			if x.Port < 1 || x.Port > 65535 || strings.ContainsAny(x.Host, "*/ @") {
				t.Fatalf("target %+v", x)
			}
		}
		if _, err := a.checked(); err != nil {
			t.Fatalf("result does not pass again: %v", err)
		}
	})
}
