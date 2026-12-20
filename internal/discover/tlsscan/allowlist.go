package tlsscan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"pqtrail/internal/jcs"
)

// AllowlistVersion is the only accepted value of Allowlist.Version.
const AllowlistVersion = "pqtrail-targets/v0.1"

// Limits of an allowlist.
const (
	MaxAllowlistBytes     = 256 << 10
	MaxTargets            = 100
	MaxAuthorizationBytes = 1000
)

// Allowlist names the servers that the operator is authorised to scan:
//
//	{"version": "pqtrail-targets/v0.1",
//	 "authorization": "who permitted the scan, and on what basis",
//	 "targets": [{"host": "www.example.org", "port": 443, "serverName": "example.org"}]}
type Allowlist struct {
	Version       string
	Authorization string // written to the CBOM
	Targets       []Target
}

// Target is one server. Host is a fully qualified name in ASCII form or an IP
// address. ServerName is the name sent as SNI; if it is empty, Host is sent
// (nothing for an IP address).
type Target struct {
	Host       string
	Port       int
	ServerName string
	// AllowPrivate lets the name of the target resolve to an address that is
	// not public (loopback, private, ...). Without it, whoever controls the DNS
	// record could point the scan into the operator's own network. It has no
	// effect on an IP address, which the operator has named themselves.
	AllowPrivate bool
}

// Location is the host:port form used in the CBOM.
func (t Target) Location() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

func (t Target) sni() string {
	if t.ServerName != "" {
		return t.ServerName
	}
	if _, err := netip.ParseAddr(t.Host); err == nil {
		return ""
	}
	return t.Host
}

// ParseAllowlist reads the JSON form of an allowlist. Anything that is unknown,
// duplicated, null or not an exact target is an error. The result has
// lower-case names and a sanitised authorization text.
func ParseAllowlist(raw []byte) (*Allowlist, error) {
	if len(raw) > MaxAllowlistBytes {
		return nil, fmt.Errorf("tlsscan: allowlist is larger than %d bytes", MaxAllowlistBytes)
	}
	// Enforces duplicate-free members, valid UTF-8 and no trailing data.
	canon, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("tlsscan: allowlist: %w", err)
	}
	var a Allowlist
	var targets []json.RawMessage
	err = object(canon, []member{
		{"version", &a.Version, true}, {"authorization", &a.Authorization, true}, {"targets", &targets, true},
	})
	if err != nil {
		return nil, fmt.Errorf("tlsscan: allowlist: %w", err)
	}
	if len(targets) > MaxTargets {
		return nil, tooManyTargets(len(targets))
	}
	for i, r := range targets {
		var t Target
		err := object(r, []member{{"host", &t.Host, true}, {"port", &t.Port, true}, {"serverName", &t.ServerName, false},
			{"allowPrivate", &t.AllowPrivate, false}})
		if err == nil && t.ServerName == "" && bytes.Contains(r, []byte(`"serverName"`)) {
			err = errors.New(`member "serverName" is empty`)
		}
		if err != nil {
			return nil, fmt.Errorf("tlsscan: target %d: %w", i+1, err)
		}
		a.Targets = append(a.Targets, t)
	}
	return a.checked()
}

func tooManyTargets(n int) error {
	return fmt.Errorf("tlsscan: %d targets, at most %d are allowed", n, MaxTargets)
}

type member struct {
	name     string
	dst      any
	required bool
}

// object decodes a JSON object. Unlike encoding/json it compares member names
// exactly and rejects null.
func object(raw []byte, members []member) error {
	if len(raw) == 0 || raw[0] != '{' {
		return errors.New("not a JSON object")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return errors.New("not a JSON object")
	}
	for _, f := range members {
		v, ok := m[f.name]
		if !ok {
			if f.required {
				return fmt.Errorf("member %q is missing", f.name)
			}
			continue
		}
		delete(m, f.name)
		if string(v) == "null" {
			return fmt.Errorf("member %q is null", f.name)
		}
		if err := json.Unmarshal(v, f.dst); err != nil {
			return fmt.Errorf("member %q has the wrong type", f.name)
		}
	}
	if len(m) > 0 {
		return errors.New("unknown member")
	}
	return nil
}

// checked validates a, which may also have been built in code, and returns a
// normalised copy.
func (a *Allowlist) checked() (*Allowlist, error) {
	if a == nil {
		return nil, errors.New("tlsscan: no allowlist: nothing may be scanned")
	}
	if a.Version != AllowlistVersion {
		return nil, fmt.Errorf("tlsscan: allowlist version must be %q", AllowlistVersion)
	}
	auth, err := cleanAuthorization(a.Authorization)
	if err != nil {
		return nil, err
	}
	if len(a.Targets) == 0 {
		return nil, errors.New("tlsscan: allowlist has no targets")
	}
	if len(a.Targets) > MaxTargets {
		return nil, tooManyTargets(len(a.Targets))
	}
	out := &Allowlist{Version: a.Version, Authorization: auth}
	seen := map[string]int{}
	for i, t := range a.Targets {
		t, err := t.checked()
		if err != nil {
			return nil, fmt.Errorf("tlsscan: target %d: %w", i+1, err)
		}
		key := t.Location() + " " + t.sni()
		if j, dup := seen[key]; dup {
			return nil, fmt.Errorf("tlsscan: target %d is the same as target %d", i+1, j)
		}
		seen[key] = i + 1
		out.Targets = append(out.Targets, t)
	}
	return out, nil
}

func (t Target) checked() (Target, error) {
	if t.Port < 1 || t.Port > 65535 {
		return t, errors.New("port must be a number from 1 to 65535")
	}
	if ip, err := netip.ParseAddr(t.Host); err == nil {
		if ip.Zone() != "" || ip.Is4In6() || !scannable(ip) {
			return t, errors.New("host is not a usable unicast address")
		}
		t.Host = ip.String()
	} else if t.Host, err = hostname(t.Host); err != nil {
		return t, fmt.Errorf("host %w", err)
	}
	if t.ServerName != "" {
		var err error
		if t.ServerName, err = hostname(t.ServerName); err != nil {
			return t, fmt.Errorf("serverName %w", err)
		}
	}
	return t, nil
}

// nonPublic are the ranges, besides those netip knows, that do not lead to a
// public server.
var nonPublic = prefixes("0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
	"::/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:db8::/32", "2002::/16", "fec0::/10")

// nat64 is the well-known prefix under which IPv6-only networks reach IPv4.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// metadataServices answer on addresses that are not link-local.
var metadataServices = prefixes("fd00:ec2::254/128", "100.100.100.200/32")

func prefixes(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func contains(list []netip.Prefix, ip netip.Addr) bool {
	return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// resolvable says whether a name may lead to ip. The metadata services of
// clouds are never reached through a name.
func resolvable(ip netip.Addr, allowPrivate bool) bool {
	if nat64.Contains(ip) {
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte(b[12:]))
	}
	if !scannable(ip) || contains(metadataServices, ip) {
		return false
	}
	return allowPrivate || ip.IsGlobalUnicast() && !ip.IsPrivate() && !contains(nonPublic, ip)
}

// scannable excludes addresses that are no single server, and link-local ones,
// where cloud metadata services live.
func scannable(ip netip.Addr) bool {
	return ip.IsValid() && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast() &&
		ip != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// hostname accepts letters, digits, hyphens and underscores in dot-separated
// labels. That excludes wildcards, CIDR, ranges, URLs and userinfo. Names
// ending in a number are refused because system resolvers read forms like
// 127.1 or 0x7f000001 as addresses, and so are ranges like 10.0.0.1-9.
func hostname(s string) (string, error) {
	if s == "" || len(s) > 253 {
		return "", errors.New("must be a name of 1 to 253 characters")
	}
	s = strings.ToLower(s)
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", errors.New("is not a valid name")
		}
		for i := range len(l) {
			if c := l[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return "", errors.New("must be one exact ASCII name or IP address (no wildcard, network, range, port or URL)")
			}
		}
	}
	last := labels[len(labels)-1]
	if strings.Trim(last, "0123456789-") == "" || strings.HasPrefix(last, "0x") {
		return "", errors.New("ends in a number but is not an IP address")
	}
	return s, nil
}

// cleanAuthorization folds white space and replaces characters that cannot be
// seen. Too long a text is an error: a cut one could say something else.
func cleanAuthorization(s string) (string, error) {
	if len(s) > MaxAuthorizationBytes {
		return "", fmt.Errorf("tlsscan: authorization is longer than %d bytes", MaxAuthorizationBytes)
	}
	if !utf8.ValidString(s) {
		return "", errors.New("tlsscan: authorization is not valid UTF-8")
	}
	s = strings.Join(strings.Fields(s), " ")
	meaningful := false
	s = strings.Map(func(r rune) rune {
		if r == ' ' {
			return r
		}
		if invisible(r) {
			return unicode.ReplacementChar
		}
		meaningful = meaningful || unicode.IsLetter(r) || unicode.IsNumber(r)
		return r
	}, s)
	if !meaningful {
		return "", errors.New("tlsscan: authorization is blank; it must say who permitted the scan and on what basis")
	}
	return s, nil
}

func invisible(r rune) bool {
	switch r {
	case 0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0: // fillers that count as letters, marks or symbols
		return true
	}
	return !unicode.IsGraphic(r) || unicode.Is(unicode.Variation_Selector, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r)
}
