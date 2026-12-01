package domainfence

import (
	"context"
	"go/parser"
	"go/token"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDNS answers from maps; a name in fail errors with a server failure. It counts the lookups (the cache test reads them).
type fakeDNS struct {
	mu    sync.Mutex
	txt   map[string][]string
	a     map[string][]netip.Addr
	cname map[string]string
	fail  map[string]bool
	wild  map[string][]string // zone -> the TXT a wildcard "*.zone" answers for every name under it with no record of its own
	n     int
}

func (f *fakeDNS) look(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	if f.fail[name] {
		return &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
	}
	return nil
}

func (f *fakeDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	name = strings.TrimSuffix(name, ".") // Owned asks rooted names
	if err := f.look(name); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.txt[name]; ok {
		return v, nil
	}
	for zone, v := range f.wild {
		if strings.HasSuffix(name, "."+zone) {
			return v, nil
		}
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (f *fakeDNS) LookupNetIP(_ context.Context, _, name string) ([]netip.Addr, error) {
	if err := f.look(name); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.a[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (f *fakeDNS) LookupCNAME(_ context.Context, name string) (string, error) {
	name = strings.TrimSuffix(name, ".")
	if err := f.look("cname:" + name); err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.cname[name]; ok {
		return v + ".", nil
	}
	return name + ".", nil
}

func (f *fakeDNS) count() int { f.mu.Lock(); defer f.mu.Unlock(); return f.n }

// tok1 is a domain token of the grammar (16 hex digits).
const tok1 = "0123456789abcdef"

var ip = netip.MustParseAddr("34.117.59.81")

// world is acme.example with a record of tok1 and www pointing at ip.
func world() *fakeDNS {
	return &fakeDNS{
		txt:   map[string][]string{"acme.example": {"v=spf1 -all", "vedette-verify=" + tok1}},
		a:     map[string][]netip.Addr{"www.acme.example": {netip.MustParseAddr("34.117.59.80"), ip}, "cdn.acme.example": {ip}},
		cname: map[string]string{"cdn.acme.example": "acme.edge.example.net"},
		fail:  map[string]bool{},
	}
}

// The sensor binary links this package: its non-test files import the standard library, core/localnet, its sibling leaf proofat and
// golang.org/x/net/dns/dnsmessage (standard library only) only.
func TestIsALeaf(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources found: %v", err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range af.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			if strings.Contains(p, ".") && p != "github.com/knt048/vedette/core/localnet" && p != "github.com/knt048/vedette/core/domainfence/proofat" &&
				p != "golang.org/x/net/dns/dnsmessage" {
				t.Errorf("%s imports %q: only the standard library, core/localnet, core/domainfence/proofat and dnsmessage", f, p)
			}
		}
	}
}

// rootedDNS records the names asked.
type rootedDNS struct {
	mu    sync.Mutex
	names []string
}

func (r *rootedDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.names = append(r.names, name)
	if name == "acme.example." {
		return []string{"vedette-verify=" + tok1}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (r *rootedDNS) LookupCNAME(_ context.Context, name string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.names = append(r.names, "cname:"+name)
	return name, nil
}

// Review r2 L3 of #941: Owned asks every name rooted (a trailing dot), so the resolver's search domains never apply.
func TestOwnedAsksRootedNames(t *testing.T) {
	t.Parallel()
	r := &rootedDNS{}
	if p := Owned(t.Context(), r, "acme.example", tok1, time.Second); p.At != "acme.example" {
		t.Fatalf("%+v", p)
	}
	r2 := &rootedDNS{}
	Owned(t.Context(), r2, "other.example", "0123456789abcdef", time.Second)
	for _, n := range append(r.names, r2.names...) {
		if !strings.HasSuffix(n, ".") {
			t.Fatalf("asked %q, not rooted (all: %v %v)", n, r.names, r2.names)
		}
	}
}

// A record of the token that does not count (reached through a CNAME, answered by a wildcard) is told apart by a field, not by the
// words of Detail: the Ownership tab shows it as "Not counted".
func TestOwnedSaysARecordWasRefused(t *testing.T) {
	t.Parallel()
	tok := tok1
	rec := []string{"vedette-verify=" + tok}
	for name, c := range map[string]struct {
		dns                *fakeDNS
		refused, unchecked bool
	}{
		"through a CNAME":    {dns: &fakeDNS{txt: map[string][]string{"acme.example": rec}, cname: map[string]string{"acme.example": "tenant.vendor.example"}}, refused: true},
		"through a wildcard": {dns: &fakeDNS{wild: map[string][]string{"acme.example": rec}}, refused: true},
		"no record":          {dns: &fakeDNS{}},
		"a lookup fails":     {dns: &fakeDNS{fail: map[string]bool{"acme.example": true}}, unchecked: true},
	} {
		p := Owned(t.Context(), c.dns, "acme.example", tok, time.Second)
		if p.At != "" || p.Refused != c.refused || p.Unchecked != c.unchecked || p.Detail == "" {
			t.Errorf("%s: %+v, want refused %v, unchecked %v", name, p, c.refused, c.unchecked)
		}
	}
}
