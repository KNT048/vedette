// Package domainfence reads a domain's ownership proof: the TXT record vedette-verify=<token> on the domain or on its dedicated
// proof name (Owned), asked of the box's resolver and, when that proves nothing, of the zone's own name servers (authority.go), and
// the token file a public IP may serve (HTTPFetcher, TokenInFile). Exposure applies it when a target is verified; nothing else asks again.
//
// It is a leaf: the standard library, its sibling proofat and golang.org/x/net/dns/dnsmessage (the DNS message parser
// the standard library itself vendors) only.
package domainfence

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// VerifyLabel is the label of a domain's dedicated proof name, _vedette-verify.<domain>: the record may sit there when
// the domain is a CNAME.
const VerifyLabel = "_vedette-verify"

var domainRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`) // exposure's domainRE

// ValidDomain says whether s is a domain name of exposure's grammar (lower case, at most 253 bytes).
func ValidDomain(s string) bool { return len(s) <= 253 && domainRE.MatchString(s) }

// ProofResolver is what Owned asks; *net.Resolver satisfies it.
type ProofResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// Proof is the answer of Owned: At is the name the record was found on ("" when none); Unchecked says a lookup failed, so nothing is
// known (fail closed); Refused says a record of the token was found but does not count; Detail says why in words for a log line
// (callers decide from the fields, never from Detail).
type Proof struct {
	At        string
	Unchecked bool
	Refused   bool // reached through a CNAME, or answered by a wildcard
	Detail    string
	// Authoritative: At was found at the zone's own name servers while the box's resolver still answered without it (an older
	// answer it keeps cached).
	Authoritative bool
	// Servers are the zone's own name servers that answered when they were asked (the resolver's answer proved nothing); empty
	// when they were not asked or none answered with authority.
	Servers []string
	// Propagating: some of the zone's name servers serve the record, not all of them yet.
	Propagating bool
}

// source is where Owned reads a name's TXT records and whether it is a CNAME: the box's resolver, or the zone's own name servers.
// all is the values the source answers; some (the zone's servers only) the values at least one of its servers answers.
type source struct {
	txt   func(name string) (all, some []string, err error)
	cname func(name string) (bool, error) // the name is a CNAME to another name
}

// Owned is THE ownership rule of a domain's record, the one every party applies: exposure (Check and the scan gate, for the
// target itself and for a parent target that covers it), the scan container's worker (deep steps) and vedette-host (ZAP pages,
// OpenVAS). domain is owned when the TXT record vedette-verify=<token> is answered at the name asked itself:
//
//   - on domain, or on _vedette-verify.<domain> (a domain that is a CNAME can hold no other record; skipped when that name would
//     pass 253 characters);
//   - never through a CNAME: the name asked must not be one (its LookupCNAME answers itself, or "no such host" for a name with no
//     address), else the TXT belongs to whoever runs the CNAME's target (a dangling CNAME, a vendor's name);
//   - on _vedette-verify.<domain>, never a wildcard: a random sibling under domain must not answer the same value. A wildcard
//     "*.domain" answers every name under it, the dedicated one included; a wildcard CNAME there is already refused by the rule
//     above, a wildcard TXT by this one. On domain itself a wildcard of its parent answers only when domain has no record of its
//     own, so a wildcard CNAME is refused by the CNAME rule and a wildcard TXT is the zone owner's own record.
//
// The names are asked through the box's resolver first. When that proves nothing and r is also an Authority, the same names are
// asked of the zone's own name servers with the same rules (authority.go): a record just put in place counts as soon as every one of
// them serves it, not when the resolver's cached answer runs out. Only after a definite answer of the resolver (its records, or no
// such name): a lookup that failed may be a validating resolver refusing a forged (DNSSEC-bogus) answer, and the servers asked
// directly are not validated.
//
// Every lookup has timeout. A lookup that fails (not "no such host") makes the answer Unchecked unless the other name proves it.
func Owned(ctx context.Context, r ProofResolver, domain, token string, timeout time.Duration) Proof {
	// Every name is asked rooted (a trailing dot), so the resolver's search list (resolv.conf "search lan") never applies: a name
	// with no address would otherwise be tried again as <name>.<search domain>, whose answer is not the domain's (review r2 L3 of #941).
	p := owned(domain, token, source{
		txt: func(name string) ([]string, []string, error) {
			c, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			v, err := r.LookupTXT(c, name+".")
			return v, v, err
		},
		cname: func(name string) (bool, error) {
			c, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			cn, err := r.LookupCNAME(c, name+".")
			cn = strings.ToLower(strings.TrimRight(strings.TrimSpace(cn), "."))
			switch {
			case err != nil && !notFound(err):
				return false, err
			case err == nil && cn != "" && cn != name:
				return true, nil
			}
			return false, nil
		},
	}, nil)
	a, ok := r.(Authority)
	if p.At != "" || p.Unchecked || !ok {
		return p
	}
	// One question per name: its TXT values and its CNAME come in the same answer. The names of domain are asked side by side, the
	// random sibling only after, when owned needs it, so the whole check stays within the time of two questions.
	type authResult struct {
		ans AuthAnswer
		err error
	}
	answers := map[string]authResult{}
	fetch := func(name string) authResult {
		c, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		got, err := a.AuthTXT(c, name+".")
		return authResult{got, err}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, name := range ownedNames(domain) {
		wg.Go(func() {
			got := fetch(name)
			mu.Lock()
			answers[name] = got
			mu.Unlock()
		})
	}
	wg.Wait()
	ask := func(name string) (AuthAnswer, error) {
		got, ok := answers[name]
		if !ok {
			got = fetch(name)
			answers[name] = got
		}
		if got.err != nil {
			return AuthAnswer{}, got.err
		}
		return got.ans, nil
	}
	var servers []string
	ap := owned(domain, token, source{
		txt: func(name string) ([]string, []string, error) {
			got, err := ask(name)
			return got.TXT, got.Some, err
		},
		cname: func(name string) (bool, error) {
			got, err := ask(name)
			return got.CNAME, err
		},
	}, func(name string) {
		if got, ok := answers[name]; ok {
			for _, s := range got.ans.Servers {
				if !slices.Contains(servers, s) {
					servers = append(servers, s)
				}
			}
		}
	})
	slices.Sort(servers)
	if ap.At != "" {
		ap.Authoritative, ap.Servers = true, servers
		return ap
	}
	// The resolver's verdict stands (fail closed); what the zone's servers said goes with it.
	p.Servers, p.Propagating = servers, ap.Propagating
	if ap.Refused && !p.Refused {
		p.Refused, p.Detail = true, ap.Detail
	}
	return p
}

// owned applies the rule of Owned to one source. seen, when set, is told each name of domain asked (not the random sibling).
func owned(domain, token string, src source, seen func(name string)) Proof {
	want := "vedette-verify=" + token
	has := func(vals []string) bool {
		return slices.ContainsFunc(vals, func(v string) bool { return strings.TrimSpace(v) == want })
	}
	names := ownedNames(domain)
	failed, why, propagating := "", "", false
	for i, at := range names {
		vals, some, err := src.txt(at)
		if seen != nil {
			seen(at)
		}
		switch {
		case err != nil && !notFound(err):
			failed = at
			continue
		case !has(vals):
			propagating = propagating || has(some)
			continue
		}
		isCNAME, err := src.cname(at)
		switch {
		case err != nil:
			failed = at
			continue
		case isCNAME:
			why = at + " is a CNAME to another name, so its TXT record is not its own"
			continue
		}
		if i == 1 {
			sib := VerifyLabel + "-" + randomLabel() + "." + domain
			if len(sib) <= 253 {
				_, ssome, err := src.txt(sib)
				switch {
				case err != nil && !notFound(err):
					failed = at
					continue
				case has(ssome): // any server answering the random name with the value is a wildcard
					why = at + " answers through a wildcard (a random name beside it gives the same record)"
					continue
				}
			}
		}
		return Proof{At: at}
	}
	if failed != "" {
		return Proof{Unchecked: true, Detail: "the DNS lookup at " + failed + " failed", Propagating: propagating}
	}
	if why != "" {
		return Proof{Refused: true, Detail: why, Propagating: propagating}
	}
	return Proof{Detail: strings.Join(names, " and ") + " have no TXT record vedette-verify=<the token>", Propagating: propagating}
}

// ownedNames is the names a record of domain may sit on: domain, and _vedette-verify.<domain> unless that would pass 253 characters.
func ownedNames(domain string) []string {
	if alt := VerifyLabel + "." + domain; len(alt) <= 253 {
		return []string{domain, alt}
	}
	return []string{domain}
}

// randomLabel is 16 random hex digits: the sibling name of the wildcard check.
func randomLabel() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b) // crypto/rand.Read never fails (Go 1.24+)
	return hex.EncodeToString(b)
}

// notFound is the resolver's "no such name / no such record" (*net.DNSError IsNotFound): an answer, not a failure.
func notFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}
