package exposure

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"unicode/utf8"
)

// The testing terms of a target: accepted by default. Adding a target is the confirmation that it is the company's and that the
// person is authorized to test it in depth, so every scan of a proven target is a deep scan (ScanMode.Full) and a scan a person starts
// runs the disruptive checks too (ScanMode.Disruptive). The box scans a target by itself only when an administrator set up its
// automatic scans, with the checks chosen there; their disruptive checks need a confirmation of their own (autosettings.go). The
// settings of the run's set turn groups off (narrow, runMode). Withdrawing the terms is deleting the target. The texts are the only copy: the
// API sends them with the target in it and the page shows what it got; the mock's copy (contract.ts TERMS_TEMPLATE,
// TERMS_TEMPLATE_DOMAIN) is held equal by a test, and each version's text is pinned.
const (
	TermsVersion = "2026-12-11"
	// termsTemplate is an IP target's text, termsTemplateDomain a domain's: the "yours alone"
	// sentence becomes what reaches every address a name under the domain resolves to and who answers for a provider's permission.
	// Both share the head and the tail, so the list of tools is the same. They say what the deep scan sends as the deep nmap and
	// nuclei steps and OpenVAS's deep config run it: checks that confirm a flaw by sending the exploit request in a harmless form,
	// OpenVAS checks that may write a harmless test file or record, known authentication bypasses and the public anonymous login;
	// then the disruptive checks as PRIVACY flow 9 lists them. TERMS.md says the same.
	// 2026-11-14d: revised texts (an acceptance of a 2026-11-14c text is asked again).
	// 2026-11-14e: the web line says what TERMS.md says, word for word (follows links, may submit forms), while
	// the active ZAP scan is not built; the domain's list names "the web scan (ZAP)".
	// 2026-11-18: the disclaimer names the Vedette authors instead of a person (an acceptance of an older text is asked again).
	// 2026-11-18b: the box also scans the target on its schedule, never with the disruptive checks, until the schedule is off (INV-36).
	// 2026-11-26: the disruptive checks are one paragraph of the terms instead of a separate tick, so one acceptance covers them;
	// a domain's run sends them only to an address that is a proven public IP of this box (deepGate).
	// 2026-12-01: accepted by default when the target is added; withdrawing them deletes the target; the disruptive checks reach every
	// address of a domain's names.
	// 2026-12-11: no automatic scans unless an administrator sets them up, with the checks chosen there; the disruptive checks run in
	// them only when turned on there and confirmed; a target added before keeps the weekly schedule it was given.
	termsTemplate       = termsHead + termsOwnIP + termsTail
	termsTemplateDomain = termsHead + termsDomain + termsTail
	termsHead           = "By adding {value}, I confirm that my company owns {value} and that I am authorized to test it in depth. Every scan of {value} is a deep scan, and Vedette's tools may send it:\n" +
		"All ports: every TCP port, and the service and version behind each one.\n" +
		"Vulnerability checks: tests for known vulnerabilities, including checks that confirm a flaw by sending the exploit request itself in a harmless form (for example reading a file or running a harmless command). Some checks, OpenVAS's in particular, may write a harmless test file or record to confirm a flaw and then try to remove it.\n" +
		"Web scanning: a scan of the web pages that follows links and may submit forms.\n" +
		"Authentication checks: whether login pages, admin interfaces and services let anyone in without a password, through a known authentication bypass or with weak settings, including the public anonymous login a service may offer (for example anonymous FTP).\n" +
		termsDisruptive + "\n"
	// termsDisruptive is the paragraph of the disruptive checks (until 2026-11-18b the sentence of a separate tick).
	termsDisruptive = "Disruptive checks: denial of service, password guessing, sign-in attempts with default or well-known passwords, and exploit checks that send more than a harmless read, such as nuclei's POST exploit requests that may create or change data and nmap's SQL injection probes. These can crash a service, lock accounts, change data or take a device offline. They run in a scan a person starts, and in automatic scans only when an administrator turns them on for this target's automatic scans and confirms it."
	termsOwnIP      = "Add {value} only if it is yours alone: not an address shared through your Internet provider (carrier-grade NAT), a hosting provider's NAT or proxy, or a CDN or hosted service that serves your names. Their servers are not yours to test. "
	// termsDomain: the third party in front of the names
	// and the IP-level tools by name, then TERMS.md's own sentences on what verifying a name proves, third-party hosting,
	// CDN and proxies, the customer's responsibility, and that Vedette does not check who owns the addresses, so the two never disagree.
	termsDomain = "Every name under {value} that resolves to a public address is scanned at this depth, whatever serves it: your own server, a hosting provider or a CDN. " +
		"If a provider serves a name, its testing policy applies to you (for example, Cloudflare and AWS forbid denial-of-service tests). " +
		"Vedette's tools reach each address a name under {value} resolves to, including a third-party hosting provider, CDN or proxy in front of your names: the scan of all ports, OpenVAS, nuclei and the web scan (ZAP). " +
		"Verifying a name proves you control its DNS, not that you own the machines behind it or may test them. " +
		"With shared or cloud hosting, a CDN or a proxy, that address can also serve other people's systems: you are responsible for having the provider's permission. " +
		"Vedette does not check who owns those addresses. " +
		"A name that points (CNAME) to a name outside {value} is scanned at whatever address the owner of that other name sets. "
	termsTail = "Vedette scans {value} by itself only when an administrator sets up automatic scans on its page, with the checks chosen there, until they are turned off or removed. If {value} was added before these terms, it keeps the weekly automatic scans it was given, with the checks shown on its page, until they are turned off or removed. The deep scan can load or slow the services on {value} and may create, change or delete data. Run scans when you can accept that, and keep a backup. " +
		"An administrator can withdraw this acceptance at any time by removing {value} from Vedette. Vedette is provided as is under the Apache-2.0 license; the Vedette authors are not responsible for how you use it."
)

// Terms is an acceptance of the testing terms stored by an earlier release (who, when, the exact text); it no longer changes what a
// scan does: the terms are accepted by default. UserID and Method
// (how two-step was met) are kept in the row and the audit line, not in the API.
type Terms struct {
	Version    string `json:"version"`
	By         string `json:"by"`
	At         string `json:"at"`
	Text       string `json:"text"`
	Disruptive bool   `json:"disruptive"` // the disruptive checks too: always on an acceptance of TermsVersion; an older one keeps its tick
	UserID     string `json:"-"`
	Method     string `json:"-"`
}

// ScanMode is what a scan of a target may do, read by every scanner seam from ScanTarget: Full (the testing terms, accepted by
// default), Disruptive when the run's rules allow the disruptive checks. The groups say which parts may run: DoS, Logins and Change are the disruptive groups (Disruptive is
// DoS || Logins || Change), WebActive and OpenVAS parts of the deep scan; the target's deep-scan settings clear them (narrow), and
// Off records the groups the settings cleared where the rules allowed them, for the run page. Every bit only removes: a mode built
// without the groups allows none of them.
type ScanMode struct {
	Full       bool
	Disruptive bool
	DoS        bool
	Logins     bool
	Change     bool
	WebActive  bool
	OpenVAS    bool
	Off        Groups
}

// mode is what the testing terms allow a target: everything (they are accepted by default); runMode and the settings narrow it.
func (t Target) mode() ScanMode {
	return ScanMode{Full: true, Disruptive: true, DoS: true, Logins: true, Change: true, WebActive: true, OpenVAS: true}
}

// norm keeps the bits consistent: no group without its level, and Disruptive only with a disruptive group.
func (m ScanMode) norm() ScanMode {
	m.Disruptive = m.Full && m.Disruptive && (m.DoS || m.Logins || m.Change)
	if !m.Disruptive {
		m.DoS, m.Logins, m.Change = false, false, false
	}
	m.WebActive, m.OpenVAS = m.WebActive && m.Full, m.OpenVAS && m.Full
	return m
}

// withoutDisruptive is m without any disruptive group (a page whose settings keep ZAP's disruptive rules out).
func (m ScanMode) withoutDisruptive() ScanMode {
	m.Disruptive, m.DoS, m.Logins, m.Change = false, false, false, false
	return m
}

// And is what both modes allow, bit by bit: a re-read of the mode is never more than the run started with.
func (m ScanMode) And(b ScanMode) ScanMode {
	return ScanMode{Full: m.Full && b.Full, Disruptive: m.Disruptive && b.Disruptive, DoS: m.DoS && b.DoS, Logins: m.Logins && b.Logins,
		Change: m.Change && b.Change, WebActive: m.WebActive && b.WebActive, OpenVAS: m.OpenVAS && b.OpenVAS, Off: m.Off | b.Off}.norm()
}

// WebDisruptive says the active web scan may run disruptive rules: the host splits them into denial-of-service rules and rules that
// may change data, and runs those of the groups allowed (the other class goes to the host turned off); ZAP has no password guessing.
func (m ScanMode) WebDisruptive() bool { m = m.norm(); return m.WebActive && (m.DoS || m.Change) }

// ModeNow is the scan mode of target id as its stored settings say now, for a run of set (right before a deep job): runMode of the
// target. Ownership is not asked again: the gate decided when the scan started. A target removed meanwhile is an error, and the job
// is not sent.
func (s *Service) ModeNow(ctx context.Context, set ScanSet, id string) (ScanMode, error) {
	t, err := loadTarget(ctx, s.cfg.DB.Reader(), id)
	if err != nil {
		return ScanMode{}, err
	}
	return runMode(t, set), nil
}

// TermsNotice is the terms as the page shows them (contract.ts TermsNotice): the version and the text with the target in it (one
// paragraph per line, the disruptive checks among them).
type TermsNotice struct {
	Version string `json:"version"`
	Text    string `json:"text"`
}

// termsFor is the current terms for one target: a domain's text or an IP's; a domain or an IP has no braces, so the value
// cannot substitute again.
func termsFor(k Kind, value string) TermsNotice {
	tmpl := termsTemplate
	if k == KindDomain {
		tmpl = termsTemplateDomain
	}
	return TermsNotice{Version: TermsVersion, Text: strings.ReplaceAll(tmpl, "{value}", value)}
}

// noticeOf and termsOf are the sentences of one target. A public IP a person typed in is not proved to be the company's, only
// controlled (a token file, a reverse DNS name), so the person says "I own it or am authorised to have it tested".
func noticeOf(t Target) Notice {
	n := noticeFor(t.Value)
	if t.Typed {
		n.Text = strings.Replace(n.Text, "that my company owns "+t.Value+" and that I am authorized to scan it", "that I own "+t.Value+" or am authorised to have it tested", 1)
	}
	return n
}

func termsOf(t Target) TermsNotice {
	n := termsFor(t.Kind, t.Value)
	if t.Typed {
		n.Text = strings.Replace(n.Text, "that my company owns "+t.Value+" and that I am authorized to test it in depth", "that I own "+t.Value+" or am authorised to have it tested in depth", 1)
	}
	return n
}

// typedWarning is the shared-address warning of a typed IP: a token file proves control of a web port, and the address may be shared
// hosting, a CDN or a provider's NAT, whose other tenants are not the person's to test.
const typedWarning = "The proof shows control of this address's web service only. If it is shared hosting, a CDN, a hosting provider's NAT or an address your provider shares with other customers, the other tenants are not yours to test: keep this target only if the address is yours alone and you can afford to break the system behind it, or turn the disruptive groups off in Deep scan settings."

// cgnat is the shared address space of carrier-grade NAT (RFC 6598).
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// sharedAddress is the warning of the terms step of an IP target when the box's default gateway is in 100.64.0.0/10:
// the box then reaches the Internet through carrier-grade NAT, so its public IP is the provider's, shared with other customers,
// and its open ports are the provider's. It is advice shown on the page; it changes no scan. ponytail: only the box's own gateway is
// known here (a home router whose WAN side is CGNAT is not seen); upgrade: the host reports the router's WAN address (UPnP or the
// second hop of a traceroute). "" when not known to be shared (no Gateway wired, or the lookup failed).
func (s *Service) sharedAddress(ctx context.Context, t Target) string {
	if t.Typed { // not the address the box goes out through: its own warning, always shown
		return typedWarning
	}
	if t.Kind != KindIP {
		return ""
	}
	g, shared, err := s.sharedGateway(ctx)
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "exposure: reading the gateway for the testing terms", "err", err)
		return ""
	}
	if !shared {
		return ""
	}
	return fmt.Sprintf("This box reaches the Internet through carrier-grade NAT (its gateway %s is in 100.64.0.0/10), so %s is probably shared with your provider's other customers and its open ports are the provider's. "+
		"The disruptive checks would reach the provider's equipment: turn them off in Deep scan settings, or remove this target.", g, t.Value)
}

// sharedGateway reads the box's default gateway and says whether it is in 100.64.0.0/10 (carrier-grade NAT). No Gateway wired: not
// shared, no error.
func (s *Service) sharedGateway(ctx context.Context) (netip.Addr, bool, error) {
	if s.cfg.Gateway == nil {
		return netip.Addr{}, false, nil
	}
	g, err := s.cfg.Gateway.Gateway(ctx)
	if err != nil {
		return netip.Addr{}, false, err
	}
	return g.IP, g.IP.IsValid() && cgnat.Contains(g.IP.Unmap()), nil
}

// runMode is the mode a run of set on target t runs at now: what the terms allow (t.mode(), everything), narrowed by the settings of
// the run's set (narrow): a person's scan the deep-scan settings, a run its schedule started the automatic settings with their
// confirmation gate (settingsFor). It is the one place that decides which groups a run may send; no step asks who started it.
func runMode(t Target, set ScanSet) ScanMode {
	d, unconfirmed := t.settingsFor(set)
	m := narrow(t.mode(), d)
	m.Off &^= unconfirmed // not turned off: turned on and not confirmed (the check step says so, unconfirmedNote)
	return m
}

// auditDetailMax is core/audit's limit on a detail, in characters.
const auditDetailMax = 2000

// termsClipNote ends an audit detail whose terms text was cut (a domain's text with a long name can pass auditDetailMax). The whole text stays in the target's row (terms_text) and each version's text is pinned in code.
const termsClipNote = " … (cut here; the whole text is stored with the acceptance and pinned to its version)"

// auditClip keeps an audit detail within auditDetailMax characters, cutting its end and saying so.
func auditClip(d string) string {
	if utf8.RuneCountInString(d) <= auditDetailMax {
		return d
	}
	return clipText(d, auditDetailMax-utf8.RuneCountInString(termsClipNote)) + termsClipNote
}
