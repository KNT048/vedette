package sensorlink

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The printer's own answer to the printing protocol's question (sensor-protocol.md 6.5). Before a computer prints, it asks the printer
// about itself with one IPP Get-Printer-Attributes request (RFC 8011 4.2.5); the scan worker sends that same request, for four
// attributes, to every printer whose firmware read an admin did not turn off (inventory INV-70), and returns only its maker, its model and its firmware version. No port,
// path or scheme is on the wire: the worker always asks port 631, path /ipp/print, plain first.

// KindIPP is the job kind that asks printers about themselves (sent only to a worker whose heartbeat says ipp).
const KindIPP = "ipp"

// The limits of an ipp job: a few targets, asked one at a time, a second apart, each with at most two connections (plain, then TLS when
// the printer asks for it) of IPPAttemptSeconds each.
const (
	MaxIPPTargets     = 16
	IPPAttemptSeconds = 5
	// MaxIPPSeconds is the whole job: every target's two attempts and the pause after it, and ten seconds to spare.
	MaxIPPSeconds = MaxIPPTargets*(2*IPPAttemptSeconds+1) + 10
	MaxIPPJobs    = 1
	// MaxIPPValue is the longest value of an answer, in bytes; core checks every value again before it keeps any.
	MaxIPPValue = 64
)

// IPPJob asks each target, in order and one at a time, for its make and model and its firmware.
type IPPJob struct {
	Targets []IPPTarget `json:"targets"`
}

// IPPTarget is one printer: its address and the card it must be (the worker refuses to send when the address is not the card's on its
// own network). Learn is a printer a person added by hand whose card is not known yet: MAC is empty, and the worker takes the card the
// kernel's ARP table gives the address (an entry it holds, else the one the connect's own ARP resolve makes) before a byte of the
// request, asks over that card only, and says which it was (IPPAnswer.MAC).
type IPPTarget struct {
	IP    string `json:"ip"`
	MAC   string `json:"mac"`
	Learn bool   `json:"learn,omitempty"`
}

// CheckIPPJob is the grammar of an ipp job, the same for core before it dispatches and for the worker before it sends anything:
// 1..MaxIPPTargets targets of distinct canonical IPv4 addresses, each with a unicast MAC, or with none when it learns its card.
func CheckIPPJob(j *IPPJob) error {
	if j == nil {
		return invalid("ipp job")
	}
	if len(j.Targets) < 1 || len(j.Targets) > MaxIPPTargets {
		return invalid("ipp targets")
	}
	seen := map[string]bool{}
	for _, t := range j.Targets {
		a, err := netip.ParseAddr(t.IP)
		if err != nil || !a.Is4() || a.String() != t.IP || seen[t.IP] {
			return invalid("ipp target")
		}
		if (t.Learn && t.MAC != "") || (!t.Learn && !unicastMAC(t.MAC)) {
			return invalid("ipp target")
		}
		seen[t.IP] = true
	}
	return nil
}

// The outcomes of one target of an ipp job.
const (
	IPPOK         = "ok"                 // the printer answered; Maker, Model and Firmware hold what it said
	IPPNoFirmware = "no_firmware"        // it answered and stated no firmware version that can be read (maker and model may still be there)
	IPPAmbiguous  = "firmware_ambiguous" // it stated several firmware parts and none is the printer's own (or the list is broken)
	IPPRefused    = "refused"            // the connection was refused or reset
	IPPTimeout    = "timeout"            // no complete answer within the time
	IPPHTTPStatus = "http_status"        // an HTTP answer other than 200 (a redirect, 401/403 and 404 have their own)
	IPPRedirect   = "redirect"           // a 3xx answer: never followed
	IPPAuth       = "auth"               // 401 or 403: the printer wants a sign-in; never retried, no credential is ever sent
	IPPNotFound   = "not_found"          // 404: no IPP printer at the standard path
	IPPStatus     = "ipp_status"         // an IPP answer whose status is an error
	IPPNotIPP     = "not_ipp"            // the body is no IPP answer (another content type, version or request id)
	IPPTooBig     = "too_big"            // the body is over the cap
	IPPParse      = "parse"              // refused by the parser
	IPPMACMoved   = "mac_moved"          // the ARP table gives the address to another card: no request was sent
	IPPOffLink    = "off_link"           // the address is not on a network of the worker's own cards, or is one of its own: nothing was sent
	IPPError      = "error"              // anything else
)

// IPPOutcomes is the closed set of the outcomes of an ipp answer.
var IPPOutcomes = []string{IPPOK, IPPNoFirmware, IPPAmbiguous, IPPRefused, IPPTimeout, IPPHTTPStatus, IPPRedirect, IPPAuth, IPPNotFound,
	IPPStatus, IPPNotIPP, IPPTooBig, IPPParse, IPPMACMoved, IPPOffLink, IPPError}

// IPPAnswer is what the worker got from one target: the outcome, whether the answer came over TLS (the printer asked for it), and when
// the printer answered, its maker, its model and its firmware version. Never the answer's bytes, a header or another attribute.
type IPPAnswer struct {
	Target   string `json:"target"` // the target's IP
	Outcome  string `json:"outcome"`
	TLS      bool   `json:"tls,omitempty"`
	Maker    string `json:"maker,omitempty"`
	Model    string `json:"model,omitempty"`
	Firmware string `json:"firmware,omitempty"`
	// MAC is the card the ARP table gave the address of a target that learns its card (IPPTarget.Learn), the one the request went to;
	// empty otherwise and when nothing was sent.
	MAC string `json:"mac,omitempty"`
}

// unicastMAC says m is a MAC of the wire's form that names one card (not all zeros, not a group address).
func unicastMAC(m string) bool {
	return ValidMAC(m) && m != "00:00:00:00:00:00" && !groupMAC(m)
}

// ippVersionRE is what a firmware version must look like (with a digit as well): a token, never a phrase.
// Kyocera writes "2S0_2000.001.828", so "_" and "+" are in it.
var ippVersionRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._()+-]{0,39}$`)

// ippBuildTag is a build tag or checksum a printer writes after its version, ":" and 4 to 8 hex digits ("1.23:7FC5").
var ippBuildTag = regexp.MustCompile(`^(.+?):[0-9A-Fa-f]{4,8}$`)

// ValidIPPFirmware says v is a firmware version an answer may carry, as the printer wrote it: a token of the version's grammar with a
// digit in it, optionally followed by a build tag (ippBuildTag).
func ValidIPPFirmware(v string) bool {
	if m := ippBuildTag.FindStringSubmatch(v); m != nil {
		v = m[1]
	}
	return ippVersionRE.MatchString(v) && strings.ContainsAny(v, "0123456789")
}

// IPPMatchVersion is the version the matcher reads of a firmware string as the printer wrote it: without a trailing build tag
// ("1.23:7FC5" is "1.23"; a notation reads the leading number, never the checksum). The raw string is kept beside it (the device's
// last answer); "" when v is no firmware an answer may carry.
func IPPMatchVersion(v string) string {
	if !ValidIPPFirmware(v) {
		return ""
	}
	if m := ippBuildTag.FindStringSubmatch(v); m != nil {
		return m[1]
	}
	return v
}

// ValidIPPValue says a maker or a model is one core keeps: 1..MaxIPPValue bytes of valid UTF-8 with no control or format character
// and no ";" (the separator of the device-id it may come from), not only spaces.
func ValidIPPValue(v string) bool {
	if v == "" || len(v) > MaxIPPValue || !utf8.ValidString(v) || strings.TrimSpace(v) == "" || strings.Contains(v, ";") {
		return false
	}
	for _, r := range v {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// cleanIPPAnswers makes the ipp answers of a result ones core can keep, answer by answer, and never refuses the result for them: the
// requests were sent, and core must record every answer it can. Only a done result has answers; at most MaxIPPTargets are kept; an
// answer whose target is not a canonical IPv4 address, or names a target already answered, is dropped; an unknown outcome reads as
// error; maker and model stay on ok, no_firmware and firmware_ambiguous answers, the firmware only on ok; a value of the wrong shape is
// emptied, and an ok answer whose firmware went is no_firmware. Which targets the job named is the Dispatcher's check.
func cleanIPPAnswers(r *JobResult) {
	if len(r.IPP) == 0 {
		return
	}
	if r.Status != "done" {
		r.IPP = nil
		return
	}
	if len(r.IPP) > MaxIPPTargets {
		r.IPP = r.IPP[:MaxIPPTargets]
	}
	seen := map[string]bool{}
	out := r.IPP[:0]
	for _, a := range r.IPP {
		ip, err := netip.ParseAddr(a.Target)
		if err != nil || !ip.Is4() || ip.String() != a.Target || seen[a.Target] {
			continue
		}
		seen[a.Target] = true
		out = append(out, CleanIPPAnswer(a))
	}
	r.IPP = out
}

// CleanIPPAnswer is one answer with every value checked again (cleanIPPAnswers; core's Dispatcher applies it once more).
func CleanIPPAnswer(a IPPAnswer) IPPAnswer {
	if !slices.Contains(IPPOutcomes, a.Outcome) {
		a.Outcome = IPPError
	}
	answered := a.Outcome == IPPOK || a.Outcome == IPPNoFirmware || a.Outcome == IPPAmbiguous
	if !answered || !ValidIPPValue(a.Maker) {
		a.Maker = ""
	}
	if !answered || !ValidIPPValue(a.Model) {
		a.Model = ""
	}
	if a.Outcome != IPPOK || !ValidIPPFirmware(a.Firmware) {
		a.Firmware = ""
	}
	if a.Outcome == IPPOK && a.Firmware == "" {
		a.Outcome = IPPNoFirmware
	}
	if !answered || !unicastMAC(a.MAC) {
		a.MAC = ""
	}
	return a
}
