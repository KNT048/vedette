package sensoractive

import (
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/core/observe"
)

// The texts a device said to the box's own network scan (inventory INV-65): the Server line of its web page and of its video stream,
// and the text of its web page's sign-in prompt. nmap prints them in the output of scripts the scan already runs (http-server-header
// and fingerprint-strings of -sV, http-auth); they go to the inventory as says rows of role scan, read there against the Recog
// fingerprints to offer a person a suggestion. Never an observation, never a service or software row: what the scan records of its
// ports is exactly what it recorded before (TestScanXMLSaysOnly).

const (
	maxScanSaysPerDevice = 2   // distinct Server lines handed over for one device
	maxScanLine          = 190 // a line this long may have been cut: it is not handed over (the inventory refuses 200 bytes)
)

var (
	hexEscapeRE = regexp.MustCompile(`\\x([0-9A-Fa-f]{2})`)
	// challengeRE is one challenge line of http-auth's output: a scheme, then "name=value" pairs separated by spaces, the quotes of the
	// header already taken off by nmap's parser (so a value can hold spaces: "realm=Camera 1 opaque=xyz"), in no fixed order.
	challengeRE  = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_-]{0,19})(?:\s+(.*))?$`)
	paramStartRE = regexp.MustCompile(`(?:^|\s)([A-Za-z][A-Za-z0-9_-]{0,31})=`)
)

// realmOf is the realm of one challenge line's parameters ("qop=auth realm=Camera 1 opaque=xyz" -> "Camera 1"): the text after
// "realm=" up to the next "name=" word or the end of the line. "" when there is none, or it is empty or too long.
func realmOf(params string) string {
	idx := paramStartRE.FindAllStringSubmatchIndex(params, -1)
	for i, m := range idx {
		if params[m[2]:m[3]] != "realm" {
			continue
		}
		end := len(params)
		if i+1 < len(idx) {
			end = idx[i+1][0]
		}
		return strings.TrimSpace(params[m[1]:end])
	}
	return ""
}

// unescapeScript turns the \xNN escapes fingerprint-strings prints for a non-printable byte back into the byte; false when the result
// is not text (invalid UTF-8 or a control character), which is then not a Server line to read.
func unescapeScript(s string) (string, bool) {
	s = hexEscapeRE.ReplaceAllStringFunc(s, func(m string) string {
		n, _ := strconv.ParseUint(m[2:], 16, 8)
		return string([]byte{byte(n)})
	})
	if !utf8.ValidString(s) {
		return "", false
	}
	return s, !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// serverLines gives the Server lines of a port: the lines of http-server-header (nmap prints each distinct one; "<empty>" is nothing),
// else the Server: line of fingerprint-strings, which prints the replies of the probes it got. Sorted and distinct (the order of
// http-server-header's lines is not stable across runs); a line that is empty, too long to be whole or not text is dropped.
func serverLines(h host, port int) []string {
	var header, strs string
	for _, sc := range h.scripts {
		if sc.port != port {
			continue
		}
		switch sc.id {
		case "http-server-header":
			header = sc.output
		case "fingerprint-strings":
			strs = sc.output
		}
	}
	var raw []string
	switch {
	case header != "":
		for l := range strings.Lines(header) {
			raw = append(raw, l)
		}
	case strs != "" && len(strs) < maxScriptText-1: // an output cut at the cap may have lost the line
		for l := range strings.Lines(strs) {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "Server:"); ok {
				raw = append(raw, v)
			}
		}
	}
	var out []string
	for _, l := range raw {
		l = strings.TrimSpace(l)
		if l == "" || l == "<empty>" || len(l) > maxScanLine {
			continue
		}
		if u, ok := unescapeScript(l); ok && u != "" {
			out = append(out, u)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// realmTexts gives the sign-in prompts http-auth printed for a port, each as the header value Recog's fingerprints read
// (`Basic realm="..."`).
func realmTexts(h host, port int) []string {
	var out []string
	for _, sc := range h.scripts {
		if sc.port != port || sc.id != "http-auth" {
			continue
		}
		for line := range strings.Lines(sc.output) {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "HTTP/") {
				continue // the status line
			}
			m := challengeRE.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			if realm := realmOf(m[2]); realm != "" && len(realm) <= 120 && !strings.ContainsAny(realm, `"\`) && len(out) < 4 {
				out = append(out, m[1]+` realm="`+realm+`"`)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// scanSaysOf are the says rows of one device's scan: only ports the scan found open on a TCP port, the Server lines of web ports
// (the first two distinct ones of the device), the one of a stream port, and the sign-in prompts of web ports.
func scanSaysOf(asset string, h host, at time.Time) []observe.Says {
	var out []observe.Says
	add := func(k observe.SaysKind, t string) {
		out = append(out, observe.Says{Role: observe.SaysFromScan, Kind: k, Device: asset, Text: t, HeardAt: at})
	}
	var web, stream, realms []string
	ran := func(port int, ids ...string) bool { // a script of the web ports ran on it: its portrule took the port for a web port
		return slices.ContainsFunc(h.scripts, func(sc nseScript) bool { return sc.port == port && slices.Contains(ids, sc.id) })
	}
	for _, p := range h.ports {
		if p.proto != "tcp" {
			continue
		}
		name := strings.TrimPrefix(p.name, "ssl/")
		switch {
		case name == "rtsp":
			stream = append(stream, serverLines(h, p.number)...)
		case strings.HasPrefix(name, "http") || name == "upnp" || name == "ipp" || ran(p.number, "http-server-header", "http-auth"):
			web = append(web, serverLines(h, p.number)...)
			realms = append(realms, realmTexts(h, p.number)...)
		}
	}
	for i, t := range uniqueSorted(web) {
		if i < maxScanSaysPerDevice {
			add(observe.SaysHTTPServer, t)
		}
	}
	for i, t := range uniqueSorted(stream) {
		if i < 1 {
			add(observe.SaysRTSPServer, t)
		}
	}
	for i, t := range uniqueSorted(realms) {
		if i < maxScanSaysPerDevice {
			add(observe.SaysHTTPRealm, t)
		}
	}
	return out
}

func uniqueSorted(s []string) []string {
	s = slices.Clone(s)
	slices.Sort(s)
	return slices.Compact(s)
}

// sayScan hands the texts of a scan over; a failure is logged and never fails the scan (the texts only feed a suggestion).
func (s *Service) sayScan(ctx context.Context, asset string, h host) {
	if s.says == nil || h.timedOut {
		return
	}
	if say := scanSaysOf(asset, h, s.clock()); len(say) > 0 {
		if err := s.says.RecordSays(ctx, say); err != nil {
			s.log.WarnContext(ctx, "sensoractive: recording what a scan heard from a device failed", "device", asset, "error", err)
		}
	}
}
