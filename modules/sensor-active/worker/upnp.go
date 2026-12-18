package worker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/knt048/vedette/core/localnet"
	"github.com/knt048/vedette/core/sensorlink"
)

// The UPnP description reads (sensor-active INV-47). For each target of a upnp job, in order and one at a time, a second apart, the
// worker asks the device for the document its own announcement named: one plain GET of the target's LOCATION, rebuilt from the job's
// fields, to the target's address and port and nowhere else. Before anything is sent the address must be on a network one of the
// worker's own cards is directly connected to and not one of its own addresses, and a complete entry of the kernel's ARP table for
// it must be the job's card (else nothing is sent: mac_moved); with no entry yet the connection is opened (which makes one) and the
// card is checked before a byte of the request (else the connection is closed unused: mac_moved). The request has no cookie, no credential, no proxy
// and nothing about the network: GET, the Host the URL gives, a fixed User-Agent, Accept-Encoding identity and Connection close. A
// redirect is never followed. Everything (connect, TLS, headers, body) has UPnPTimeout together; the body is read up to
// upnpMaxBody and a longer one is refused, never parsed in part. The document is read by ParseUPnPDescription, and only its fields
// go back to core: never the document, a header or the URL, and nothing is logged with the URL.
const (
	// UPnPTimeout is the time one target has, from connect to the last byte of the body.
	UPnPTimeout = 2 * time.Second
	// upnpGap is the pause between two targets of a job.
	upnpGap        = time.Second
	upnpMaxBody    = 64 << 10
	upnpMaxHeaders = 8 << 10
	// upnpUserAgent is the UPnP Device Architecture 1.1 form "OS/version UPnP/1.1 product/version", fixed: no version of the box.
	upnpUserAgent = "Linux/1 UPnP/1.1 Vedette/1"
)

// UPnPNet is how the worker sees its own network for the checks of a target, and how it connects. A nil field is the system's: the
// IPv4 prefixes of the machine's cards, the kernel's ARP table (/proc/net/arp) and a TCP connect. Tests point Dial at a server on
// loopback (the address checks still apply to the target's own address).
type UPnPNet struct {
	Prefixes func() ([]netip.Prefix, error)
	ARP      func(ip netip.Addr) (mac string, ok bool)
	Dial     func(ctx context.Context, addr string) (net.Conn, error)
	// Timeout replaces UPnPTimeout (tests); 0 is UPnPTimeout.
	Timeout time.Duration
}

var (
	errUPnPMACMoved = errors.New("upnp: the address is not the job's card")
	errUPnPAddress  = errors.New("upnp: a connection to another address")
)

// executeUPnP re-checks a upnp job (the grammar of sensorlink.CheckUPnPJob, every target local) and runs it. Its result is done with
// one answer per target it got to, or stopped when core cancelled it.
func (w *Worker) executeUPnP(ctx, jctx context.Context, cur *activeJob) *sensorlink.JobResult {
	j := cur.job
	if j.TimeoutS < 1 || j.TimeoutS > sensorlink.MaxUPnPSeconds || sensorlink.CheckUPnPJob(j.UPnP) != nil || !upnpLocal(j.UPnP) {
		w.log.ErrorContext(ctx, "sensor_active_job_refused", "id", j.ID, "error", "upnp job out of the grammar") // core and worker disagree
		return &sensorlink.JobResult{Status: "refused", Reason: "invalid_job", ExitCode: -1}
	}
	rctx, cancel := context.WithTimeout(jctx, time.Duration(j.TimeoutS)*time.Second)
	defer cancel()
	answers := make([]sensorlink.UPnPAnswer, 0, len(j.UPnP.Targets))
	for i, t := range j.UPnP.Targets {
		if i > 0 && w.sleep(rctx, upnpGap) != nil {
			break
		}
		outcome, desc := w.readUPnP(rctx, t)
		if rctx.Err() != nil && outcome != sensorlink.UPnPOK {
			break // cut by the job's end: it says nothing about the device
		}
		a := sensorlink.UPnPAnswer{Target: t.IP, Outcome: outcome}
		if outcome == sensorlink.UPnPOK {
			a.Desc = &desc
		}
		answers = append(answers, a)
	}
	if context.Cause(jctx) != nil {
		return stopped()
	}
	res := &sensorlink.JobResult{Status: "done", UPnP: answers}
	if len(answers) < len(j.UPnP.Targets) {
		res.Reason = "deadline"
	}
	return res
}

// upnpLocal says every target of the job is a local IPv4 address (core/localnet, as every other job's).
func upnpLocal(j *sensorlink.UPnPJob) bool {
	for _, t := range j.Targets {
		a, err := netip.ParseAddr(t.IP)
		if err != nil || !localnet.Addr(a) {
			return false
		}
	}
	return true
}

// readUPnP asks one target for its description and returns the outcome and, when ok, the fields read.
func (w *Worker) readUPnP(ctx context.Context, t sensorlink.UPnPTarget) (string, sensorlink.UPnPDesc) {
	loc, err := t.Location()
	if err != nil {
		return sensorlink.UPnPError, sensorlink.UPnPDesc{}
	}
	nw := w.upnpNet
	if !w.onOwnLink(loc.IP, nw) {
		return sensorlink.UPnPOffLink, sensorlink.UPnPDesc{}
	}
	body, outcome := fetchUPnP(ctx, loc, t.MAC, nw)
	if outcome != sensorlink.UPnPOK {
		return outcome, sensorlink.UPnPDesc{}
	}
	d, err := ParseUPnPDescription(body)
	switch {
	case errors.Is(err, errUPnPNotXML):
		return sensorlink.UPnPNotXML, sensorlink.UPnPDesc{}
	case errors.Is(err, errUPnPCharset):
		return sensorlink.UPnPEncoding, sensorlink.UPnPDesc{}
	case err != nil:
		return sensorlink.UPnPParse, sensorlink.UPnPDesc{}
	}
	return sensorlink.UPnPOK, d
}

// onOwnLink says ip is inside a directly connected IPv4 prefix of the machine's cards and is not one of the machine's own addresses
// (nor that prefix's network or broadcast address).
func (w *Worker) onOwnLink(ip netip.Addr, nw UPnPNet) bool {
	prefixes := nw.Prefixes
	if prefixes == nil {
		prefixes = systemPrefixes
	}
	ps, err := prefixes()
	if err != nil {
		return false
	}
	on := false
	for _, p := range ps {
		if p.Addr() == ip {
			return false // one of its own
		}
		m := p.Masked()
		if m.Contains(ip) && (p.Bits() >= 31 || (ip != m.Addr() && ip != lastOf(m))) {
			on = true
		}
	}
	return on
}

// lastOf is the broadcast address of an IPv4 prefix.
func lastOf(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	for i := range b {
		if bits := p.Bits() - 8*i; bits < 8 {
			b[i] |= 0xff >> max(bits, 0)
		}
	}
	return netip.AddrFrom4(b)
}

// systemPrefixes lists the IPv4 prefixes of the machine's cards that are up, loopback left out.
func systemPrefixes() ([]netip.Prefix, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if p, ok := netip.AddrFromSlice(n.IP); ok && p.Unmap().Is4() {
					bits, _ := n.Mask.Size()
					out = append(out, netip.PrefixFrom(p.Unmap(), bits))
				}
			}
		}
	}
	return out, nil
}

// procARP is the kernel's ARP table on Linux (the scan container shares the host's network).
const procARP = "/proc/net/arp"

// systemARP reads the MAC the kernel's ARP table holds for ip, from a complete entry (flags 0x2) only.
func systemARP(ip netip.Addr) (string, bool) {
	f, err := os.Open(procARP)
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	return arpLookup(f, ip)
}

// arpLookup reads /proc/net/arp's format: "IP address  HW type  Flags  HW address  Mask  Device", a header line first.
func arpLookup(r io.Reader, ip netip.Addr) (string, bool) {
	sc := bufio.NewScanner(io.LimitReader(r, 4<<20))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[0] != ip.String() {
			continue
		}
		flags, err := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32)
		if err != nil || flags&0x2 == 0 {
			continue
		}
		mac := strings.ToLower(f[3])
		if sensorlink.ValidMAC(mac) && mac != "00:00:00:00:00:00" {
			return mac, true
		}
	}
	return "", false
}

// fetchUPnP does the one GET of loc and returns the body, or the outcome that says why there is none.
func fetchUPnP(parent context.Context, loc sensorlink.UPnPLocation, wantMAC string, nw UPnPNet) ([]byte, string) {
	wait := UPnPTimeout
	if nw.Timeout > 0 {
		wait = nw.Timeout
	}
	ctx, cancel := context.WithTimeout(parent, wait)
	defer cancel()
	hostport := net.JoinHostPort(loc.IP.String(), strconv.Itoa(loc.Port))
	arp := nw.ARP
	if arp == nil {
		arp = systemARP
	}
	dial := nw.Dial
	if dial == nil {
		d := &net.Dialer{Control: func(_, address string, _ syscall.RawConn) error {
			if address != hostport { // the one address of the target, never another (a name is never resolved: the URL holds the literal)
				return errUPnPAddress
			}
			return nil
		}}
		dial = func(ctx context.Context, addr string) (net.Conn, error) { return d.DialContext(ctx, "tcp4", addr) }
	}
	tr := &http.Transport{
		Proxy: nil, // never a proxy from the environment
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if addr != hostport {
				return nil, errUPnPAddress
			}
			if mac, ok := arp(loc.IP); ok && mac != wantMAC { // a complete entry of another card: no connection at all
				return nil, errUPnPMACMoved
			}
			c, err := dial(ctx, addr)
			if err != nil {
				return nil, err
			}
			if mac, ok := arp(loc.IP); !ok || mac != wantMAC { // no entry before (the connect made one): checked before a byte of the request
				_ = c.Close()
				return nil, errUPnPMACMoved
			}
			return c, nil
		},
		// The device's certificate is not checked: devices on a LAN serve self-signed ones, nothing secret is sent, and which device
		// answers is bound by its address and its card (checked above), not by a name. TLS 1.2 at least; with an address in the URL
		// Go sends no server name (SNI), so nothing names the device on the wire either.
		TLSClientConfig:        &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // see above: identity is the address and the ARP card
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: upnpMaxHeaders,
		TLSHandshakeTimeout:    wait,
		ResponseHeaderTimeout:  wait,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, loc.String(), nil)
	if err != nil {
		return nil, sensorlink.UPnPError
	}
	req.Header.Set("User-Agent", upnpUserAgent)
	req.Header.Set("Accept-Encoding", "identity")
	req.Close = true
	resp, err := client.Do(req)
	if err != nil {
		return nil, upnpOutcomeOf(err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return nil, sensorlink.UPnPRedirect
	case resp.StatusCode != http.StatusOK:
		return nil, sensorlink.UPnPStatus
	}
	if ce := strings.TrimSpace(resp.Header.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
		return nil, sensorlink.UPnPEncoding
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, upnpMaxBody+1))
	if err != nil {
		return nil, upnpOutcomeOf(err)
	}
	if len(body) > upnpMaxBody {
		return nil, sensorlink.UPnPTooBig
	}
	return body, sensorlink.UPnPOK
}

// upnpOutcomeOf names a failed exchange: the time ran out, the device refused or reset the connection, the address was not the
// job's card, or anything else.
func upnpOutcomeOf(err error) string {
	switch {
	case errors.Is(err, errUPnPMACMoved):
		return sensorlink.UPnPMACMoved
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return sensorlink.UPnPTimeout
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET):
		return sensorlink.UPnPRefused
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return sensorlink.UPnPTimeout
	}
	return sensorlink.UPnPError
}

// ---- the document ----

// The UPnP device schema's namespace (UPnP Device Architecture 2.0, section 2.3).
const upnpDeviceNS = "urn:schemas-upnp-org:device-1-0"

// The bounds of a document read.
const (
	upnpMaxTokens = 4096
	upnpMaxDepth  = 12
	upnpMaxField  = 256
)

var (
	errUPnPNotXML  = errors.New("upnp: not a UPnP device description")
	errUPnPCharset = errors.New("upnp: a character set other than UTF-8")
	errUPnPParse   = errors.New("upnp: refused by the parser")
)

// upnpFields are the elements read of the root device, in the device schema's namespace, by their local name. Every other element
// is skipped unread: serialNumber, UDN, friendlyName, presentationURL, UPC, the URLs, modelDescription, iconList, serviceList and
// deviceList (embedded devices) never reach a variable.
var upnpFields = map[string]bool{"deviceType": true, "manufacturer": true, "modelName": true, "modelNumber": true}

// upnpVersionFields are the vendor elements of the root device that state its firmware, in any namespace, by local name, best first
// (public descriptions: Sonos states displayVersion "15.9" and softwareVersion "79.1-55010"; others firmwareVersion).
var upnpVersionFields = []string{"firmwareVersion", "displayVersion", "softwareVersion"}

// upnpVersionRE is what a firmware version must look like (with a digit as well): a token, never a phrase.
var upnpVersionRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._()-]{0,39}$`)

// ParseUPnPDescription reads the fields of a root device's description: deviceType, manufacturer, modelName, modelNumber of the root
// device (the root element's own device, never an embedded one) and a firmware version from a vendor element of upnpVersionFields.
// It reads with encoding/xml as a stream, strictly: no character set but UTF-8 (no CharsetReader), no entity but XML's own, a
// DOCTYPE or any other directive refuses the document (Go's decoder never loads a DTD or an external entity, and none is let in),
// a processing instruction only as the XML declaration, at most upnpMaxTokens tokens and upnpMaxDepth levels. Names are matched by
// their namespace's URI, never by prefix. A second root device, a read field stated twice, an element inside a read field or a
// read field over upnpMaxField bytes refuses the document. A document that is not a UPnP root is errUPnPNotXML.
func ParseUPnPDescription(b []byte) (sensorlink.UPnPDesc, error) {
	var d sensorlink.UPnPDesc
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.Strict = true
	var (
		stack    []xml.Name
		tokens   int
		started  bool // the root element was seen
		ended    bool // ... and closed
		devices  int  // root/device elements
		field    string
		text     strings.Builder
		seen     = map[string]bool{}
		versions = map[string]string{}
	)
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if strings.Contains(err.Error(), "CharsetReader") {
				return d, errUPnPCharset
			}
			if !started {
				return d, errUPnPNotXML
			}
			return d, fmt.Errorf("%w: %w", errUPnPParse, err)
		}
		tokens++
		if tokens > upnpMaxTokens {
			return d, errUPnPParse
		}
		switch t := tok.(type) {
		case xml.Directive:
			return d, errUPnPParse // a DOCTYPE, an ENTITY: never in a description
		case xml.ProcInst:
			if t.Target != "xml" || tokens != 1 {
				return d, errUPnPParse
			}
		case xml.Comment:
		case xml.CharData:
			if field != "" {
				if text.Len()+len(t) > upnpMaxField {
					return d, errUPnPParse
				}
				text.Write(t)
			} else if len(stack) == 0 && len(bytes.TrimSpace(t)) > 0 {
				return d, errUPnPNotXML // text outside the root
			}
		case xml.StartElement:
			if ended {
				return d, errUPnPParse // a second top-level element
			}
			if field != "" {
				return d, errUPnPParse // a read field holds text only
			}
			depth := len(stack) + 1
			if depth > upnpMaxDepth {
				return d, errUPnPParse
			}
			switch depth {
			case 1:
				if t.Name.Space != upnpDeviceNS || t.Name.Local != "root" {
					return d, errUPnPNotXML
				}
				started = true
			case 2:
				if t.Name.Space == upnpDeviceNS && t.Name.Local == "device" {
					devices++
					if devices > 1 {
						return d, errUPnPParse // two root devices: ambiguous
					}
				}
			case 3:
				if inRootDevice(stack) {
					if name := readName(t.Name); name != "" {
						if seen[name] {
							return d, errUPnPParse // a field stated twice: forged or ambiguous
						}
						seen[name], field = true, name
						text.Reset()
					}
				}
			}
			stack = append(stack, t.Name)
		case xml.EndElement:
			if len(stack) == 0 {
				return d, errUPnPParse
			}
			if field != "" && len(stack) == 3 {
				v := cleanUPnP(text.String())
				if !sensorlink.ValidUPnPValue(v) {
					v = "" // core's own rule (XML allows DEL and C1 controls): the field goes, the answer stays one core takes
				}
				switch field {
				case "deviceType":
					d.DeviceType = v
				case "manufacturer":
					d.Manufacturer = v
				case "modelName":
					d.ModelName = v
				case "modelNumber":
					d.ModelNumber = v
				default:
					versions[field] = v
				}
				field = ""
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				ended = true
			}
		}
	}
	if !started || !ended {
		if !started {
			return d, errUPnPNotXML
		}
		return d, errUPnPParse
	}
	if devices == 0 {
		return d, errUPnPNotXML
	}
	for _, f := range upnpVersionFields {
		if v := versions[f]; upnpVersionRE.MatchString(v) && strings.ContainsAny(v, "0123456789") {
			d.Version = v
			break
		}
	}
	return d, nil
}

// inRootDevice says the open elements are root and its device, in the device schema's namespace.
func inRootDevice(stack []xml.Name) bool {
	return len(stack) == 2 && stack[1].Space == upnpDeviceNS && stack[1].Local == "device"
}

// readName is the field an element of the root device is read as, "" for one that is not read: the four of upnpFields in the device
// schema's namespace, and a version element of upnpVersionFields in any namespace.
func readName(n xml.Name) string {
	if n.Space == upnpDeviceNS && upnpFields[n.Local] {
		return n.Local
	}
	for _, f := range upnpVersionFields {
		if n.Local == f {
			return f
		}
	}
	return ""
}

// cleanUPnP trims a value and writes every run of white space as one space.
func cleanUPnP(s string) string { return strings.Join(strings.Fields(s), " ") }
