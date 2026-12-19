package worker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/knt048/vedette/core/localnet"
	"github.com/knt048/vedette/core/sensorlink"
)

// The printer reads (sensor-active INV-48). For each target of an ipp job, in order and one at a time, a second apart, the worker asks
// the printer about itself with the request every computer sends before it prints: one IPP Get-Printer-Attributes (RFC 8011 4.2.5) for
// four attributes (printer-make-and-model, printer-device-id, printer-firmware-name, printer-firmware-string-version), in an HTTP POST
// to port 631, path /ipp/print, of the target's own address and nowhere else. The same checks of the target as a UPnP read come first
// (on a network of the worker's own cards, not one of its own addresses, the ARP table's card the job's). The request has no
// requesting-user-name, no cookie, no credential, no proxy; a redirect is never followed and a printer that asks for a sign-in is left
// alone. Only when the printer refuses plain IPP (HTTP 426, or an Upgrade header to TLS) is the same request sent once more over TLS
// (ipps, port 631, the certificate not checked, no server name). Each attempt has IPPAttemptTimeout from connect to the last byte.
// The answer is read as a stream (ParseIPPAttributes): only the four attributes of the printer group are kept, every other value is
// skipped unread, and of the device-id only its maker and model. Only the maker, the model and the firmware version go back to core.
const (
	// IPPAttemptTimeout is the time one attempt has, from connect to the last byte of the answer.
	IPPAttemptTimeout = sensorlink.IPPAttemptSeconds * time.Second
	ippGap            = time.Second
	ippPort           = 631
	ippPath           = "/ipp/print"
	ippMaxHeaders     = 8 << 10
	// ippMaxBody caps an answer: a printer that ignores requested-attributes sends every attribute it has (a full answer of a
	// multi-function printer is 10 to 300 KB), streamed through the parser and never held.
	ippMaxBody   = 1 << 20
	ippUserAgent = "Vedette/1 IPP/1.1"
)

var errIPPMACMoved = errors.New("ipp: the address is not the job's card")

// executeIPP re-checks an ipp job (the grammar of sensorlink.CheckIPPJob, every target local) and runs it. Its result is done with one
// answer per target it got to, or stopped when core cancelled it.
func (w *Worker) executeIPP(ctx, jctx context.Context, cur *activeJob) *sensorlink.JobResult {
	j := cur.job
	if j.TimeoutS < 1 || j.TimeoutS > sensorlink.MaxIPPSeconds || sensorlink.CheckIPPJob(j.IPP) != nil || !ippLocal(j.IPP) {
		w.log.ErrorContext(ctx, "sensor_active_job_refused", "id", j.ID, "error", "ipp job out of the grammar") // core and worker disagree
		return &sensorlink.JobResult{Status: "refused", Reason: "invalid_job", ExitCode: -1}
	}
	rctx, cancel := context.WithTimeout(jctx, time.Duration(j.TimeoutS)*time.Second)
	defer cancel()
	answers := make([]sensorlink.IPPAnswer, 0, len(j.IPP.Targets))
	for i, t := range j.IPP.Targets {
		if i > 0 && w.sleep(rctx, ippGap) != nil {
			break
		}
		a := w.readIPP(rctx, t)
		if rctx.Err() != nil && a.Outcome != sensorlink.IPPOK {
			break // cut by the job's end: it says nothing about the printer
		}
		answers = append(answers, sensorlink.CleanIPPAnswer(a))
	}
	if context.Cause(jctx) != nil {
		return stopped()
	}
	res := &sensorlink.JobResult{Status: "done", IPP: answers}
	if len(answers) < len(j.IPP.Targets) {
		res.Reason = "deadline"
	}
	return res
}

// ippLocal says every target of the job is a local IPv4 address.
func ippLocal(j *sensorlink.IPPJob) bool {
	for _, t := range j.Targets {
		a, err := netip.ParseAddr(t.IP)
		if err != nil || !localnet.Addr(a) {
			return false
		}
	}
	return true
}

// readIPP asks one printer and returns its answer.
func (w *Worker) readIPP(ctx context.Context, t sensorlink.IPPTarget) sensorlink.IPPAnswer {
	a := sensorlink.IPPAnswer{Target: t.IP}
	ip, err := netip.ParseAddr(t.IP)
	if err != nil {
		a.Outcome = sensorlink.IPPError
		return a
	}
	nw := w.ippNet
	if !w.onOwnLink(ip, nw) {
		a.Outcome = sensorlink.IPPOffLink
		return a
	}
	// a printer that learns its card: the first request takes the card the ARP table gives the address, the retry over TLS must reach
	// the same card
	want, card := t.MAC, ""
	if t.Learn {
		want = ""
	}
	facts, outcome, upgrade := askIPP(ctx, ip, want, false, nw, &card)
	if upgrade {
		a.TLS = true
		if t.Learn {
			want = card
		}
		facts, outcome, _ = askIPP(ctx, ip, want, true, nw, &card)
	}
	a.Outcome = outcome
	if outcome != sensorlink.IPPOK {
		if t.Learn && (outcome == sensorlink.IPPNoFirmware || outcome == sensorlink.IPPAmbiguous) {
			a.MAC = card
		}
		return a
	}
	a.Maker, a.Model = facts.makerModel()
	a.Firmware, a.Outcome = pickFirmware(facts.FirmwareNames, facts.FirmwareVersions)
	if t.Learn {
		a.MAC = card
	}
	return a
}

// ippRequest is the request's IPP body for the printer at uri: IPP/1.1 Get-Printer-Attributes, request id 1, the operation attributes
// a request must have (charset, language, printer-uri) and the four requested attributes. Nothing else: only the address in uri varies.
// false when uri is longer than an IPP uri value may be (ippMaxValue): nothing is sent.
func ippRequest(uri string) ([]byte, bool) {
	b := []byte{0x01, 0x01, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x01, 0x01}
	ok := true
	attr := func(tag byte, name, value string) {
		b = append(b, tag)
		for _, s := range []string{name, value} {
			n := len(s)
			if n < 0 || n > ippMaxValue {
				ok = false
				return
			}
			b = binary.BigEndian.AppendUint16(b, uint16(n))
			b = append(b, s...)
		}
	}
	attr(0x47, "attributes-charset", "utf-8")
	attr(0x48, "attributes-natural-language", "en")
	attr(0x45, "printer-uri", uri)
	attr(0x44, "requested-attributes", "printer-make-and-model")
	attr(0x44, "", "printer-device-id")
	attr(0x44, "", "printer-firmware-name")
	attr(0x44, "", "printer-firmware-string-version")
	b = append(b, 0x03)
	return b, ok
}

// ippMaxValue is the longest value the request holds: IPP's bound of a uri (RFC 8011 5.1.6, 1023 octets); the other names and values
// are short constants.
const ippMaxValue = 1023

// askIPP sends the request to ip once, plain or over TLS, and reads the answer. upgrade says the printer refused plain IPP and asked
// for TLS (426, or an Upgrade header naming TLS): the caller then asks once more over TLS. wantMAC is the card the address must be; ""
// learns it: the card of the ARP table's entry for the address (one it holds before the connect, else the one the connect's own ARP
// resolve made), checked before a byte of the request as for a known card, and written to card.
func askIPP(parent context.Context, ip netip.Addr, wantMAC string, overTLS bool, nw UPnPNet, card *string) (facts IPPFacts, outcome string, upgrade bool) {
	wait := IPPAttemptTimeout
	if nw.Timeout > 0 {
		wait = nw.Timeout
	}
	ctx, cancel := context.WithTimeout(parent, wait)
	defer cancel()
	hostport := net.JoinHostPort(ip.String(), strconv.Itoa(ippPort))
	arp := nw.ARP
	if arp == nil {
		arp = systemARP
	}
	dial := nw.Dial
	if dial == nil {
		d := &net.Dialer{Control: func(_, address string, _ syscall.RawConn) error {
			if address != hostport { // the printer's own address and port 631, never another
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
			want := wantMAC
			if mac, ok := arp(ip); ok && want == "" && sensorlink.ValidMAC(mac) { // learning: the entry the table holds is the card
				want = mac
			} else if ok && mac != want { // a complete entry of another card: no connection at all
				return nil, errIPPMACMoved
			}
			c, err := dial(ctx, addr)
			if err != nil {
				return nil, err
			}
			mac, ok := arp(ip)
			if want == "" && ok && sensorlink.ValidMAC(mac) { // learning, no entry before: the one the connect's resolve made
				want = mac
			}
			if !ok || mac != want { // no entry before (the connect made one): checked before a byte of the request
				_ = c.Close()
				return nil, errIPPMACMoved
			}
			*card = mac
			return c, nil
		},
		// As for a UPnP read: printers serve self-signed certificates, nothing secret is sent, and which printer answers is bound by its
		// address and its card. TLS 1.2 at least; an address in the URL sends no server name.
		TLSClientConfig:        &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // see above: identity is the address and the ARP card
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: ippMaxHeaders,
		TLSHandshakeTimeout:    wait,
		ResponseHeaderTimeout:  wait,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	scheme, ippScheme := "http", "ipp"
	if overTLS {
		scheme, ippScheme = "https", "ipps"
	}
	body, ok := ippRequest(ippScheme + "://" + hostport + ippPath)
	if !ok {
		return IPPFacts{}, sensorlink.IPPError, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, scheme+"://"+hostport+ippPath, bytes.NewReader(body))
	if err != nil {
		return IPPFacts{}, sensorlink.IPPError, false
	}
	req.Header.Set("Content-Type", "application/ipp")
	req.Header.Set("User-Agent", ippUserAgent)
	req.Header.Set("Accept-Encoding", "identity")
	req.Close = true
	resp, err := client.Do(req)
	if err != nil {
		return IPPFacts{}, ippOutcomeOf(err), false
	}
	defer func() { _ = resp.Body.Close() }()
	if !overTLS && (resp.StatusCode == http.StatusUpgradeRequired || strings.HasPrefix(strings.ToUpper(strings.TrimSpace(resp.Header.Get("Upgrade"))), "TLS/")) {
		return IPPFacts{}, sensorlink.IPPHTTPStatus, true
	}
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return IPPFacts{}, sensorlink.IPPRedirect, false
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return IPPFacts{}, sensorlink.IPPAuth, false
	case resp.StatusCode == http.StatusNotFound:
		return IPPFacts{}, sensorlink.IPPNotFound, false
	case resp.StatusCode != http.StatusOK:
		return IPPFacts{}, sensorlink.IPPHTTPStatus, false
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/ipp" {
		return IPPFacts{}, sensorlink.IPPNotIPP, false
	}
	if ce := strings.TrimSpace(resp.Header.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
		return IPPFacts{}, sensorlink.IPPNotIPP, false
	}
	facts, err = ParseIPPAttributes(io.LimitReader(resp.Body, ippMaxBody+1))
	if err != nil {
		return IPPFacts{}, ippParseOutcome(err), false
	}
	return facts, sensorlink.IPPOK, false
}

// ippOutcomeOf names a failed exchange: the time ran out, the printer refused or reset the connection, the address was not the job's
// card, or anything else.
func ippOutcomeOf(err error) string {
	switch {
	case errors.Is(err, errIPPMACMoved):
		return sensorlink.IPPMACMoved
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return sensorlink.IPPTimeout
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET):
		return sensorlink.IPPRefused
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return sensorlink.IPPTimeout
	}
	return sensorlink.IPPError
}

// ippParseOutcome names a refused answer.
func ippParseOutcome(err error) string {
	switch {
	case errors.Is(err, errIPPTooBig):
		return sensorlink.IPPTooBig
	case errors.Is(err, errIPPNotIPP):
		return sensorlink.IPPNotIPP
	case errors.Is(err, errIPPStatus):
		return sensorlink.IPPStatus
	case errors.Is(err, errIPPParse):
		return sensorlink.IPPParse
	}
	return ippOutcomeOf(err) // the body stopped coming: a timeout, a reset
}

// ---- the answer ----

// The bounds of an answer read.
const (
	ippMaxTLVs     = 65536
	ippMaxDepth    = 8
	ippMaxName     = 255
	ippMaxNameVal  = 255
	ippMaxTextVal  = 1023
	ippMaxFirmware = 16
)

var (
	errIPPNotIPP = errors.New("ipp: not an IPP answer to the request")
	errIPPStatus = errors.New("ipp: the printer answered with an error status")
	errIPPParse  = errors.New("ipp: refused by the parser")
	errIPPTooBig = errors.New("ipp: the answer is over the cap")
)

// IPPFacts is everything the parser keeps of an answer: the make and model, the maker and the model of the device-id (none of its other
// keys), and the firmware parts' names and versions by position (a value that was not readable is a hole, Bad). Nothing that names
// the printer or its place (printer-name, -location, -geo-location, -uuid, the serial number, the device-id's SER, SN, DES or CID) has
// a field.
type IPPFacts struct {
	MakeAndModel     string
	DeviceMaker      string
	DeviceModel      string
	FirmwareNames    []IPPValue
	FirmwareVersions []IPPValue
}

// IPPValue is one value of a 1setOf attribute: Bad says it was there and not readable (it keeps its position).
type IPPValue struct {
	Text string
	Bad  bool
}

// The attributes read (RFC 8011 5.4.39, PWG 5100.13, PWG 5100.14 Table 6).
const (
	attrMakeModel = "printer-make-and-model"
	attrDeviceID  = "printer-device-id"
	attrFwName    = "printer-firmware-name"
	attrFwVersion = "printer-firmware-string-version"
)

// countingReader refuses to read past ippMaxBody bytes.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > ippMaxBody {
		return n, errIPPTooBig
	}
	return n, err
}

// ParseIPPAttributes reads an IPP answer as a stream, keeping only what IPPFacts holds. The header must be IPP version 1 or 2 with request
// id 1 (the request's) and a successful status (0x0000..0x00FF). Then attribute groups: only the printer group (tag 0x04) is read;
// an unknown or reserved delimiter, the extension tag 0x7F, a value before any group, a name over 255 bytes, collections deeper than
// ippMaxDepth, more than ippMaxTLVs values, a missing end tag or a short read refuse the answer. Every value not wanted is skipped
// without being kept (io.CopyN into io.Discard). A wanted value must be text or name (with or without a language) of strict UTF-8 with no
// control or format character, within its cap; any other is a hole (Bad) at its position. make-and-model and device-id are single
// values: stated twice, they refuse the answer, as a firmware attribute stated twice does.
func ParseIPPAttributes(body io.Reader) (IPPFacts, error) {
	var f IPPFacts
	r := bufio.NewReaderSize(&countingReader{r: body}, 4096)
	var head [8]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return f, errIPPNotIPP
		}
		return f, err // over the cap, or the body stopped coming
	}
	if (head[0] != 1 && head[0] != 2) || binary.BigEndian.Uint32(head[4:]) != 1 {
		return f, errIPPNotIPP
	}
	if binary.BigEndian.Uint16(head[2:4]) > 0x00ff {
		return f, errIPPStatus
	}
	var (
		group, depth, tlvs int
		cur                string // the attribute the next value without a name adds to (depth 0)
		seen               = map[string]bool{}
		deviceID           string
		haveDeviceID       bool
	)
	fail := func(err error) (IPPFacts, error) {
		if errors.Is(err, errIPPTooBig) {
			return IPPFacts{}, errIPPTooBig
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return IPPFacts{}, errIPPParse
		}
		return IPPFacts{}, err // refused by the parser, or the body stopped coming (a timeout, a reset)
	}
	u16 := func() (int, error) {
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, err
		}
		return int(binary.BigEndian.Uint16(b[:])), nil
	}
	for {
		tag, err := r.ReadByte()
		if err != nil {
			return fail(err)
		}
		if tag <= 0x0f { // a delimiter
			switch {
			case tag == 0x03:
				if depth != 0 {
					return fail(errIPPParse)
				}
				if haveDeviceID {
					f.DeviceMaker, f.DeviceModel = deviceIDMakerModel(deviceID)
				}
				return f, nil
			case tag == 0x00 || tag > 0x0a || depth != 0:
				return fail(errIPPParse)
			}
			group, cur = int(tag), ""
			continue
		}
		if group == 0 || tag == 0x7f {
			return fail(errIPPParse)
		}
		if tlvs++; tlvs > ippMaxTLVs {
			return fail(errIPPParse)
		}
		nameLen, err := u16()
		if err != nil {
			return fail(err)
		}
		if nameLen > ippMaxName {
			return fail(errIPPParse)
		}
		nameB := make([]byte, nameLen)
		if _, err := io.ReadFull(r, nameB); err != nil {
			return fail(err)
		}
		name := string(nameB)
		valLen, err := u16()
		if err != nil {
			return fail(err)
		}
		skip := func() error {
			_, err := io.CopyN(io.Discard, r, int64(valLen))
			return err
		}
		switch {
		case tag == 0x34: // begCollection
			if depth == 0 {
				if name != "" {
					cur = name
				} else if cur == "" {
					return fail(errIPPParse)
				}
				if group == 0x04 && wantedIPP(cur) {
					return fail(errIPPParse) // a wanted attribute is never a collection
				}
			} else if name != "" {
				return fail(errIPPParse)
			}
			if depth++; depth > ippMaxDepth {
				return fail(errIPPParse)
			}
			if err := skip(); err != nil {
				return fail(err)
			}
			continue
		case tag == 0x37: // endCollection
			if depth == 0 || name != "" {
				return fail(errIPPParse)
			}
			depth--
			if err := skip(); err != nil {
				return fail(err)
			}
			continue
		case depth > 0: // a member of a collection: never read
			if name != "" {
				return fail(errIPPParse)
			}
			if err := skip(); err != nil {
				return fail(err)
			}
			continue
		}
		additional := name == ""
		if additional {
			if cur == "" {
				return fail(errIPPParse)
			}
		} else {
			cur = name
		}
		if group != 0x04 || !wantedIPP(cur) {
			if err := skip(); err != nil {
				return fail(err)
			}
			continue
		}
		if !additional {
			if seen[cur] {
				return fail(errIPPParse) // a wanted attribute stated twice: forged or ambiguous
			}
			seen[cur] = true
		} else if cur == attrMakeModel || cur == attrDeviceID {
			return fail(errIPPParse) // a single value with a second one
		}
		v, ok, err := readIPPValue(r, tag, valLen, cur == attrFwName)
		if err != nil {
			return fail(err)
		}
		if tag >= 0x10 && tag <= 0x1f { // out of band (unknown, no-value, unsupported): the attribute is not there
			continue
		}
		switch cur {
		case attrMakeModel:
			if ok {
				f.MakeAndModel = cleanIPP(v)
			}
		case attrDeviceID:
			if ok {
				deviceID, haveDeviceID = v, true
			}
		case attrFwName:
			f.FirmwareNames = append(f.FirmwareNames, IPPValue{Text: cleanIPP(v), Bad: !ok})
		case attrFwVersion:
			f.FirmwareVersions = append(f.FirmwareVersions, IPPValue{Text: cleanIPP(v), Bad: !ok})
		}
	}
}

func wantedIPP(name string) bool {
	return name == attrMakeModel || name == attrDeviceID || name == attrFwName || name == attrFwVersion
}

// readIPPValue reads a wanted value of length n with tag: text (0x41) or name (0x42) as is, textWithLanguage (0x35) or nameWithLanguage
// (0x36) without its language. ok is false (the value is skipped) for another tag, a value over its cap, a broken language form, invalid
// UTF-8 or a control or format character. An out-of-band tag is read as nothing.
func readIPPValue(r *bufio.Reader, tag byte, n int, isName bool) (string, bool, error) {
	limit := ippMaxTextVal
	if isName {
		limit = ippMaxNameVal
	}
	skip := func() (string, bool, error) {
		_, err := io.CopyN(io.Discard, r, int64(n))
		return "", false, err
	}
	switch tag {
	case 0x41, 0x42, 0x35, 0x36:
	default:
		return skip()
	}
	if n > limit+4+255 {
		return skip()
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", false, err
	}
	if tag == 0x35 || tag == 0x36 {
		if len(b) < 2 {
			return "", false, nil
		}
		ll := int(binary.BigEndian.Uint16(b))
		if len(b) < 2+ll+2 {
			return "", false, nil
		}
		tl := int(binary.BigEndian.Uint16(b[2+ll:]))
		if len(b) != 2+ll+2+tl {
			return "", false, nil
		}
		b = b[2+ll+2:]
	}
	if len(b) > limit || !utf8.Valid(b) {
		return "", false, nil
	}
	s := string(b)
	for _, c := range s {
		if unicode.Is(unicode.Cc, c) || unicode.Is(unicode.Cf, c) {
			return "", false, nil
		}
	}
	return s, true, nil
}

// cleanIPP trims a value and writes every run of white space as one space.
func cleanIPP(s string) string { return strings.Join(strings.Fields(s), " ") }

// deviceIDMakerModel reads the maker (MFG or MANUFACTURER) and the model (MDL or MODEL) of an IEEE 1284 device id ("MFG:Brother;CMD:...;
// MDL:DCP-T720DW;CLS:PRINTER;"); every other key is dropped where it is read.
func deviceIDMakerModel(id string) (maker, model string) {
	for _, kv := range strings.Split(id, ";") {
		k, v, ok := strings.Cut(kv, ":")
		if !ok {
			continue
		}
		v = cleanIPP(v)
		switch strings.ToUpper(strings.TrimSpace(k)) {
		case "MFG", "MANUFACTURER":
			if maker == "" {
				maker = v
			}
		case "MDL", "MODEL":
			if model == "" {
				model = v
			}
		}
	}
	return maker, model
}

// makerModel is the maker and the model of an answer. The maker is the device-id's (a make-and-model's first word is often a product
// line, "ECOSYS M2540dn", so it is never read as the maker: core then reads the make and model against the maker the device's record
// already has). The model is the device-id's without a leading maker word, dropped when it is not inside the make and model (two texts
// that disagree); else the make and model without a leading maker word.
func (f IPPFacts) makerModel() (maker, model string) {
	maker = f.DeviceMaker
	strip := func(s string) string {
		if maker != "" {
			if rest, ok := cutPrefixFold(s, maker+" "); ok {
				return strings.TrimSpace(rest)
			}
		}
		return s
	}
	switch {
	case f.DeviceModel != "":
		model = strip(f.DeviceModel)
		if f.MakeAndModel != "" && !strings.Contains(strings.ToLower(f.MakeAndModel), strings.ToLower(model)) {
			model = ""
		}
	case f.MakeAndModel != "":
		model = strip(f.MakeAndModel)
	}
	if !sensorlink.ValidIPPValue(maker) {
		maker = ""
	}
	if !sensorlink.ValidIPPValue(model) {
		model = ""
	}
	return maker, model
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return s[len(prefix):], true
	}
	return s, false
}

// ippMainNames are the names (normalised: lower case, letters and digits only) a printer gives the firmware of the whole printer.
var ippMainNames = map[string]bool{
	"main": true, "firmware": true, "system": true, "systemfirmware": true, "systemfirmwareversion": true, "firmwareversion": true,
	"mainfirmware": true, "mainfirmwareversion": true, "controller": true,
}

// ippPartNames are names of a part of the printer, or of a protocol it speaks, never the printer's own firmware.
var ippPartNames = map[string]bool{
	"engine": true, "nic": true, "network": true, "fax": true, "boot": true, "bootloader": true, "scanner": true, "panel": true,
	"ui": true, "language": true, "font": true, "ipp": true, "ipps": true, "urf": true, "pwg": true, "pdf": true, "jpeg": true,
	"pcl": true, "ps": true, "postscript": true, "airprint": true, "mopria": true, "wfds": true,
}

var nonAlnum = regexp.MustCompile(`[^a-z0-9]+`)

func normFw(s string) string { return nonAlnum.ReplaceAllString(strings.ToLower(s), "") }

// pickFirmware picks the printer's own firmware version from the parts an answer names, and returns it with outcome ok, or no version
// with no_firmware (none stated, or none readable) or firmware_ambiguous (the lists are broken, or name parts of which none is the
// printer's). The names and the versions pair by position; a hole, two lists of different lengths or more than ippMaxFirmware parts
// is ambiguous. In order: the one part named as the whole printer's firmware (ippMainNames); else the one part whose name is its
// version (an HP date code); else a lone part not named as a component or a protocol (ippPartNames); else none.
func pickFirmware(names, versions []IPPValue) (string, string) {
	if len(versions) == 0 {
		return "", sensorlink.IPPNoFirmware
	}
	if len(names) != len(versions) || len(versions) > ippMaxFirmware {
		return "", sensorlink.IPPAmbiguous
	}
	for i := range versions {
		if names[i].Bad || versions[i].Bad {
			return "", sensorlink.IPPAmbiguous
		}
	}
	pick := -1
	for _, rule := range []func(i int) bool{
		func(i int) bool { return ippMainNames[normFw(names[i].Text)] },
		func(i int) bool { n := normFw(names[i].Text); return n != "" && n == normFw(versions[i].Text) },
		func(i int) bool { n := normFw(names[i].Text); return len(versions) == 1 && n != "" && !ippPartNames[n] },
	} {
		n := 0
		for i := range versions {
			if rule(i) {
				pick, n = i, n+1
			}
		}
		if n == 1 {
			break
		}
		pick = -1
		if n > 1 {
			return "", sensorlink.IPPAmbiguous
		}
	}
	if pick < 0 {
		return "", sensorlink.IPPAmbiguous
	}
	v := versions[pick].Text // as the printer wrote it: core keeps it and reads the version the matcher compares (IPPMatchVersion)
	if !sensorlink.ValidIPPFirmware(v) {
		return "", sensorlink.IPPNoFirmware
	}
	return v, sensorlink.IPPOK
}
