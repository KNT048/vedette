package recog

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// Limits of the loader. The data is ours (embedded, hashed, reviewed) and a test loads all of it, but the loader still reads it as
// untrusted: every size and count is bounded, so a bad update fails the load, never the box.
const (
	maxFileBytes   = 4 << 20 // a file after gunzip
	maxDepth       = 6
	maxPrints      = 6000 // fingerprints in one file
	maxPattern     = 2048
	maxAttrValue   = 1024
	maxParams      = 64
	maxExamples    = 512
	maxExampleAttr = 24
	maxTextBytes   = 512 // longest text Read looks at
)

// File names the data a text is read against.
type File string

// The files the product reads (content/recog), by the name of the upstream XML without its extension.
const (
	SNMPSysDescr    File = "snmp_sysdescr"
	SNMPSysObjectID File = "snmp_sysobjid"
	MDNSDeviceInfo  File = "mdns_device-info_txt"
	DHCPVendorClass File = "dhcp_vendor_class"
	// The texts of the box's own scans: the Server line of a web page and of a video stream, the sign-in prompt of a web page.
	HTTPServers File = "http_servers"
	HTTPWWWAuth File = "http_wwwauth" //nolint:gosec // G101: the name of a fingerprint file, not a credential
	RTSPServers File = "rtsp_servers"
	// The User-Agent (or Server) a device's own SIP request names, which the passive sensor reads.
	SIPUserAgents File = "sip_user_agents"
)

// Files lists the files in the order they are loaded.
var Files = []File{SNMPSysDescr, SNMPSysObjectID, MDNSDeviceInfo, DHCPVendorClass, HTTPServers, HTTPWWWAuth, RTSPServers, SIPUserAgents}

type param struct {
	pos   int
	name  string
	value string // literal; may carry {name} references; "" when it is a capture group
}

// Example is one <example> of a fingerprint: a text, the values Recog says it gives and whether it must NOT match (overlay).
type Example struct {
	Text     string
	Attrs    map[string]string
	Negative bool
}

// Fingerprint is one compiled fingerprint.
type Fingerprint struct {
	ID        string // file:first 8 hex digits of SHA-256 of the pattern
	Overlay   bool
	Pattern   string
	Certainty float64 // the fingerprint's own certainty attribute, 0 when it has none
	re        *regexp.Regexp
	params    []param
	Examples  []Example
}

type xmlFile struct {
	Prints []xmlPrint `xml:"fingerprint"`
}

type xmlPrint struct {
	Pattern   string     `xml:"pattern,attr"`
	Flags     string     `xml:"flags,attr"`
	Certainty string     `xml:"certainty,attr"`
	Examples  []xmlEx    `xml:"example"`
	Params    []xmlParam `xml:"param"`
}

type xmlEx struct {
	Text  string     `xml:",chardata"`
	Attrs []xml.Attr `xml:",any,attr"`
}

type xmlParam struct {
	Pos   string `xml:"pos,attr"`
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

type xmlOverlay struct {
	Files []struct {
		File   string     `xml:"file,attr"`
		Prints []xmlPrint `xml:"fingerprint"`
	} `xml:"fingerprints"`
}

// gunzip reads a gzipped file within the size limit.
func gunzip(b []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()
	out, err := io.ReadAll(io.LimitReader(zr, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxFileBytes {
		return nil, errors.New("recog: file larger than the limit")
	}
	return out, nil
}

// guard walks the token stream once: no DOCTYPE or other directive (no entity), no deeper than maxDepth, no attribute longer than
// maxAttrValue. encoding/xml expands no external entity, this keeps the data from declaring any.
func guard(raw []byte) error {
	d := xml.NewDecoder(bytes.NewReader(raw))
	depth := 0
	for {
		tok, err := d.RawToken()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.Directive:
			return errors.New("recog: a directive (DOCTYPE, ENTITY) is not accepted")
		case xml.StartElement:
			if depth++; depth > maxDepth {
				return errors.New("recog: nested deeper than the limit")
			}
			for _, a := range t.Attr {
				if len(a.Value) > maxAttrValue {
					return errors.New("recog: an attribute is longer than the limit")
				}
			}
		case xml.EndElement:
			depth--
		}
	}
}

func parseFile(raw []byte) ([]xmlPrint, error) {
	if err := guard(raw); err != nil {
		return nil, err
	}
	var f xmlFile
	if err := xml.Unmarshal(raw, &f); err != nil {
		return nil, err
	}
	if len(f.Prints) > maxPrints {
		return nil, errors.New("recog: more fingerprints than the limit")
	}
	return f.Prints, nil
}

func parseOverlay(raw []byte) (map[File][]xmlPrint, error) {
	if err := guard(raw); err != nil {
		return nil, err
	}
	var o xmlOverlay
	if err := xml.Unmarshal(raw, &o); err != nil {
		return nil, err
	}
	out := map[File][]xmlPrint{}
	for _, f := range o.Files {
		if !validFile(File(f.File)) {
			return nil, fmt.Errorf("recog: overlay names an unknown file %q", f.File)
		}
		out[File(f.File)] = append(out[File(f.File)], f.Prints...)
	}
	return out, nil
}

func validFile(f File) bool {
	for _, x := range Files {
		if x == f {
			return true
		}
	}
	return false
}

// compile turns one XML fingerprint into a Fingerprint. Flags other than REG_ICASE, REG_DOT_NEWLINE and REG_MULTILINE (Ruby's /m: a
// dot matches a line break, which is Go's (?s)), an unsupported attribute (_encoding) or a pattern Go cannot compile fail the load.
func compile(f File, p xmlPrint, overlay bool) (Fingerprint, error) {
	if p.Pattern == "" || len(p.Pattern) > maxPattern {
		return Fingerprint{}, errors.New("recog: a pattern is empty or too long")
	}
	prefix := ""
	for _, fl := range strings.FieldsFunc(p.Flags, func(r rune) bool { return r == ',' || r == ' ' }) {
		switch fl {
		case "REG_ICASE":
			prefix += "(?i)"
		case "REG_DOT_NEWLINE", "REG_MULTILINE":
			prefix += "(?s)"
		default:
			return Fingerprint{}, fmt.Errorf("recog: unsupported flag %q", fl)
		}
	}
	re, err := regexp.Compile(prefix + p.Pattern)
	if err != nil {
		return Fingerprint{}, fmt.Errorf("recog: pattern %.60q: %w", p.Pattern, err)
	}
	h := sha256.Sum256([]byte(p.Flags + "\x00" + p.Pattern))
	fp := Fingerprint{ID: string(f) + ":" + hex.EncodeToString(h[:4]), Overlay: overlay, Pattern: p.Pattern, re: re}
	if p.Certainty != "" {
		c, err := strconv.ParseFloat(p.Certainty, 64)
		if err != nil || c < 0 || c > 1 {
			return Fingerprint{}, errors.New("recog: bad certainty")
		}
		fp.Certainty = c
	}
	if len(p.Params) > maxParams || len(p.Examples) > maxExamples {
		return Fingerprint{}, errors.New("recog: more parameters or examples than the limit")
	}
	for _, x := range p.Params {
		pos, err := strconv.Atoi(x.Pos)
		if x.Pos == "" {
			pos, err = 0, nil
		}
		if err != nil || pos < 0 || pos > re.NumSubexp() || x.Name == "" || len(x.Name) > 64 {
			return Fingerprint{}, fmt.Errorf("recog: bad parameter %q", x.Name)
		}
		if pos == 0 && x.Value == "" {
			return Fingerprint{}, fmt.Errorf("recog: parameter %q has neither a value nor a group", x.Name)
		}
		fp.params = append(fp.params, param{pos: pos, name: x.Name, value: x.Value})
	}
	for _, e := range p.Examples {
		if len(e.Attrs) > maxExampleAttr {
			return Fingerprint{}, errors.New("recog: an example has more attributes than the limit")
		}
		ex := Example{Text: e.Text, Attrs: map[string]string{}}
		encoded := false
		for _, a := range e.Attrs {
			switch a.Name.Local {
			case "negative":
				ex.Negative = a.Value == "true"
			case "_encoding":
				if a.Value != "base64" {
					return Fingerprint{}, errors.New("recog: an example encoding other than base64 is not supported")
				}
				encoded = true
			default:
				ex.Attrs[a.Name.Local] = a.Value
			}
		}
		if encoded {
			b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(e.Text), ""))
			if err != nil || len(b) > maxAttrValue {
				return Fingerprint{}, errors.New("recog: a base64 example does not decode")
			}
			ex.Text = string(b)
		}
		fp.Examples = append(fp.Examples, ex)
	}
	return fp, nil
}
