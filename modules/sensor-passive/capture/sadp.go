package capture

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
)

// Hikvision SADP (UDP 37020): the answer of a Hikvision camera, recorder or other device to the box's SADP inquiry (asker.go). It is
// an XML ProbeMatch of flat elements, one per line, sent by unicast from port 37020 to the inquiry's source port (and a copy to the
// group, which is not read). A real camera's answer is 1557 bytes, more than one Ethernet frame holds, so it arrives as IP fragments;
// the sensor reads only the first fragment (its UDP header is there) and never reassembles: parseSADP reads the elements whole
// before the cut and stops there. The elements it keeps are those that identify the device and tie the answer to the question and
// to its sender; the serial number, the salt, the password and activation fields and every other element are read past and never
// kept. The layout is described from a real camera's answer; no code of any dissector or tool was used.

const sadpPort = 37020

// Bounds of a SADP answer: a whole answer measured 1557 bytes and 38 elements, the longest value 64 characters (the salt).
const (
	maxSADPLen   = 4096
	maxSADPElems = 96
	maxSADPName  = 40
	maxSADPText  = 256
)

// sadpMatch is what parseSADP keeps of a ProbeMatch: the free texts as sent, not yet checked.
type sadpMatch struct {
	uuid, types, description, mac, ipv4, software string
}

// sadpKept are the elements parseSADP keeps; a second one of them makes the answer malformed (which one would be the device's?).
var sadpKept = map[string]func(*sadpMatch) *string{
	"Uuid":              func(m *sadpMatch) *string { return &m.uuid },
	"Types":             func(m *sadpMatch) *string { return &m.types },
	"DeviceDescription": func(m *sadpMatch) *string { return &m.description },
	"MAC":               func(m *sadpMatch) *string { return &m.mac },
	"IPv4Address":       func(m *sadpMatch) *string { return &m.ipv4 },
	"SoftwareVersion":   func(m *sadpMatch) *string { return &m.software },
}

var (
	sadpOpen  = []byte("<ProbeMatch>")
	sadpClose = []byte("</ProbeMatch>")
	// sadpDecl is the XML declaration a SADP answer may start with: version 1.0 and, if named, UTF-8 (the camera writes
	// <?xml version="1.0" encoding="UTF-8"?>), and a standalone declaration.
	sadpDecl = regexp.MustCompile(`^<\?xml version=["']1\.0["'](?: encoding=["'](?i:utf-8)["'])?(?: standalone=["'](?:yes|no)["'])? ?\?>`)
)

// sadpBody is b after an optional byte order mark, white space, the declaration and white space again: where <ProbeMatch>
// should start. ok is false when b starts with a declaration sadpDecl refuses (another version or encoding).
func sadpBody(b []byte) ([]byte, bool) {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	b = bytes.TrimLeft(b, " \t\r\n")
	if bytes.HasPrefix(b, []byte("<?")) {
		d := sadpDecl.Find(b)
		if d == nil {
			return nil, false
		}
		b = bytes.TrimLeft(b[len(d):], " \t\r\n")
	}
	return b, true
}

// sadpShaped says whether b looks like a SADP ProbeMatch (askAnswer: told from a WS-Discovery answer, whose root is a SOAP
// envelope, by its root element).
func sadpShaped(b []byte) bool {
	b, ok := sadpBody(b)
	return ok && bytes.HasPrefix(b, sadpOpen)
}

// parseSADP reads a SADP ProbeMatch. cut: b is the first fragment of a datagram, so it ends wherever the frame ended; an element
// not closed before that end is not read, and the end of b is the end of the answer. Not cut: the answer must end with
// </ProbeMatch> and white space. It reads no XML beyond flat elements: a name of letters and digits, a text without '<', the same
// name closing it (an empty element <X/> too); an attribute, a nested element, a comment, a processing instruction or a CDATA
// section makes the answer malformed, as does a text or a name past the bounds, too many elements or a kept element twice. A text
// holding '&' (an entity: nothing is decoded) is kept as no value. A document with another root, or a declaration of another
// version or encoding, is errIgnore.
func parseSADP(b []byte, cut bool) (sadpMatch, error) {
	var m sadpMatch
	if len(b) > maxSADPLen {
		return m, malformed("sadp: too long")
	}
	b, ok := sadpBody(b)
	if !ok || !bytes.HasPrefix(b, sadpOpen) {
		return m, errIgnore
	}
	b = b[len(sadpOpen):]
	seen := map[string]bool{}
	for n := 0; ; n++ {
		b = bytes.TrimLeft(b, " \t\r\n")
		if len(b) == 0 {
			if cut {
				return m, nil
			}
			return m, malformed("sadp: no end")
		}
		if cut && len(b) < len(sadpClose) && bytes.HasPrefix(sadpClose, b) {
			return m, nil // the fragment ends inside the closing tag: the end of what was sent in it
		}
		if bytes.HasPrefix(b, sadpClose) {
			if len(bytes.TrimLeft(b[len(sadpClose):], " \t\r\n")) != 0 {
				return m, malformed("sadp: data after the end")
			}
			return m, nil
		}
		if n >= maxSADPElems {
			return m, malformed("sadp: too many elements")
		}
		name, text, rest, err := sadpElement(b)
		if errors.Is(err, errCut) {
			if cut {
				return m, nil
			}
			return m, malformed("sadp: cut element")
		}
		if err != nil {
			return m, err
		}
		b = rest
		field, kept := sadpKept[name]
		if !kept {
			continue
		}
		if seen[name] {
			return m, malformed("sadp: repeated " + name)
		}
		seen[name] = true
		if !bytes.ContainsRune(text, '&') {
			*field(&m) = string(text)
		}
	}
}

// errCut is sadpElement's "b ends inside the element".
var errCut = errors.New("sadp: element cut")

// sadpElement reads one element at the start of b: <name>text</name> or <name/>. errCut when b ends before the element does.
func sadpElement(b []byte) (name string, text, rest []byte, err error) {
	if b[0] != '<' {
		return "", nil, nil, malformed("sadp: text between elements")
	}
	i := 1
	for i < len(b) && i <= maxSADPName+1 && sadpNameByte(b[i]) {
		i++
	}
	switch {
	case i == len(b):
		return "", nil, nil, errCut
	case i == 1 || i-1 > maxSADPName:
		return "", nil, nil, malformed("sadp: element name")
	}
	name = string(b[1:i])
	switch {
	case b[i] == '>':
		b = b[i+1:]
	case b[i] == '/' && i+1 == len(b):
		return "", nil, nil, errCut
	case b[i] == '/' && b[i+1] == '>':
		return name, nil, b[i+2:], nil
	default:
		return "", nil, nil, malformed("sadp: attribute or other markup")
	}
	j := bytes.IndexByte(b, '<')
	switch {
	case j < 0 && len(b) > maxSADPText:
		return "", nil, nil, malformed("sadp: text too long")
	case j < 0:
		return "", nil, nil, errCut
	case j > maxSADPText:
		return "", nil, nil, malformed("sadp: text too long")
	}
	text, b = b[:j], b[j:]
	end := "</" + name + ">"
	switch {
	case bytes.HasPrefix(b, []byte(end)):
		return name, text, b[len(end):], nil
	case len(b) < len(end) && strings.HasPrefix(end, string(b)):
		return "", nil, nil, errCut
	}
	return "", nil, nil, malformed("sadp: element not closed by its own end tag")
}

func sadpNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

var (
	// sadpModelRe is a Hikvision model as DeviceDescription states it: DS-2CD2423G0-IW, DS-7608NI-K2.
	sadpModelRe = regexp.MustCompile(`^[A-Z][A-Z0-9]{1,5}-[A-Z0-9][A-Z0-9()/+._-]{2,32}$`)
	// sadpFirmwareRe is the layout of SoftwareVersion the camera states: "V5.5.83build 190221" (version, build date yymmdd).
	sadpFirmwareRe = regexp.MustCompile(`^V(\d{1,2}\.\d{1,2}\.\d{1,3}) ?build (\d{6})$`)
)

// sadpFacts are the kind, model and OS a verified SADP answer states. The model is DeviceDescription when it is a model of
// Hikvision's form; the kind is camera only for the DS-2CD family (Hikvision's fixed network cameras, the family of the camera
// whose answer this was built from: the recorders, access control and intercom families answer too, and their kinds are not
// told apart here); the OS is the firmware, from the one layout seen.
func sadpFacts(m sadpMatch) (kind, model, os string) {
	if d := strings.TrimSpace(m.description); sadpModelRe.MatchString(d) && strings.ContainsAny(d, "0123456789") {
		model = d
		if strings.HasPrefix(d, "DS-2CD") {
			kind = "camera"
		}
	}
	if v := sadpFirmwareRe.FindStringSubmatch(strings.TrimSpace(m.software)); v != nil {
		os = "Hikvision firmware V" + v[1] + " build " + v[2]
	}
	return kind, model, os
}

// sadpMAC reads the MAC element: six hex pairs separated by '-' (as the camera writes it) or ':'.
func sadpMAC(s string) (mac, bool) {
	s = strings.TrimSpace(s)
	if len(s) == 17 && strings.Count(s, "-") == 5 {
		s = strings.ReplaceAll(s, "-", ":")
	}
	return parseMAC(s)
}
