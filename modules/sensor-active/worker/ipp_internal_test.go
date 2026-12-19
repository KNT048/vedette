package worker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/knt048/vedette/core/sensorlink"
)

// ippAnswer builds an IPP answer the way a printer writes one: the header, an operation group with the charset and language, then
// the printer group's attributes, then the end tag. Values given as attrs; a name "" adds a value to the attribute before it.
type ippAttr struct {
	tag   byte
	name  string
	value []byte
}

func text(name, v string) ippAttr  { return ippAttr{0x41, name, []byte(v)} }
func nameV(name, v string) ippAttr { return ippAttr{0x42, name, []byte(v)} }
func lang(tag byte, name, l, v string) ippAttr {
	var b bytes.Buffer
	b.Write(ippLenOf(len(l)))
	b.WriteString(l)
	b.Write(ippLenOf(len(v)))
	b.WriteString(v)
	return ippAttr{tag, name, b.Bytes()}
}

// ippLenOf is the two-byte length of an IPP name or value in a test answer.
func ippLenOf(n int) []byte {
	if n < 0 || n > math.MaxUint16 {
		panic("an IPP test value is longer than its length field")
	}
	return binary.BigEndian.AppendUint16(nil, uint16(n))
}

func encodeIPP(version byte, status uint16, reqID uint32, groups ...any) []byte {
	var b bytes.Buffer
	b.Write([]byte{version, 0})
	_ = binary.Write(&b, binary.BigEndian, status)
	_ = binary.Write(&b, binary.BigEndian, reqID)
	for _, g := range groups {
		switch g := g.(type) {
		case byte:
			b.WriteByte(g)
		case ippAttr:
			b.WriteByte(g.tag)
			b.Write(ippLenOf(len(g.name)))
			b.WriteString(g.name)
			b.Write(ippLenOf(len(g.value)))
			b.Write(g.value)
		case []ippAttr:
			for _, a := range g {
				b.WriteByte(a.tag)
				b.Write(ippLenOf(len(a.name)))
				b.WriteString(a.name)
				b.Write(ippLenOf(len(a.value)))
				b.Write(a.value)
			}
		}
	}
	return b.Bytes()
}

// printerAnswer is a successful answer to request id 1 with the operation group and the printer group's attrs.
func printerAnswer(attrs ...ippAttr) []byte {
	return encodeIPP(2, 0, 1, byte(0x01), ippAttr{0x47, "attributes-charset", []byte("utf-8")},
		ippAttr{0x48, "attributes-natural-language", []byte("en")}, byte(0x04), attrs, byte(0x03))
}

// mediaCol is a collection of the shape media-col-database holds (nested collections, member names), the bulk of a full answer.
func mediaCol(name string) []ippAttr {
	return []ippAttr{
		{0x34, name, nil},
		{0x4a, "", []byte("media-size")}, {0x34, "", nil},
		{0x4a, "", []byte("x-dimension")}, {0x21, "", []byte{0, 0, 0x52, 0x08}},
		{0x4a, "", []byte("y-dimension")}, {0x21, "", []byte{0, 0, 0x74, 0x04}},
		{0x37, "", nil},
		{0x4a, "", []byte("media-source")}, {0x44, "", []byte("main")},
		// a member named as a wanted attribute is never read
		{0x4a, "", []byte("printer-firmware-string-version")}, {0x41, "", []byte("9.99")},
		{0x37, "", nil},
	}
}

// The public answers of real printers (values as the printers state them; the other attributes reduced to what makes the shape).
var (
	// Brother DCP-T720DW: device-id and make and model with a language, one MAIN part with a checksum after the version.
	brotherDCPT720DW = printerAnswer(
		text("printer-name", "BRN-OFFICE"), text("printer-location", "2nd floor"),
		lang(0x35, "printer-make-and-model", "en", "Brother DCP-T720DW"),
		lang(0x35, "printer-device-id", "en", "MFG:Brother;CMD:PJL,PCL,PCLXL,URF;MDL:DCP-T720DW;CLS:PRINTER;CID:Brother Generic Jpeg Type2;SN:E78123A0N123456;"),
		nameV("printer-firmware-name", "MAIN"), text("printer-firmware-string-version", "1.23:7FC5"),
		ippAttr{0x45, "printer-uuid", []byte("urn:uuid:e3248000-80ce-11db-8000-30055c7a1b2c")})
	// Epson XP-6000 (python-ipp's capture): text values, one Firmware part, printer-firmware-version as octets (not asked for, skipped).
	epsonXP6000 = printerAnswer(
		text("printer-device-id", "MFG:EPSON;CMD:ESCPL2,BDC,D4,D4PX,ESCPR7,END4,GENEP,URF;MDL:XP-6000 Series;CLS:PRINTER;DES:EPSON XP-6000 Series;CID:EpsonRGB;"),
		text("printer-make-and-model", "EPSON XP-6000 Series"),
		nameV("printer-firmware-name", "Firmware"), text("printer-firmware-string-version", "20.44.NU25M7"),
		ippAttr{0x30, "printer-firmware-version", []byte("000020440000M7250000000000000000")})
	// HP LaserJet Pro M402dn: the part's name is its version (a date code).
	hpM402dn = printerAnswer(
		text("printer-make-and-model", "HP LaserJet Pro M402dn"), text("printer-device-id", "MFG:HP;MDL:HP LaserJet Pro M402dn;CMD:PJL,PML,PCL,POSTSCRIPT,PCLXL,URF;CLS:PRINTER;"),
		nameV("printer-firmware-name", "20160608"), text("printer-firmware-string-version", "20160608"))
	// Kyocera ECOSYS M2040dn: a System part, an underscore in the version.
	kyoceraM2040dn = printerAnswer(
		text("printer-make-and-model", "ECOSYS M2040dn"), text("printer-device-id", "MFG:Kyocera;MDL:ECOSYS M2040dn;CMD:PCLXL,PostScript Emulation,PCL5E;CLS:PRINTER;SER:VCF1234567;"),
		nameV("printer-firmware-name", "System"), text("printer-firmware-string-version", "2S0_2000.001.828"))
	// Xerox B235: five parts; FirmwareVersion is the printer's.
	xeroxB235 = printerAnswer(
		text("printer-make-and-model", "Xerox B235 Multifunction Printer"), text("printer-device-id", "MFG:Xerox;MDL:B235 Multifunction Printer;CLS:PRINTER;"),
		nameV("printer-firmware-name", "Engine"), nameV("", "FirmwareVersion"), nameV("", "Kernel"), nameV("", "Network"), nameV("", "Scanner"),
		text("printer-firmware-string-version", "EG.001.002"), text("", "MXLSG.230.090"), text("", "4.9.0"), text("", "N1.2"), text("", "S3.4"))
	// Xerox B210: three parts; System Firmware Version is the printer's.
	xeroxB210 = printerAnswer(
		text("printer-make-and-model", "Xerox B210 Printer"), text("printer-device-id", "MFG:Xerox;MDL:B210 Printer;CLS:PRINTER;"),
		nameV("printer-firmware-name", "System Firmware Version"), nameV("", "Network Firmware Version"), nameV("", "Engine Firmware Version"),
		text("printer-firmware-string-version", "80.000.60.000"), text("", "V6.00.02.03"), text("", "1.12.10"))
	// Canon MF623Cn: one part named for the protocol, never the printer's firmware.
	canonMF623Cn = printerAnswer(
		text("printer-make-and-model", "Canon MF620C Series"), text("printer-device-id", "MFG:Canon;MDL:MF620C Series;CLS:PRINTER;"),
		nameV("printer-firmware-name", "IPP"), text("printer-firmware-string-version", "03.05"))
)

func TestParseIPPRealAnswers(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		body                    []byte
		maker, model, fw, outcm string
	}{
		"Brother":                {brotherDCPT720DW, "Brother", "DCP-T720DW", "1.23:7FC5", sensorlink.IPPOK},
		"Epson":                  {epsonXP6000, "EPSON", "XP-6000 Series", "20.44.NU25M7", sensorlink.IPPOK},
		"HPDatecode":             {hpM402dn, "HP", "LaserJet Pro M402dn", "20160608", sensorlink.IPPOK},
		"Kyocera":                {kyoceraM2040dn, "Kyocera", "ECOSYS M2040dn", "2S0_2000.001.828", sensorlink.IPPOK},
		"XeroxB235":              {xeroxB235, "Xerox", "B235 Multifunction Printer", "MXLSG.230.090", sensorlink.IPPOK},
		"XeroxB210":              {xeroxB210, "Xerox", "B210 Printer", "80.000.60.000", sensorlink.IPPOK},
		"CanonLoneIPPPair":       {canonMF623Cn, "Canon", "MF620C Series", "", sensorlink.IPPAmbiguous},
		"NoFirmware":             {printerAnswer(text("printer-make-and-model", "HP Officejet Pro 6830"), text("printer-device-id", "MFG:HP;MDL:Officejet Pro 6830;CLS:PRINTER;")), "HP", "Officejet Pro 6830", "", sensorlink.IPPNoFirmware},
		"NoDeviceID":             {printerAnswer(text("printer-make-and-model", "ECOSYS M2540dn")), "", "ECOSYS M2540dn", "", sensorlink.IPPNoFirmware},
		"WithLanguageValues":     {printerAnswer(lang(0x35, "printer-make-and-model", "de", "Acme P1"), lang(0x36, "printer-firmware-name", "de", "Firmware"), lang(0x35, "printer-firmware-string-version", "de", "3.1.4")), "", "Acme P1", "3.1.4", sensorlink.IPPOK},
		"CollectionsSkipped":     {printerAnswer(slices.Concat(mediaCol("media-col-database"), mediaCol(""), []ippAttr{text("printer-device-id", "MFG:Acme;MDL:P2;"), nameV("printer-firmware-name", "Main"), text("printer-firmware-string-version", "2.0")})...), "Acme", "P2", "2.0", sensorlink.IPPOK},
		"UnequalFirmwareSets":    {printerAnswer(nameV("printer-firmware-name", "Main"), nameV("", "Engine"), text("printer-firmware-string-version", "1.0")), "", "", "", sensorlink.IPPAmbiguous},
		"DroppedValueKeepsPairs": {printerAnswer(nameV("printer-firmware-name", "Engine"), nameV("", "Main"), text("printer-firmware-string-version", "1.0\x01"), text("", "2.0")), "", "", "", sensorlink.IPPAmbiguous},
		"OtherGroupsIgnored": {encodeIPP(2, 0, 1, byte(0x01), nameV("printer-firmware-name", "Main"), text("printer-firmware-string-version", "6.6"),
			byte(0x05), text("printer-make-and-model", "Forged"), byte(0x04), text("printer-make-and-model", "Acme P3"), byte(0x03)), "", "Acme P3", "", sensorlink.IPPNoFirmware},
		"OutOfBand":                  {printerAnswer(ippAttr{0x13, "printer-firmware-name", nil}, ippAttr{0x13, "printer-firmware-string-version", nil}, text("printer-make-and-model", "Acme P4")), "", "Acme P4", "", sensorlink.IPPNoFirmware},
		"TwoMainParts":               {printerAnswer(nameV("printer-firmware-name", "Main"), nameV("", "Firmware"), text("printer-firmware-string-version", "1.0"), text("", "2.0")), "", "", "", sensorlink.IPPAmbiguous},
		"LoneSubComponentIsNone":     {printerAnswer(nameV("printer-firmware-name", "Engine"), text("printer-firmware-string-version", "5.0")), "", "", "", sensorlink.IPPAmbiguous},
		"LoneOtherPartIsTheFirmware": {printerAnswer(nameV("printer-firmware-name", "Printer"), text("printer-firmware-string-version", "5.0")), "", "", "5.0", sensorlink.IPPOK},
		"VersionOfNoShape":           {printerAnswer(nameV("printer-firmware-name", "Main"), text("printer-firmware-string-version", "see the label")), "", "", "", sensorlink.IPPNoFirmware},
		"ModelsDisagree":             {printerAnswer(text("printer-make-and-model", "Acme P5"), text("printer-device-id", "MFG:Acme;MDL:Z9;")), "Acme", "", "", sensorlink.IPPNoFirmware},
	} {
		f, err := ParseIPPAttributes(bytes.NewReader(c.body))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		maker, model := f.makerModel()
		fw, outcome := pickFirmware(f.FirmwareNames, f.FirmwareVersions)
		if maker != c.maker || model != c.model || fw != c.fw || outcome != c.outcm {
			t.Errorf("%s: %q %q %q %s, want %q %q %q %s", name, maker, model, fw, outcome, c.maker, c.model, c.fw, c.outcm)
		}
	}
}

func TestParseIPPRefuses(t *testing.T) {
	t.Parallel()
	ok := printerAnswer(text("printer-make-and-model", "Acme P1"))
	for name, c := range map[string]struct {
		body []byte
		want error
	}{
		"Truncated":            {ok[:len(ok)-3], errIPPParse},
		"NoEndTag":             {ok[:len(ok)-1], errIPPParse},
		"ShortHeader":          {ok[:5], errIPPNotIPP},
		"Version3":             {append([]byte{3}, ok[1:]...), errIPPNotIPP},
		"AnotherRequestID":     {encodeIPP(2, 0, 7, byte(0x04), text("printer-make-and-model", "x"), byte(0x03)), errIPPNotIPP},
		"ErrorStatus":          {encodeIPP(1, 0x0503, 1, byte(0x01), byte(0x03)), errIPPStatus},
		"ExtensionTag":         {printerAnswer(ippAttr{0x7f, "x", []byte{0, 0, 0, 1}}), errIPPParse},
		"ReservedDelimiter":    {encodeIPP(2, 0, 1, byte(0x0e), byte(0x03)), errIPPParse},
		"ValueBeforeGroup":     {encodeIPP(2, 0, 1, text("printer-make-and-model", "x"), byte(0x03)), errIPPParse},
		"DuplicateWanted":      {printerAnswer(text("printer-make-and-model", "Acme P1"), text("printer-make-and-model", "Acme P2")), errIPPParse},
		"SecondValueOfASingle": {printerAnswer(text("printer-make-and-model", "Acme P1"), text("", "Acme P2")), errIPPParse},
		"FirmwareTwice":        {printerAnswer(nameV("printer-firmware-name", "Main"), text("printer-firmware-string-version", "1"), nameV("printer-firmware-name", "Main")), errIPPParse},
		"WantedAsCollection":   {printerAnswer(ippAttr{0x34, "printer-firmware-string-version", nil}, ippAttr{0x37, "", nil}), errIPPParse},
		"TooDeep": {printerAnswer(slices.Concat([]ippAttr{{0x34, "media-col", nil}},
			slices.Repeat([]ippAttr{{0x4a, "", []byte("m")}, {0x34, "", nil}}, ippMaxDepth))...), errIPPParse},
		"UnbalancedCollection": {printerAnswer(ippAttr{0x37, "", nil}), errIPPParse},
		"LongName":             {printerAnswer(text(strings.Repeat("a", ippMaxName+1), "x")), errIPPParse},
		"TooManyValues":        {printerAnswer(slices.Repeat([]ippAttr{{0x44, "a", nil}}, ippMaxTLVs+1)...), errIPPParse},
	} {
		if _, err := ParseIPPAttributes(bytes.NewReader(c.body)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

// A full answer (a printer that ignores requested-attributes) streams through the parser up to the cap; one over it is refused.
func TestIPPFullAnswerStreams(t *testing.T) {
	t.Parallel()
	var attrs []ippAttr
	for len(attrs)*13 < 310<<10 {
		attrs = append(attrs, mediaCol("media-col-database")...)
	}
	attrs = append(attrs, nameV("printer-firmware-name", "MAIN"), text("printer-firmware-string-version", "1.23"))
	body := printerAnswer(attrs...)
	if len(body) < 300<<10 {
		t.Fatalf("%d bytes", len(body))
	}
	f, err := ParseIPPAttributes(bytes.NewReader(body))
	if fw, outcome := pickFirmware(f.FirmwareNames, f.FirmwareVersions); err != nil || fw != "1.23" || outcome != sensorlink.IPPOK {
		t.Fatalf("%v %q %s", err, fw, outcome)
	}
	big := printerAnswer(slices.Repeat([]ippAttr{text("printer-more-info-manufacturer", strings.Repeat("x", 60000))}, ippMaxBody/60000+1)...)
	if _, err := ParseIPPAttributes(bytes.NewReader(big)); !errors.Is(err, errIPPTooBig) {
		t.Fatalf("%v", err)
	}
}

// Of the device-id only the maker and the model are kept; the facts have no field for anything that names the printer.
func TestDeviceIDKeepsOnlyMakerAndModel(t *testing.T) {
	t.Parallel()
	maker, model := deviceIDMakerModel("MFG:Brother;CMD:PJL;MDL:DCP-T720DW;CLS:PRINTER;SN:E78123A0N123456;SER:X1;DES:Office printer;CID:c;COMMENT:hi;")
	if maker != "Brother" || model != "DCP-T720DW" {
		t.Fatalf("%q %q", maker, model)
	}
	if m, d := deviceIDMakerModel("manufacturer: Acme ; model: P 1 ;"); m != "Acme" || d != "P 1" {
		t.Fatalf("%q %q", m, d)
	}
	f, err := ParseIPPAttributes(bytes.NewReader(brotherDCPT720DW))
	if err != nil {
		t.Fatal(err)
	}
	dump := strings.ToLower(strings.Join([]string{f.MakeAndModel, f.DeviceMaker, f.DeviceModel}, "|"))
	for _, v := range slices.Concat(f.FirmwareNames, f.FirmwareVersions) {
		dump += "|" + strings.ToLower(v.Text)
	}
	for _, secret := range []string{"e78123a0n123456", "brn-office", "2nd floor", "urn:uuid", "generic jpeg"} {
		if strings.Contains(dump, secret) {
			t.Errorf("%q kept", secret)
		}
	}
}

func TestIPPFactsHasNoIdentifierField(t *testing.T) {
	t.Parallel()
	var names []string
	for _, f := range reflect.VisibleFields(reflect.TypeFor[IPPFacts]()) {
		names = append(names, f.Name)
	}
	if !slices.Equal(names, []string{"MakeAndModel", "DeviceMaker", "DeviceModel", "FirmwareNames", "FirmwareVersions"}) {
		t.Fatalf("the facts have fields %v", names)
	}
	names = nil
	for _, f := range reflect.VisibleFields(reflect.TypeFor[sensorlink.IPPAnswer]()) {
		names = append(names, f.Name)
	}
	// MAC is the card the box's own ARP table gave the address of a printer that learns its card, never a value of the answer
	if !slices.Equal(names, []string{"Target", "Outcome", "TLS", "Maker", "Model", "Firmware", "MAC"}) {
		t.Fatalf("the answer has fields %v", names)
	}
}

func TestPickFirmware(t *testing.T) {
	t.Parallel()
	v := func(ss ...string) []IPPValue {
		out := make([]IPPValue, len(ss))
		for i, s := range ss {
			out[i] = IPPValue{Text: s}
		}
		return out
	}
	for name, c := range map[string]struct {
		names, versions []IPPValue
		fw, outcome     string
	}{
		"main":                   {v("MAIN"), v("1.23:7FC5"), "1.23:7FC5", sensorlink.IPPOK},
		"main among parts":       {v("Engine", "Main Firmware", "NIC"), v("3.0", "1.5", "2.0"), "1.5", sensorlink.IPPOK},
		"datecode among parts":   {v("Engine", "20170728"), v("E1", "20170728"), "20170728", sensorlink.IPPOK},
		"LoneSubComponentIsNone": {v("NIC"), v("2.0"), "", sensorlink.IPPAmbiguous},
		"lone protocol":          {v("pwg"), v("2.0"), "", sensorlink.IPPAmbiguous},
		"two unnamed parts":      {v("A", "B"), v("1", "2"), "", sensorlink.IPPAmbiguous},
		"none":                   {nil, nil, "", sensorlink.IPPNoFirmware},
		"names only":             {v("Main"), nil, "", sensorlink.IPPNoFirmware},
		"too many":               {v(slices.Repeat([]string{"x"}, ippMaxFirmware+1)...), v(slices.Repeat([]string{"1"}, ippMaxFirmware+1)...), "", sensorlink.IPPAmbiguous},
		"a hole":                 {[]IPPValue{{Text: "Main"}, {Bad: true}}, v("1", "2"), "", sensorlink.IPPAmbiguous},
	} {
		fw, outcome := pickFirmware(c.names, c.versions)
		if fw != c.fw || outcome != c.outcome {
			t.Errorf("%s: %q %s, want %q %s", name, fw, outcome, c.fw, c.outcome)
		}
	}
}

// The firmware goes to core as the printer wrote it, a build tag included; one of another shape is none.
func TestVersionChecksumKeptRaw(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"1.23:7FC5": "1.23:7FC5", "1.23:7fc5a0b1": "1.23:7fc5a0b1", "1.23:7F": "", "1.23:XYZW": "", "2.0": "2.0"} {
		fw, _ := pickFirmware([]IPPValue{{Text: "Main"}}, []IPPValue{{Text: in}})
		if fw != want {
			t.Errorf("%q: %q, want %q", in, fw, want)
		}
	}
}

// The request is fixed bytes: IPP/1.1 Get-Printer-Attributes, request id 1, charset, language, the printer's URI and four attributes.
func TestIPPRequestBytes(t *testing.T) {
	t.Parallel()
	req, ok := ippRequest("ipp://192.168.1.20:631/ipp/print")
	if !ok {
		t.Fatal("the request was refused")
	}
	got := hex.EncodeToString(req)
	want := "0101000b00000001" + "01" +
		"47" + "0012" + hex.EncodeToString([]byte("attributes-charset")) + "0005" + hex.EncodeToString([]byte("utf-8")) +
		"48" + "001b" + hex.EncodeToString([]byte("attributes-natural-language")) + "0002" + hex.EncodeToString([]byte("en")) +
		"45" + "000b" + hex.EncodeToString([]byte("printer-uri")) + "0020" + hex.EncodeToString([]byte("ipp://192.168.1.20:631/ipp/print")) +
		"44" + "0014" + hex.EncodeToString([]byte("requested-attributes")) + "0016" + hex.EncodeToString([]byte("printer-make-and-model")) +
		"44" + "0000" + "0011" + hex.EncodeToString([]byte("printer-device-id")) +
		"44" + "0000" + "0015" + hex.EncodeToString([]byte("printer-firmware-name")) +
		"44" + "0000" + "001f" + hex.EncodeToString([]byte("printer-firmware-string-version")) +
		"03"
	if got != want {
		t.Fatalf("\n got %s\nwant %s", got, want)
	}
}

// ippPrinter is a fake printer: plain serves the plain attempt, secure the TLS one (nil: refused).
type ippPrinter struct {
	plain, secure *device
	dialed        atomic.Int32
	addrs         []string
}

func (p *ippPrinter) net(arpMAC string) UPnPNet {
	return UPnPNet{
		Prefixes: func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("192.168.10.2/24")}, nil },
		ARP:      func(netip.Addr) (string, bool) { return arpMAC, true },
		Dial: func(ctx context.Context, addr string) (net.Conn, error) {
			n := p.dialed.Add(1)
			p.addrs = append(p.addrs, addr)
			d := p.plain
			if n > 1 {
				d = p.secure
			}
			if d == nil {
				return nil, &net.OpError{Op: "dial", Err: errors.New("connection refused")}
			}
			var nd net.Dialer
			return nd.DialContext(ctx, "tcp", d.srv.Listener.Addr().String())
		},
		Timeout: 500 * time.Millisecond,
	}
}

func serveIPP(body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/ipp")
		_, _ = w.Write(body)
	}
}

func ippWorker(nw UPnPNet) *Worker {
	return &Worker{ippNet: nw, log: slog.New(slog.DiscardHandler), sleep: func(context.Context, time.Duration) error { return nil }}
}

var ippTarget = sensorlink.IPPTarget{IP: devIP, MAC: devMAC}

// One plain POST to port 631, path /ipp/print: the request bytes, the content type, no cookie, no credential, the connection closed.
func TestIPPOnlyPort631(t *testing.T) {
	t.Parallel()
	p := &ippPrinter{plain: newDevice(t, false, serveIPP(brotherDCPT720DW))}
	a := ippWorker(p.net(devMAC)).readIPP(t.Context(), ippTarget)
	if a != (sensorlink.IPPAnswer{Target: devIP, Outcome: sensorlink.IPPOK, Maker: "Brother", Model: "DCP-T720DW", Firmware: "1.23:7FC5"}) {
		t.Fatalf("%+v", a)
	}
	if p.dialed.Load() != 1 || p.addrs[0] != devIP+":631" {
		t.Fatalf("dialed %v", p.addrs)
	}
	r := p.plain.reqs[0]
	if r.Method != http.MethodPost || r.Host != devIP+":631" || r.URL.Path != "/ipp/print" || r.Header.Get("Content-Type") != "application/ipp" ||
		r.Header.Get("User-Agent") != ippUserAgent || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || !r.Close {
		t.Fatalf("request %s %s %s %v", r.Method, r.Host, r.URL.Path, r.Header)
	}
}

// HTTP 426 (or an Upgrade to TLS) is the only thing that makes a second attempt, over TLS; it says so in the answer.
func TestIPPPlainThenTLSOn426(t *testing.T) {
	t.Parallel()
	for name, h := range map[string]http.HandlerFunc{
		"426": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUpgradeRequired) },
		"upgrade header": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Upgrade", "TLS/1.2, HTTP/1.1")
			w.Header().Set("Content-Type", "application/ipp")
			w.WriteHeader(http.StatusOK)
		},
	} {
		p := &ippPrinter{plain: newDevice(t, false, h), secure: newDevice(t, true, serveIPP(epsonXP6000))}
		a := ippWorker(p.net(devMAC)).readIPP(t.Context(), ippTarget)
		if a.Outcome != sensorlink.IPPOK || !a.TLS || a.Firmware != "20.44.NU25M7" || p.dialed.Load() != 2 {
			t.Errorf("%s: %+v, %d connections", name, a, p.dialed.Load())
		}
		if sni := p.secure.sni.Load(); sni == nil || *sni != "" {
			t.Errorf("%s: server name %v", name, sni)
		}
	}
}

// Without the printer asking, no TLS attempt: one connection per read, whatever the outcome.
func TestIPPNoTLSWithoutAsk(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		h    http.HandlerFunc
		want string
	}{
		"500":          {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }, sensorlink.IPPHTTPStatus},
		"404":          {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }, sensorlink.IPPNotFound},
		"html":         {serveDoc("<html></html>"), sensorlink.IPPNotIPP},
		"ipp error":    {serveIPP(encodeIPP(1, 0x0400, 1, byte(0x01), byte(0x03))), sensorlink.IPPStatus},
		"garbage":      {serveIPP([]byte("\x02\x00\x00\x00\x00\x00\x00\x01\x04\x41")), sensorlink.IPPParse},
		"over the cap": {serveIPP(printerAnswer(slices.Repeat([]ippAttr{text("x", strings.Repeat("y", 60000))}, ippMaxBody/60000+1)...)), sensorlink.IPPTooBig},
	} {
		p := &ippPrinter{plain: newDevice(t, false, c.h), secure: newDevice(t, true, serveIPP(epsonXP6000))}
		a := ippWorker(p.net(devMAC)).readIPP(t.Context(), ippTarget)
		if a.Outcome != c.want || a.TLS || p.dialed.Load() != 1 {
			t.Errorf("%s: %+v, %d connections", name, a, p.dialed.Load())
		}
	}
}

func TestIPPRedirectNotFollowed(t *testing.T) {
	t.Parallel()
	other := newDevice(t, false, serveIPP(brotherDCPT720DW))
	p := &ippPrinter{plain: newDevice(t, false, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.srv.URL+"/ipp/print", http.StatusTemporaryRedirect)
	})}
	if a := ippWorker(p.net(devMAC)).readIPP(t.Context(), ippTarget); a.Outcome != sensorlink.IPPRedirect || other.hits.Load() != 0 {
		t.Fatalf("%+v %d", a, other.hits.Load())
	}
}

// A printer that wants a sign-in is left alone: one request, no credential, no second try.
func TestIPPAuthNeverRetried(t *testing.T) {
	t.Parallel()
	for _, code := range []int{401, 403} {
		p := &ippPrinter{plain: newDevice(t, false, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("WWW-Authenticate", `Basic realm="printer"`)
			w.WriteHeader(code)
		}), secure: newDevice(t, true, serveIPP(brotherDCPT720DW))}
		a := ippWorker(p.net(devMAC)).readIPP(t.Context(), ippTarget)
		if a.Outcome != sensorlink.IPPAuth || p.plain.hits.Load() != 1 || p.dialed.Load() != 1 || p.plain.reqs[0].Header.Get("Authorization") != "" {
			t.Errorf("%d: %+v", code, a)
		}
	}
}

func TestIPPSlowBody(t *testing.T) {
	t.Parallel()
	p := &ippPrinter{plain: newDevice(t, false, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // the server sees the connection close only once the body is read
		w.Header().Set("Content-Type", "application/ipp")
		_, _ = w.Write(brotherDCPT720DW[:20])
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})}
	if a := ippWorker(p.net(devMAC)).readIPP(t.Context(), ippTarget); a.Outcome != sensorlink.IPPTimeout {
		t.Fatalf("%+v", a)
	}
}

func TestIPPNoProxy(t *testing.T) {
	proxy := newDevice(t, false, serveIPP(brotherDCPT720DW))
	t.Setenv("HTTP_PROXY", proxy.srv.URL)
	t.Setenv("HTTPS_PROXY", proxy.srv.URL)
	p := &ippPrinter{plain: newDevice(t, false, serveIPP(epsonXP6000))}
	if a := ippWorker(p.net(devMAC)).readIPP(t.Context(), ippTarget); a.Firmware != "20.44.NU25M7" || proxy.hits.Load() != 0 {
		t.Fatalf("%+v %d", a, proxy.hits.Load())
	}
}

func TestIPPMACMoved(t *testing.T) {
	t.Parallel()
	p := &ippPrinter{plain: newDevice(t, false, serveIPP(brotherDCPT720DW))}
	if a := ippWorker(p.net("02:00:5e:99:99:99")).readIPP(t.Context(), ippTarget); a.Outcome != sensorlink.IPPMACMoved || p.plain.hits.Load() != 0 {
		t.Fatalf("%+v", a)
	}
}

func TestIPPOffLinkRefused(t *testing.T) {
	t.Parallel()
	p := &ippPrinter{plain: newDevice(t, false, serveIPP(brotherDCPT720DW))}
	w := ippWorker(p.net(devMAC))
	for _, ip := range []string{"192.168.11.50", "192.168.10.2", "192.168.10.255"} {
		if a := w.readIPP(t.Context(), sensorlink.IPPTarget{IP: ip, MAC: devMAC}); a.Outcome != sensorlink.IPPOffLink {
			t.Errorf("%s: %+v", ip, a)
		}
	}
	if p.dialed.Load() != 0 {
		t.Fatal("a connection was opened")
	}
}

// What goes back to core is the outcome and the three values, never a byte of the answer: an answer full of text gives none of it.
func TestIPPErrorsCarryNoAnswerBytes(t *testing.T) {
	t.Parallel()
	secret := "SECRET-PRINTER-TEXT"
	for _, body := range [][]byte{
		printerAnswer(text("printer-make-and-model", secret), text("", secret)),
		encodeIPP(1, 0x0400, 1, byte(0x01), text("status-message", secret), byte(0x03)),
		[]byte(secret),
	} {
		p := &ippPrinter{plain: newDevice(t, false, serveIPP(body))}
		a := ippWorker(p.net(devMAC)).readIPP(t.Context(), ippTarget)
		if strings.Contains(a.Outcome+a.Maker+a.Model+a.Firmware, secret) {
			t.Errorf("%+v", a)
		}
	}
}

// A job: one answer per target in order, a second apart; a target off the link costs no connection and the rest still go.
func TestIPPJobRunsEveryTarget(t *testing.T) {
	t.Parallel()
	p := &ippPrinter{plain: newDevice(t, false, serveIPP(brotherDCPT720DW))}
	var gaps atomic.Int32
	w := &Worker{ippNet: p.net(devMAC), log: slog.New(slog.DiscardHandler), sleep: func(context.Context, time.Duration) error { gaps.Add(1); return nil }}
	cur := &activeJob{job: sensorlink.Job{ID: "j", Kind: sensorlink.KindIPP, TimeoutS: sensorlink.MaxIPPSeconds,
		IPP: &sensorlink.IPPJob{Targets: []sensorlink.IPPTarget{{IP: "192.168.11.9", MAC: devMAC}, ippTarget}}}}
	res := w.executeIPP(t.Context(), t.Context(), cur)
	if res.Status != "done" || len(res.IPP) != 2 || res.IPP[0].Outcome != sensorlink.IPPOffLink || res.IPP[1].Firmware != "1.23:7FC5" || gaps.Load() != 1 {
		t.Fatalf("%+v", res)
	}
	cur.job.IPP.Targets[0].IP = "8.8.8.8"
	if res := w.executeIPP(t.Context(), t.Context(), cur); res.Status != "refused" {
		t.Fatalf("a public target: %+v", res)
	}
}

// FuzzParseIPPAttributes: whatever the bytes, the parser ends, keeps values in their bounds, and never panics.
func FuzzParseIPPAttributes(f *testing.F) {
	for _, b := range [][]byte{brotherDCPT720DW, epsonXP6000, xeroxB235, printerAnswer(mediaCol("media-col-database")...)} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		facts, err := ParseIPPAttributes(bytes.NewReader(b))
		if err != nil {
			if !errors.Is(err, errIPPParse) && !errors.Is(err, errIPPNotIPP) && !errors.Is(err, errIPPStatus) && !errors.Is(err, errIPPTooBig) {
				t.Fatalf("an unnamed error %v", err)
			}
			return
		}
		if len(facts.MakeAndModel) > ippMaxTextVal || len(facts.FirmwareNames) > ippMaxTLVs {
			t.Fatalf("%+v", facts)
		}
		fw, _ := pickFirmware(facts.FirmwareNames, facts.FirmwareVersions)
		if fw != "" && !sensorlink.ValidIPPFirmware(fw) {
			t.Fatalf("firmware %q", fw)
		}
	})
}

// A printer added by hand learns its card: with no entry for the address before, the connect's own ARP resolve makes one and that card
// is the one asked and the one the answer names; with an entry already there, that card. Asked again with the card it learned, a later
// different card in the ARP table sends nothing (as for any printer).
func TestIPPLearnsTheCardFromTheARPTable(t *testing.T) {
	t.Parallel()
	learn := sensorlink.IPPTarget{IP: devIP, Learn: true}
	p := &ippPrinter{plain: newDevice(t, false, serveIPP(brotherDCPT720DW))}
	nw := p.net(devMAC)
	resolved := atomic.Bool{}
	nw.ARP = func(netip.Addr) (string, bool) { return devMAC, resolved.Load() } // no entry before the connect
	dial := nw.Dial
	nw.Dial = func(ctx context.Context, addr string) (net.Conn, error) { resolved.Store(true); return dial(ctx, addr) }
	if a := ippWorker(nw).readIPP(t.Context(), learn); a.Outcome != sensorlink.IPPOK || a.MAC != devMAC || p.plain.hits.Load() != 1 {
		t.Fatalf("learned on connect: %+v", a)
	}
	p2 := &ippPrinter{plain: newDevice(t, false, serveIPP(brotherDCPT720DW))}
	if a := ippWorker(p2.net(devMAC)).readIPP(t.Context(), learn); a.Outcome != sensorlink.IPPOK || a.MAC != devMAC {
		t.Fatalf("learned from the entry: %+v", a)
	}
	// a known card: no card in the answer; the card moved: nothing sent
	p5 := &ippPrinter{plain: newDevice(t, false, serveIPP(brotherDCPT720DW))}
	if a := ippWorker(p5.net(devMAC)).readIPP(t.Context(), ippTarget); a.Outcome != sensorlink.IPPOK || a.MAC != "" {
		t.Fatalf("known card: %+v", a)
	}
	p3 := &ippPrinter{plain: newDevice(t, false, serveIPP(brotherDCPT720DW))}
	if a := ippWorker(p3.net("02:00:5e:99:99:99")).readIPP(t.Context(), ippTarget); a.Outcome != sensorlink.IPPMACMoved || p3.plain.hits.Load() != 0 {
		t.Fatalf("card moved after it was learned: %+v", a)
	}
	// no entry even after the connect: nothing of the request is sent
	p4 := &ippPrinter{plain: newDevice(t, false, serveIPP(brotherDCPT720DW))}
	nw4 := p4.net(devMAC)
	nw4.ARP = func(netip.Addr) (string, bool) { return "", false }
	if a := ippWorker(nw4).readIPP(t.Context(), learn); a.Outcome != sensorlink.IPPMACMoved || a.MAC != "" || p4.plain.hits.Load() != 0 {
		t.Fatalf("no entry: %+v", a)
	}
}
