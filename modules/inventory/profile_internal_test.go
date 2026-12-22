package inventory

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/content/devicetypes"
)

// A profile names what the box holds of the device and nothing that names the device, its address or a person.
func TestProfileText_HoldsNoNameAddressTitleOrCertificate(t *testing.T) {
	t.Parallel()
	str := func(s string) *string { return &s }
	d := AssetCore{ID: "a1", IP: "10.20.0.7", MAC: str("00:05:85:00:00:01"), Hostname: str("ceo-laptop"),
		Vendor: &Observed{Value: "Hon Hai Precision Ind.", Source: "passive"}, OS: &Observed{Value: "Linux 5.15", Source: "nmap"}}
	got := profileText(d, []ServiceRow{
		{Port: 8443, Proto: "tcp", Name: "https-alt", Detail: str("certificate: commonName=ceo-laptop.corp.example")},
		{Port: 22, Proto: "tcp", Name: "ssh", Product: str("OpenSSH"), Version: str("10.2p1")},
		{Port: 22, Proto: "tcp", Name: "ssh", Product: str("OpenSSH")},
	})
	if want := "card maker: Hon Hai Precision Ind.; system: Linux 5.15; open ports: 22/tcp ssh OpenSSH, 8443/tcp https-alt"; got != want {
		t.Errorf("profile %q\nwant    %q", got, want)
	}
	if got := profileText(AssetCore{ID: "a2", IP: "10.20.0.8", Hostname: str("ceo-phone")}, nil); got != "" {
		t.Errorf("profile %q of a device the box knows nothing of", got)
	}
	var many []ServiceRow
	for p := 1; p < 60; p++ {
		many = append(many, ServiceRow{Port: 60000 + p, Proto: "tcp", Name: "a-rather-long-service-name"})
	}
	if got := profileText(d, many); len(got) > profileMax || !strings.HasPrefix(got, "card maker: Hon Hai") {
		t.Errorf("%d bytes: %q", len(got), got)
	}
}

// profileEnv is readerEnv with the box's own gate table and three devices with the same card maker's profile.
func profileEnv(t *testing.T) (*applierEnv, *fakeReader, Settings) {
	e, f := readerEnv(t)
	e.svc.gates = appliedGates
	confirmed := "2026-12-01T00:00:00.000Z"
	st := Settings{LANRanges: []string{"10.20.0.0/24"}, FragileKinds: slices.Clone(defaultFragileKinds), ScopeConfirmedAt: &confirmed}
	st.Active.Enabled, st.Active.Rate = true, 40
	return e, f, st
}

// policy is ScanPolicy of the device with the settings st, its gentle scan done.
func (e *applierEnv) policy(id string, st Settings) ScanDecision {
	e.t.Helper()
	f, _, err := e.svc.scanFactsIn(e.t.Context(), e.db.Reader(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	f.addr, f.firstScan = netip.MustParseAddr("10.20.0.7"), true
	return decideScan(f, st, nil)
}

const dellProfile = "card maker: Dell Inc."

// The type read from a profile applies only when nothing else the device may be is a device a scan can break, and only such a type lets
// the box read the versions of its services: never more than that.
func TestProfileType_OpensTheVersionsScanOnlyWhenNothingFragileFits(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name     string
		r        TextReading
		applied  bool
		versions bool
	}{
		{"a server", TextReading{Type: "server", CouldBe: []string{"pc", "hypervisor"}, Confidence: "medium"}, true, true},
		{"a server or a small computer", TextReading{Type: "server", CouldBe: []string{"single_board_computer"}, Confidence: "medium"}, true, true},
		{"a server or a printer", TextReading{Type: "server", CouldBe: []string{"pc", "label_printer"}, Confidence: "high"}, false, false},
		{"a server or a PLC", TextReading{Type: "server", CouldBe: []string{"plc"}, Confidence: "high"}, false, false},
		{"unsure", TextReading{Type: "server", Confidence: "low"}, false, false},
		{"a camera", TextReading{Type: "camera", CouldBe: []string{"nvr"}, Confidence: "high"}, true, false},
		{"a small computer", TextReading{Type: "single_board_computer", Confidence: "high"}, true, false},
		{"nothing", TextReading{CannotTell: true, Confidence: "low"}, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, f, st := profileEnv(t)
			e.device("a1", "", "passive", "Dell Inc.")
			f.answers[dellProfile] = c.r
			e.pass()
			if got := e.applied("a1", SourceAI); slices.Contains(got, "kind="+c.r.Type) != c.applied {
				t.Fatalf("applied %v, want the type: %v (asked %q)", got, c.applied, f.texts())
			}
			d := e.policy("a1", st)
			if d.Allowed || d.Reason != ReasonUnclassifiedPassiveOnly || d.VersionsOnly != c.versions {
				t.Fatalf("policy %+v, want refused with versions only %v", d, c.versions)
			}
			if c.versions && d.Rate != 10 {
				t.Errorf("rate %d, want a quarter of 40", d.Rate)
			}
			if v := decideVuln(scanFacts{addr: netip.MustParseAddr("10.20.0.7"), kind: "unknown", origin: "discovered", regular: "follow", likely: "server"}, st, nil, false, false); v.Allowed {
				t.Error("a likely type let the vulnerability check run by itself")
			}
		})
	}
}

func TestProfileType_AFragileFlagNeverAndAPersonsWordHold(t *testing.T) {
	t.Parallel()
	e, f, st := profileEnv(t)
	for _, id := range []string{"a1", "a2", "a3", "a4"} {
		e.device(id, "", "passive", "Dell Inc.")
	}
	f.answers[dellProfile] = TextReading{Type: "server", Confidence: "high"}
	e.pass()
	if n := len(f.texts()); n != 1 {
		t.Fatalf("%d texts asked for four devices with one profile", n)
	}
	e.exec(`UPDATE inv_asset SET fragile = 1 WHERE id = 'a2'`)
	e.exec(`UPDATE inv_asset SET regular_scan = 'never' WHERE id = 'a3'`)
	if err := e.svc.RejectApplied(t.Context(), "op@example.test", "a4", "kind", "server", SourceAI); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{"a1": true, "a2": false, "a3": false, "a4": false} {
		if d := e.policy(id, st); d.VersionsOnly != want || d.Allowed {
			t.Errorf("%s: %+v, want versions only %v", id, d, want)
		}
	}
	// a kind the admin added to the fragile ones holds too
	st.FragileKinds = append(st.FragileKinds, "server")
	if d := e.policy("a1", st); d.VersionsOnly {
		t.Errorf("a likely type of a fragile kind of this box: %+v", d)
	}
	// a pass with nothing new asks nothing; a device whose type a source states loses the read one
	e.pass()
	if n := len(f.texts()); n != 1 {
		t.Errorf("%d texts asked: the kept reading answers", n)
	}
	e.exec(`UPDATE inv_asset SET kind = 'camera' WHERE id = 'a1'`)
	e.pass()
	if got := e.applied("a1", SourceAI); len(got) != 0 {
		t.Errorf("applied %v next to a stated type", got)
	}
}

// The box's own rules are a second opinion: a camera port makes "server" fall, whatever the reading says.
func TestProfileType_TheRulesGuessIsAWarningToo(t *testing.T) {
	t.Parallel()
	var st Settings
	k := KeptReading{Type: "server", Confidence: "high"}
	camera, ok := devicetypes.Identify(devicetypes.Facts{Services: []devicetypes.Service{{Port: 554, Proto: "tcp", Name: "rtsp"}}})
	if !ok {
		t.Fatal("no guess for an RTSP port")
	}
	if v, ok := profileValue(k, saysText{kind: saysProfile, hash: "h", careful: st.carefulTypes(&camera)}); ok {
		t.Errorf("applied %+v against the rules' camera", v)
	}
	if _, ok := profileValue(k, saysText{kind: saysProfile, hash: "h", careful: st.carefulTypes(nil)}); !ok {
		t.Error("a server the rules say nothing of")
	}
}
