package inventory

import (
	"database/sql"
	"slices"
	"strconv"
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

// profileEnv is readerEnv with the box's own gate table, scanning on inside 10.20.0.0/24 at 40 packets a second.
func profileEnv(t *testing.T) (*applierEnv, *fakeReader) {
	e, f := readerEnv(t)
	e.svc.gates = appliedGates
	for k, v := range map[string]string{"lan_ranges": `["10.20.0.0/24"]`, "scope": `{"confirmed_at":"2026-12-01T00:00:00.000Z","confirmed_by":"op@example.test"}`,
		"active": `{"enabled":true,"days":[1],"from":"22:00","to":"05:00","rate":40,"exclusions":[]}`} {
		e.exec(`INSERT INTO inv_setting (key, value, updated_at, updated_by) VALUES (?1, ?2, ?3, 'system') ON CONFLICT (key) DO UPDATE SET value = excluded.value`, k, v, e.ts())
	}
	return e, f
}

// scanned gives the device an address in the scan networks and its gentle scan done.
func (e *applierEnv) scanned(id, ip string) {
	e.t.Helper()
	e.exec(`UPDATE inv_asset SET ip = ?, first_scan_at = ? WHERE id = ?`, ip, e.ts(), id)
}

func (e *applierEnv) policy(id string) ScanDecision {
	e.t.Helper()
	d, err := e.svc.ScanPolicy(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return d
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
			e, f := profileEnv(t)
			e.device("a1", "", "passive", "Dell Inc.")
			e.scanned("a1", "10.20.0.7")
			f.answers[dellProfile] = c.r
			e.pass()
			if got := e.applied("a1", SourceAI); slices.Contains(got, "kind="+c.r.Type) != c.applied {
				t.Fatalf("applied %v, want the type: %v (asked %q)", got, c.applied, f.texts())
			}
			d := e.policy("a1")
			if d.Allowed || d.Reason != ReasonUnclassifiedPassiveOnly || d.VersionsOnly != c.versions {
				t.Fatalf("policy %+v, want refused with versions only %v", d, c.versions)
			}
			if c.versions && d.Rate != 10 {
				t.Errorf("rate %d, want a quarter of 40", d.Rate)
			}
			if v, err := e.svc.VulnScanPolicy(t.Context(), "a1", false, false); err != nil || v.Allowed {
				t.Errorf("a likely type let the vulnerability check run by itself: %+v, %v", v, err)
			}
		})
	}
}

func TestProfileType_AFragileFlagNeverAndAPersonsWordHold(t *testing.T) {
	t.Parallel()
	e, f := profileEnv(t)
	for i, id := range []string{"a1", "a2", "a3", "a4"} {
		e.device(id, "", "passive", "Dell Inc.")
		e.scanned(id, "10.20.0."+strconv.Itoa(10+i))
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
		if d := e.policy(id); d.VersionsOnly != want || d.Allowed {
			t.Errorf("%s: %+v, want versions only %v", id, d, want)
		}
	}
	// a kind the admin added to the fragile ones holds too
	e.exec(`INSERT INTO inv_setting (key, value, updated_at, updated_by) VALUES ('fragile_kinds', '["printer","server"]', ?, 'system') ON CONFLICT (key) DO UPDATE SET value = excluded.value`, e.ts())
	if d := e.policy("a1"); d.VersionsOnly {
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

// The scan rests on what the box holds when it asks, not on a type read before: a port that names a camera, a profile that changed, the
// source or the AI off, or another source's careful type each hold the device passive again before the next pass.
func TestVersionsMayBeRead_OnlyOnWhatTheBoxHoldsNow(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		change func(e *applierEnv, f *fakeReader)
		want   bool
	}{
		{"nothing changed", func(*applierEnv, *fakeReader) {}, true},
		{"a new profile", func(e *applierEnv, _ *fakeReader) { e.observe("a1", "os", "nmap", "Linux 5.15") }, false},
		{"the source off", func(e *applierEnv, _ *fakeReader) {
			if err := e.svc.SetSourceOn(e.t.Context(), "op@example.test", SourceAI, false); err != nil {
				e.t.Fatal(err)
			}
		}, false},
		{"the reading off", func(_ *applierEnv, f *fakeReader) { f.hold = false }, false},
		{"another source says an access point", func(e *applierEnv, _ *fakeReader) { e.appliedKind("a1", "recog", "ap") }, false},
		{"another source says a router", func(e *applierEnv, _ *fakeReader) { e.appliedKind("a1", "recog", "router") }, true},
		{"the AI says an access point, another source a router", func(e *applierEnv, _ *fakeReader) {
			e.appliedKind("a1", "ai", "ap")
			e.appliedKind("a1", "recog", "router")
		}, false},
		{"the AI only warned of an access point, another source says a router", func(e *applierEnv, f *fakeReader) {
			for h, k := range f.kept {
				k.CouldBe = []string{"ap"}
				f.kept[h] = k
			}
			e.exec(`DELETE FROM inv_identity_applied`)
			e.appliedKind("a1", "recog", "router")
		}, false},
		{"the AI is unsure of a camera, another source says a router", func(e *applierEnv, f *fakeReader) {
			for h, k := range f.kept {
				k.Type, k.Confidence = "camera", "low"
				f.kept[h] = k
			}
			e.exec(`DELETE FROM inv_identity_applied`)
			e.appliedKind("a1", "recog", "router")
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, f := profileEnv(t)
			e.device("a1", "", "passive", "Dell Inc.")
			e.scanned("a1", "10.20.0.7")
			f.answers[dellProfile] = TextReading{Type: "server", Confidence: "high"}
			e.pass()
			if !e.policy("a1").VersionsOnly {
				t.Fatal("the type opens nothing before the change")
			}
			c.change(e, f)
			if d := e.policy("a1"); d.VersionsOnly != c.want || d.Allowed {
				t.Errorf("%+v, want versions only %v", d, c.want)
			}
		})
	}
}

// appliedKind makes src's applied type of the device kind.
func (e *applierEnv) appliedKind(id, src, kind string) {
	e.t.Helper()
	e.exec(`INSERT INTO inv_identity_applied (asset_id, field, source, value, value_key, evidence, product, version, certainty, heard_at, applied_at)
		VALUES (?1, 'kind', ?2, ?3, ?3, 'x:y', '', '', 0.9, ?4, ?4) ON CONFLICT (asset_id, field, source) DO UPDATE SET value = excluded.value, value_key = excluded.value_key`, id, src, kind, e.ts())
}

// A type applied or withdrawn announces the device, so a scan that rests on it is held to the policy again; nothing is matched for it.
func TestAppliedTypeAnnouncesTheDevice(t *testing.T) {
	t.Parallel()
	e, _ := profileEnv(t)
	e.device("a1", "", "passive", "Dell Inc.")
	v := []AppliedValue{{Field: "kind", Value: "server", Evidence: profileEvidence + "h", Certainty: 0.9, HeardAt: e.ts()}}
	for i, vals := range [][]AppliedValue{v, v, nil} {
		o := &outbox{}
		if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
			_, err := e.svc.SetApplied(t.Context(), tx, o, "a1", SourceAI, vals)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		want := i != 1 // the same type again is no news
		if got := len(o.events) == 1; got != want {
			t.Errorf("write %d: %d events, want one: %v", i, len(o.events), want)
		}
	}
}

// A field withdrawn from every device, by people's answers or by the source switched off, announces each device that lost its type.
func TestWithdrawnTypeAnnouncesEveryDevice(t *testing.T) {
	t.Parallel()
	e, _ := profileEnv(t)
	for _, id := range []string{"a1", "a2"} {
		e.device(id, "", "passive", "Dell Inc.")
		e.appliedKind(id, "ai", "server")
	}
	o := &outbox{}
	if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := e.svc.withdrawField(t.Context(), tx, o, SourceAI, "kind")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(o.events) != 2 {
		t.Errorf("%d events for two devices that lost their type", len(o.events))
	}
}
