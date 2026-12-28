package logs

import (
	"encoding/json"
	"fmt"
	"html"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/knt048/vedette/modules/logs/signature"
)

// wire is what the listener and Ingest do with a line a device sends: cut at the listener's limit, then sanitized and read.
func wire(s *Service, kind, raw string) (signature.Result, Line) {
	var l Line
	l.Text, l.full, l.beyond = sanitizeBoth(raw[:min(len(raw), maxIngestLineBytes)])
	return s.readLine(kind, l), l
}

const forgedFrom = "10.0.20.5"

// longNames are the values a client can write: a plain run, and ones that start with what looks like a later part of the event.
var longNames = map[string]string{
	"plain":  "",
	"addr":   "x Source Network Address: " + forgedFrom + " Source Port: 1 ",
	"spaced": "x  Source Network Address: " + forgedFrom + "  Source Port: 1  ",
	"client": "x  Client Address:  " + forgedFrom + "  Client Port:  1  ",
	"code":   "x Error Code: 0x0 ",
	"type":   "x  Logon Type:  2  ",
}

var longSizes = []int{1100, 1900, 5000, 9000}

const (
	winHead   = `<14>Dec 25 08:00:00 srv01 Microsoft-Windows-Security-Auditing[972]: `
	synthRest = `  Network Information:  Workstation Name: srv01  Source Network Address: 172.19.0.1  Source Port:  58720  Detailed Authentication Information:  Key Length:  0`
)

// windowsSamples are the lines of each layout: what a real Windows sent, the same as other agents write it, and the events it did not send.
func windowsSamples(t *testing.T) map[string][]string {
	t.Helper()
	read := func(name string) []string {
		raw, err := fs.ReadFile(os.DirFS("signature/testdata"), "windows-"+name+".txt")
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	}
	out := map[string][]string{"json": read("json"), "text": read("text"), "snare": read("snare")}
	for _, line := range out["text"] {
		out["tabs"] = append(out["tabs"], strings.ReplaceAll(line, "  ", "\t"))
		head, body, _ := strings.Cut(line, "]: ")
		number := ""
		for sentence, n := range map[string]string{"An account was successfully logged on": "4624: AUDIT_SUCCESS ", "An account failed to log on": "4625: AUDIT_FAILURE "} {
			if strings.HasPrefix(body, sentence) {
				number = n
			}
		}
		out["one space"] = append(out["one space"], head[:strings.LastIndexByte(head, '[')]+": "+number+strings.Join(strings.Fields(body), " "))
	}
	for _, line := range out["json"] {
		_, body, _ := strings.Cut(line, "]: ")
		var m map[string]any
		if json.Unmarshal([]byte(body), &m) != nil {
			continue
		}
		text := func(k string) string {
			if n, ok := m[k].(float64); ok {
				return strconv.Itoa(int(n))
			}
			return fmt.Sprint(m[k])
		}
		var sd, xml strings.Builder
		for _, k := range slices.Sorted(maps.Keys(m)) {
			if k == "Message" {
				continue
			}
			fmt.Fprintf(&sd, ` %s="%s"`, k, strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`).Replace(text(k)))
			if k != "EventID" && k != "Channel" && k != "SourceName" {
				fmt.Fprintf(&xml, `<Data Name='%s'>%s</Data>`, k, html.EscapeString(text(k)))
			}
		}
		out["structured"] = append(out["structured"], `<14>1 2026-12-25T08:00:00.000000+07:00 srv01 Microsoft-Windows-Security-Auditing 972 - [NXLOG@14506`+sd.String()+`] `+strings.ReplaceAll(text("Message"), "\n", " "))
		out["xml"] = append(out["xml"], `<14>Dec 25 08:00:00 srv01 windows: <Event><System><Provider Name='`+text("SourceName")+`'/><EventID>`+text("EventID")+
			`</EventID><Channel>`+text("Channel")+`</Channel></System><EventData>`+xml.String()+`</EventData></Event>`)
	}
	// 4740, 4756 and 4771, which the recorded files do not have
	for id, members := range map[string]string{
		"4740": `"TargetUserName":"eve.sample","TargetDomainName":"srv01"`,
		"4756": `"SubjectUserName":"itadmin","SubjectDomainName":"srv01","MemberSid":"S-1-5-21-1-2-3-1003","TargetUserName":"Admins","TargetDomainName":"srv01"`,
		"4771": `"TargetUserName":"eve.sample","ServiceName":"krbtgt/x","Status":"0x18","IpAddress":"172.19.0.1","IpPort":"58720"`,
	} {
		out["json"] = append(out["json"], winHead+`{"EventID":`+id+`,"Channel":"Security",`+members+`}`)
	}
	out["text"] = append(out["text"],
		winHead+`A user account was locked out.  Subject:  Account Name:  -  Account Domain:  srv01  Account That Was Locked Out:  Account Name:  eve.sample`,
		winHead+`Kerberos pre-authentication failed.  Account Information:  Security ID:  S-1-0-0  Account Name:  eve.sample  Service Information:  Service Name:  krbtgt/x  Network Information:  Client Address:  172.19.0.1  Client Port:  58720`,
		winHead+`An account was successfully logged on.  Logon Type:  3  New Logon:  Account Name:  eve.sample  Account Domain:  srv01`+synthRest)
	return out
}

// the places of a line where the client writes a name: before and behind it, in each layout
var nameFields = map[string][][2]string{
	"workstation": {{`"WorkstationName":"`, `",`}, {`"Workstation":"`, `",`}, {`WorkstationName="`, `"`}, {`Workstation="`, `"`},
		{`<Data Name='WorkstationName'>`, `<`}, {`<Data Name='Workstation'>`, `<`}, {"Workstation Name: ", "  "}, {"Workstation Name: ", "\t"},
		{"Workstation Name: ", " Source Network"}, {"Source Workstation: ", "  "}, {"Source Workstation: ", "\t"}, {"Source Workstation: ", " Error Code"}},
	"account": {{`"TargetUserName":"`, `",`}, {`TargetUserName="`, `"`}, {`<Data Name='TargetUserName'>`, `<`}, {"Account Name:  ", "  "},
		{"Account Name:  ", "\t"}, {"Account Name: ", " Account Domain"}, {"Logon Account: ", "  "}, {"Logon Account: ", "\t"}, {"Logon Account: ", " Source Workstation"}},
	"domain": {{`"TargetDomainName":"`, `",`}, {`TargetDomainName="`, `"`}, {`<Data Name='TargetDomainName'>`, `<`}, {"Account Domain:  ", "  "},
		{"Account Domain:  ", "\t"}, {"Account Domain: ", " "}},
}

// withName puts name where the client's value stands: the last such place of the line, which is the client's and not the subject's.
func withName(line string, places [][2]string, name string) (string, bool) {
	for _, p := range places {
		i := strings.LastIndex(line, p[0])
		if i < 0 {
			continue
		}
		from := i + len(p[0])
		// a recorded name with an escaped quote in it ends nowhere this can find
		if j := strings.Index(line[from:], p[1]); j >= 0 && !strings.HasSuffix(line[from:from+j], `\`) {
			return line[:from] + name + line[from+j:], true
		}
	}
	return line, false
}

// A client chooses how long its names are. Whatever it writes there, a sign-in stays a sign-in with its outcome and the address the
// device saw; only a line that is longer than the box reads may lose the address, and then says so.
func TestALongNameCannotRemoveOrMoveAWindowsSignIn(t *testing.T) {
	t.Parallel()
	s := newEnv(t).svc
	tried := map[string]int{}
	failed := 0
	fail := func(format string, args ...any) {
		if failed++; failed <= 30 {
			t.Errorf(format, args...)
		}
	}
	for layout, samples := range windowsSamples(t) {
		for n, sample := range samples {
			base, _ := wire(s, "windows", sample)
			want := base.Event
			if want.Type == "" {
				continue
			}
			for field, places := range nameFields {
				for forged, start := range longNames {
					for _, size := range longSizes {
						line, ok := withName(sample, places, start+strings.Repeat("A", size-len(start)))
						if !ok {
							continue
						}
						tried[layout+"/"+field]++
						r, l := wire(s, "windows", line)
						got := r.Event
						name := fmt.Sprintf("%s line %d (%s), %s of %d bytes, %s", layout, n+1, want.Type, field, size, forged)
						if len(l.Text) > MaxLineBytes {
							fail("%s: stored %d bytes", name, len(l.Text))
						}
						if got.From.IsValid() && got.From != want.From {
							fail("%s: from %s, want %s", name, got.From, want.From)
						}
						whole := len(line) < maxIngestLineBytes
						if !whole && want.Type != signature.EventSignin {
							continue // what stands behind the limit is not known
						}
						if got.Type != want.Type || got.OK != want.OK {
							fail("%s: got %+v, want %+v", name, got, want)
							continue
						}
						if !whole && got.Unsure&signature.UnsureCut == 0 {
							fail("%s: not said to be cut: %+v", name, got)
						}
						if got.From != want.From && (whole || got.Unsure&signature.UnsureCut == 0) {
							fail("%s: from %v unsure %d, want %v", name, got.From, got.Unsure, want.From)
						}
					}
				}
			}
		}
	}
	for _, layout := range []string{"json", "xml", "structured", "snare", "tabs", "one space", "text"} {
		for field := range nameFields {
			if tried[layout+"/"+field] == 0 {
				t.Errorf("%s: no %s was tried", layout, field)
			}
		}
	}
	if failed > 30 {
		t.Errorf("%d failures", failed)
	}
}

// The text of a real sign-in is longer than a stored line: it keeps its address, and what is stored and counted is the cut line.
func TestAnHonestLongSignInKeepsItsAddress(t *testing.T) {
	t.Parallel()
	s := newEnv(t).svc
	for _, layout := range []string{"text", "snare"} {
		found := 0
		for _, line := range windowsSamples(t)[layout] {
			r, l := wire(s, "windows", line)
			if len(line) <= MaxLineBytes || r.Event.Type != signature.EventSignin || !r.Event.OK {
				continue
			}
			found++
			stored := strings.TrimRight(strings.ReplaceAll(line, "\r", " "), " ")[:MaxLineBytes-len(signature.CutMark)] + signature.CutMark
			if r.Event.From != netip.MustParseAddr("172.19.0.1") || r.Event.Unsure != 0 {
				t.Errorf("%s: %+v", layout, r.Event)
			}
			if l.Text != stored || r.Signature != s.sigs.Of("windows", stored).Signature {
				t.Errorf("%s: stored %d bytes, signature %q", layout, len(l.Text), r.Signature)
			}
		}
		if found == 0 {
			t.Errorf("%s: no long accepted sign-in", layout)
		}
	}
}

func TestALongNameOfAnotherKindIsReadToItsEnd(t *testing.T) {
	t.Parallel()
	s := newEnv(t).svc
	name := strings.Repeat("A", 2500)
	for kind, line := range map[string]string{
		"fortigate": `<189>date=2026-12-25 time=08:00:00 logid="0101039426" type="event" subtype="vpn" action="ssl-login-fail" user="` + name + `" remip=45.9.1.1 msg="SSL user failed to logged in"`,
		"sophos":    `<30>device_name="SFW" log_type="Event" log_component="SSL VPN Authentication" log_subtype="Authentication" status="Failed" user_name="` + name + `" src_ip="45.9.1.1" message="User failed to login to SSL VPN because of wrong credentials"`,
	} {
		r, l := wire(s, kind, line)
		e := r.Event
		if e.Type != signature.EventSignin || e.OK || e.From != netip.MustParseAddr("45.9.1.1") || e.Account != name[:64] {
			t.Errorf("%s: %+v", kind, e)
		}
		if !strings.HasSuffix(l.Text, signature.CutMark) || r.Signature != s.sigs.Of(kind, l.Text).Signature {
			t.Errorf("%s: %q", kind, r.Signature)
		}
	}
	// A sentence as long as the lines that devices cut themselves may have lost its end already: OpenSSH writes 100 bytes of a name.
	if r, _ := wire(s, "linux-rsyslog", `<38>Dec 25 08:00:00 web01 sshd[4410]: Failed password for invalid user `+name+` from 45.9.1.1 port 22 ssh2`); r.Event.Type != "" || r.Read {
		t.Errorf("a long sentence: %+v", r.Event)
	}
	// past the limit the line may have lost the device's own words behind the name: no sign-in is read from it, whatever it still says
	line := `<189>date=2026-12-25 type="event" subtype="vpn" action="ssl-login-fail" user="bob" msg="`
	line += strings.Repeat("A", maxIngestLineBytes-len(line)-len(`" remip=45.9.1.2`)) + `" remip=45.9.1.25`
	if r, _ := wire(s, "fortigate", line); r.Event.Type != "" || r.Read {
		t.Errorf("cut in an address: %+v", r.Event)
	}
}

// A name that is long enough pushes the address and the outcome of the device out of the line, after it wrote others in their place.
func TestALongNameCannotReplaceWhatTheDeviceWroteBehindIt(t *testing.T) {
	t.Parallel()
	s := newEnv(t).svc
	pad := strings.Repeat("A ", 5000)
	fields := `x" src_ip=8.8.8.8 src=8.8.8.8 srcip=8.8.8.8 remip=8.8.8.8 status="Successful" action="login" msg="User login successful" z="` + pad
	for _, c := range []struct{ kind, before, name, after string }{
		{"sophos", `<30>device_name="SFW" log_type="Event" log_component="SSL VPN Authentication" log_subtype="Authentication" status="Failed" user_name="`, fields, `" src_ip=45.9.1.1 message="User failed to login to SSL VPN because of wrong credentials"`},
		{"sonicwall", `<129>id=firewall sn=2CB8ED4A19F0 time="2026-12-07 09:05:12 UTC" fw=203.0.113.18 pri=1 c=32 m=30 msg="Administrator login denied due to bad credentials" n=7 usr="`, fields, `" src=45.9.1.1:64889:X1 dst=203.0.113.18:443:X1`},
		{"sonicwall", `<134>id=sslvpn sn=18B1694D3878 time="2026-12-07 09:05:12" fw=203.0.113.20 pri=5 m=1 c=1 src=45.9.1.1 dst="vpn.office.example" user="`, fields, `" msg="User login failed - invalid username" agent="x"`},
		{"fortigate", `<189>date=2026-12-10 time=01:01:20 logid="0100032002" type="event" subtype="system" logdesc="Admin login failed" user="`, fields, `" ui="https(45.9.1.1)" srcip=45.9.1.1 action="login" status="failed"`},
		{"netscaler", `<134> 06/04/2023:06:29:05 GMT ns 0-PPE-0 : default AAA LOGIN_FAILED 1141305300 0 : User `, `x - Client_ip 8.8.8.8 - Failure_reason "` + pad, ` - Client_ip 45.9.1.1 - Failure_reason "bad password" - Browser "curl"`},
		{"juniper-srx", `<37>1 2026-12-10T03:50:42.589Z srx-a sshd - SSHD_LOGIN_FAILED [junos@2636.1.1.1.2.129 username="`, `x" source-address="8.8.8.8" z="` + pad, `" source-address="45.9.1.1"] Login failed for user 'x' from host '45.9.1.1'`},
		{"checkpoint", `<134>1 2026-12-16T11:20:00Z cp-gw CheckPoint 18233 - [action:"Failed Log In"; product:"SmartConsole"; operation:"Log In"; audit_status:"Failure"; administrator:"`, `x"; client_ip:"8.8.8.8"; z:"` + pad, `"; client_ip:"45.9.1.1"; ]`},
		{"syslog-generic", `<14>Dec 25 08:00:00 gw app: User `, `x logged in from 8.8.8.8 ` + pad, ` from 45.9.1.1: login failed`},
	} {
		if r, _ := wire(s, c.kind, c.before+c.name+c.after); r.Event.OK || r.Event.From.IsValid() {
			t.Errorf("%s: %+v", c.kind, r.Event)
		}
		// The same line with an honest name is read, else it would show nothing.
		if r, _ := wire(s, c.kind, c.before+"anna"+c.after); r.Event.Type != signature.EventSignin || r.Event.OK || r.Event.From != netip.MustParseAddr("45.9.1.1") {
			t.Errorf("%s, honest: %+v", c.kind, r.Event)
		}
	}
}

// Two lines that differ only behind what is stored are two events.
func TestLinesThatDifferBehindTheCutAreReadEach(t *testing.T) {
	t.Parallel()
	s := newEnv(t).svc
	batch := make([]Line, 2)
	for i := range batch {
		batch[i].SourceID = "ls-1"
		batch[i].Text, batch[i].full, batch[i].beyond = sanitizeBoth(`<189>date=2026-12-25 time=08:00:00 logid="0101039426" type="event" subtype="vpn" action="ssl-login-fail" user="` +
			strings.Repeat("A", 2500) + `" remip=45.9.1.` + strconv.Itoa(i+1))
	}
	b := s.tally(map[string]string{"ls-1": "fortigate"}, nil, nil, batch, func(netip.Addr) bool { return false })
	if batch[0].Text != batch[1].Text || len(b.events) != 2 || b.events[0].ev.From == b.events[1].ev.From {
		t.Fatalf("%d events", len(b.events))
	}
}

// The words of the mark at the end of a line that was not cut are what its sender wrote: they take nothing away.
func TestTheWordsOfTheMarkDoNotCutALine(t *testing.T) {
	t.Parallel()
	s := newEnv(t).svc
	for kind, line := range map[string]string{
		"syslog-generic": `<38>Dec 25 08:00:00 box app: login failed from 45.9.1.1 user bob`,
		"windows":        winHead + `An account failed to log on.  Logon Type:  3  Account For Which Logon Failed:  Account Name:  bob  Network Information:  Workstation Name:  x  Source Network Address:  45.9.1.1  Source Port:  1  `,
	} {
		pads := []string{""}
		if kind == "windows" { // a sentence of another kind that long may have been cut by its device
			pads = append(pads, strings.Repeat("A", 2500))
		}
		for _, pad := range pads {
			r, l := wire(s, kind, line+pad+signature.CutMark)
			if r.Event.Type != signature.EventSignin || r.Event.OK || r.Event.From != netip.MustParseAddr("45.9.1.1") || r.Event.Unsure&signature.UnsureCut != 0 || l.beyond {
				t.Errorf("%s, %d more: %+v", kind, len(pad), r.Event)
			}
		}
	}
}

// What a line at the limit costs, whatever it repeats.
func BenchmarkReadALineAtTheLimit(b *testing.B) {
	s := benchService(b)
	for name, unit := range map[string]string{"plain": "A", "labels": "Source Network Address: 1 ", "words": "login failed user x ", "pairs": "a=b ", "one address": "login ok "} {
		for _, kind := range []string{"windows", "fortigate", "syslog-generic"} {
			head := winHead + "An account failed to log on.  Logon Type:  3  Workstation Name: "
			if name == "one address" {
				head += "45.9.1.1 "
			}
			line := head + strings.Repeat(unit, maxIngestLineBytes/len(unit))
			var l Line
			l.Text, l.full, l.beyond = sanitizeBoth(line[:maxIngestLineBytes-1])
			b.Run(kind+"/"+name, func(b *testing.B) {
				for b.Loop() {
					s.readLine(kind, l)
				}
			})
		}
	}
}

func benchService(b *testing.B) *Service {
	b.Helper()
	sigs, err := signature.Load(profileFiles, "data/profiles")
	if err != nil {
		b.Fatal(err)
	}
	if err := sigs.LoadEvents(eventFiles, "data/events"); err != nil {
		b.Fatal(err)
	}
	return &Service{sigs: sigs, read: sigs.Of}
}
