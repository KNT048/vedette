package signature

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
	"unicode/utf8"
)

// keptLine cuts a line as the store does before the rules see it (logs.MaxLineBytes).
func keptLine(s string) string {
	for len(s) > 2048 || !utf8.ValidString(s[:min(len(s), 2048)]) {
		s = s[:min(len(s), 2048)-1]
	}
	return s
}

// anyAccount marks an expected event whose account is a hostile or foreign name: only that the rest holds is checked.
const anyAccount = "*"

func hostEvent(e Event, account, from string) Event {
	e.Account = account
	if from != "" {
		e.From = netip.MustParseAddr(from)
	}
	return e
}

// wantWindows is what each line of testdata/windows-*.txt says happened; the lines are those a real Windows sent through NXLog
// Community Edition, in the order of the file. from is the address of the computer that signed in.
func wantWindows(layout, from string) []Event {
	const (
		admin  = "itadmin"
		victim = "eve.sample"
		sid    = "S-1-5-21-1111111111-2222222222-3333333333-1003"
	)
	rights := func(action, object, group string, isAdmin bool) Event {
		return Event{Type: EventAccountRights, Account: admin, Action: action, Object: object, Group: group, Admin: isAdmin}
	}
	refused := func(account, addr string) Event {
		return hostEvent(Event{Type: EventSignin, Class: ClassServer}, account, addr)
	}
	group := []Event{
		rights(ActionChanged, sid, "None", false),
		{Type: EventAccountAdded, Account: admin, Object: victim},
		{Type: EventSettings, Account: admin, Object: victim},
		rights(ActionReset, victim, "", false),
		rights(ActionChanged, sid, "Users", false),
		rights(ActionGranted, sid, "Administrators", true),
		refused(victim, ""), // 4776 says no address
		refused(victim, from),
		hostEvent(Event{Type: EventSignin, OK: true, Class: ClassServer}, victim, from),
		refused("EventID=4624", from),
	}
	odd := []Event{refused(anyAccount, from), refused(anyAccount, from), refused(anyAccount, from)}
	task := Event{Type: EventScriptAdded, Account: admin, Object: `\sample-task`}
	service := Event{Type: EventServiceAdded, Account: admin, Object: "sample-svc"}
	policy := Event{Type: EventLoggingOff, Action: ActionOff, Account: admin}
	gone := rights(ActionRemoved, victim, "", false)
	cleared := Event{Type: EventLoggingOff, Action: ActionCleared, Account: admin}
	shadows := Event{Type: EventBackupDeleted, Account: admin, Weight: 3, Object: anyAccount}
	switch layout {
	case "json": // the block that ships; its last lines are a service account signing in, and the two cleared logs
		return append(append(group, odd...), Event{}, task, service, service, policy, gone, shadows, Event{}, cleared, cleared)
	case "text":
		anon := cleared
		anon.Account = "" // 104 as text names nobody
		return append(append(group, odd...), task, service, policy, gone, anon, cleared)
	default: // snare
		return append(append(group, odd...), task, service, policy, gone, service, cleared, cleared)
	}
}

func TestEveryLineOfARealWindowsIsReadInEveryLayout(t *testing.T) {
	set := shippedEvents(t)
	for layout, from := range map[string]string{"json": "172.29.48.1", "text": "172.19.0.1", "snare": "172.19.0.1"} {
		raw, err := fs.ReadFile(os.DirFS("testdata"), "windows-"+layout+".txt")
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
		want := wantWindows(layout, from)
		if len(lines) != len(want) {
			t.Fatalf("%s: %d lines, %d expectations", layout, len(lines), len(want))
		}
		for i, line := range lines {
			got, w := set.Of("windows", keptLine(line)).Event, want[i]
			if w.Account == anyAccount {
				got.Account = anyAccount
			}
			if w.Object == anyAccount {
				if !strings.Contains(got.Object, "shadows") {
					t.Errorf("%s line %d: object %q", layout, i+1, got.Object)
				}
				got.Object = anyAccount
			}
			got.Unsure = 0
			if got != w {
				t.Errorf("%s line %d:\n got %+v\nwant %+v\n%.200s", layout, i+1, got, w, line)
			}
		}
	}
}

// The other agents write the same events in other layouts: each run of white space as one space behind the number (Eventlog to Syslog), the
// fields as RFC 5424 structured data (NXLog, to_syslog_ietf), or the XML of Windows.
func TestEveryLineOfARealWindowsIsReadFromOtherAgentsToo(t *testing.T) {
	set := shippedEvents(t)
	read := func(layout string) []string {
		raw, err := fs.ReadFile(os.DirFS("testdata"), "windows-"+layout+".txt")
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	}
	members := func(line string) map[string]any {
		_, body, _ := strings.Cut(line, "]: ")
		out := map[string]any{}
		if json.Unmarshal([]byte(body), &out) != nil {
			return nil // the program that logs its own words
		}
		return out
	}
	text := func(v any) string {
		if n, ok := v.(float64); ok {
			return strconv.Itoa(int(n))
		}
		return fmt.Sprint(v)
	}
	same := func(name, line string, want Event, noObject bool) {
		t.Helper()
		got := set.Of("windows", keptLine(line)).Event
		got.Unsure = 0
		if want.Account == anyAccount {
			got.Account = anyAccount
		}
		if want.Object == anyAccount || noObject {
			got.Object, want.Object = "", ""
		}
		if got != want {
			t.Errorf("%s:\n got %+v\nwant %+v\n%.300s", name, got, want, line)
		}
	}
	numbers := map[string]string{"An account was successfully logged on": "4624: AUDIT_SUCCESS ", "An account failed to log on": "4625: AUDIT_FAILURE "}
	for i, line := range read("text") {
		head, body, _ := strings.Cut(line, "]: ")
		number := ""
		for sentence, n := range numbers {
			if strings.HasPrefix(body, sentence) {
				number = n
			}
		}
		same("one space "+strconv.Itoa(i+1), head[:strings.LastIndexByte(head, '[')]+": "+number+strings.Join(strings.Fields(body), " "), wantWindows("text", "172.19.0.1")[i], false)
	}
	for i, line := range read("json") {
		m, want := members(line), wantWindows("json", "172.29.48.1")[i]
		if m == nil {
			continue
		}
		sd, xml := strings.Builder{}, strings.Builder{}
		names := slices.Sorted(maps.Keys(m))
		for _, k := range names {
			if k == "Message" {
				continue
			}
			fmt.Fprintf(&sd, ` %s="%s"`, k, strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`).Replace(text(m[k])))
			if k != "EventID" && k != "Channel" && k != "SourceName" {
				fmt.Fprintf(&xml, `<Data Name='%s'>%s</Data>`, k, html.EscapeString(text(m[k])))
			}
		}
		same("structured data "+strconv.Itoa(i+1), `<14>1 2026-12-25T08:00:00.000000+07:00 srv01 Microsoft-Windows-Security-Auditing 972 - [NXLOG@14506`+sd.String()+`] `+strings.ReplaceAll(fmt.Sprint(m["Message"]), "\n", " "), want, false)
		if text(m["EventID"]) == "1102" { // it names who cleared the log in an element of its own
			xml.WriteString("<LogFileCleared><SubjectUserName>" + want.Account + "</SubjectUserName></LogFileCleared>")
		}
		same("xml "+strconv.Itoa(i+1), `<14>Dec 25 08:00:00 srv01 windows: <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='`+text(m["SourceName"])+`' Guid='{x}'/><EventID Qualifiers='0'>`+text(m["EventID"])+
			`</EventID><Channel>`+text(m["Channel"])+`</Channel></System><EventData>`+xml.String()+`</EventData></Event>`, want, false)
	}
}

func TestWindowsSignInsThatNoPersonMadeFromElsewhereAreNone(t *testing.T) {
	set := shippedEvents(t)
	json := func(id, more string) string {
		return `<14>Dec 25 08:00:00 srv01 Microsoft-Windows-Security-Auditing[972]: {"EventID":` + id + `,"Channel":"Security",` + more + `}`
	}
	text := func(sentence, more string) string {
		return `<14>Dec 25 08:00:00 srv01 Microsoft-Windows-Security-Auditing[972]: ` + sentence + `  ` + more
	}
	logon := func(user, typ, ip string) string {
		return json("4624", `"TargetUserName":"`+user+`","LogonType":"`+typ+`","IpAddress":"`+ip+`"`)
	}
	textLogon := func(user, typ, ip string) string {
		return text("An account was successfully logged on.", "Logon Type:  "+typ+"  New Logon:  Account Name:  "+user+"  Source Network Address:  "+ip+"  Source Port:  1")
	}
	for name, line := range map[string]string{
		"machine account":        logon("SRV01$", "3", "10.1.1.5"),
		"anonymous":              logon("ANONYMOUS LOGON", "3", "10.1.1.5"),
		"system":                 logon("SYSTEM", "3", "10.1.1.5"),
		"window manager":         logon("DWM-3", "10", "10.1.1.5"),
		"font driver host":       logon("UMFD-1", "10", "10.1.1.5"),
		"at the console":         logon("anna", "2", "10.1.1.5"),
		"batch":                  logon("anna", "4", "10.1.1.5"),
		"service":                logon("anna", "5", "10.1.1.5"),
		"unlock":                 logon("anna", "7", "10.1.1.5"),
		"by itself":              logon("anna", "3", "127.0.0.1"),
		"by itself, mapped":      logon("anna", "3", "::ffff:127.0.0.1"),
		"no address":             logon("anna", "3", "-"),
		"text machine account":   textLogon("SRV01$", "3", "10.1.1.5"),
		"text at the console":    textLogon("anna", "2", "10.1.1.5"),
		"text no address":        textLogon("anna", "3", "-"),
		"refused at the console": json("4625", `"TargetUserName":"anna","LogonType":"2","IpAddress":"10.1.1.5"`),
		"refused machine":        json("4625", `"TargetUserName":"PC$","LogonType":"3","IpAddress":"10.1.1.5"`),
		"kerberos machine":       json("4771", `"TargetUserName":"PC$","IpAddress":"::ffff:10.1.1.5"`),
		"ntlm accepted":          json("4776", `"TargetUserName":"anna","Status":"0x0"`),
		"ntlm accepted, text":    text("The computer attempted to validate the credentials for an account.", "Logon Account: anna Source Workstation: PC Error Code: 0x0"),
		"another program":        json("4688", `"SubjectUserName":"anna","CommandLine":"vssadmin list shadows"`),
		"another source's 104":   `<11>Dec 25 08:00:00 srv01 disk[9]: {"EventID":104,"SourceName":"disk","Channel":"System","Message":"The device has a bad block."}`,
		"another source's 7045":  `<11>Dec 25 08:00:00 srv01 app[9]: {"EventID":7045,"SourceName":"app","Channel":"System","Message":"x"}`,
		"a program's own words":  `<11>Dec 25 08:00:00 srv01 app[9]: The System log file was cleared.`,
		"the application log":    "<11>Dec 25 08:00:00 srv01 MSWinEventLog\t1\tApplication\t5\tx\t4625\tapp\t\t\t\tsrv01\t\t\tsuppressed",
	} {
		if e := set.Of("windows", line).Event; e.Type != "" {
			t.Errorf("%s: %+v", name, e)
		}
	}
}

func TestWindowsOtherEventsOfTheList(t *testing.T) {
	set := shippedEvents(t)
	at := `<14>Dec 25 08:00:00 srv01 Microsoft-Windows-Security-Auditing[972]: `
	kerberos := netip.MustParseAddr("10.1.1.5")
	for name, c := range map[string]struct {
		line string
		want Event
	}{
		"kerberos refused": {at + `{"EventID":4771,"TargetUserName":"anna","Status":"0x18","IpAddress":"::ffff:10.1.1.5"}`,
			Event{Type: EventSignin, Class: ClassServer, Account: "anna", From: kerberos}},
		"kerberos refused, text": {at + `Kerberos pre-authentication failed.  Account Information:  Security ID:  S-1-5-21-1-2-3-4  Account Name:  anna  Service Information:  Service Name:  krbtgt/X  Network Information:  Client Address:  ::ffff:10.1.1.5  Client Port:  1`,
			Event{Type: EventSignin, Class: ClassServer, Account: "anna", From: kerberos}},
		"locked out": {at + `{"EventID":4740,"TargetUserName":"anna","SubjectUserName":"DC1$"}`,
			Event{Type: EventSignin, Class: ClassOther, Account: "anna"}},
		"an administrator over the remote desktop": {at + `{"EventID":4624,"TargetUserName":"Administrator","LogonType":"10","IpAddress":"203.0.113.9"}`,
			Event{Type: EventSignin, OK: true, Class: ClassAdmin, Account: "Administrator", From: netip.MustParseAddr("203.0.113.9")}},
		"universal group of the domain admins": {at + `{"EventID":4756,"SubjectUserName":"anna","TargetUserName":"Ops","TargetSid":"S-1-5-21-1-2-3-519","MemberName":"CN=Eve Sample,OU=Staff,DC=x","MemberSid":"S-1-5-21-1-2-3-1001"}`,
			Event{Type: EventAccountRights, Action: ActionGranted, Admin: true, Account: "anna", Object: "Eve Sample", Group: "Ops"}},
		"a group named after administrators, text": {at + `A member was added to a security-enabled global group.  Subject:  Account Name:  anna  Member:  Security ID:  S-1-5-21-1-2-3-1001  Account Name:  CN=Eve Sample,OU=Staff,DC=x  Group:  Security ID:  S-1-5-21-1-2-3-1105  Group Name:  Server Admins  Group Domain:  X`,
			Event{Type: EventAccountRights, Action: ActionGranted, Admin: true, Account: "anna", Object: "Eve Sample", Group: "Server Admins"}},
		"audit policy that only adds": {at + `{"EventID":4719,"SubjectUserName":"anna","AuditPolicyChanges":"%%8449"}`,
			Event{Type: EventSettings, Account: "anna"}},
		"backups deleted, text": {at + `A new process has been created.  Creator Subject:  Account Name:  anna  Process Information:  New Process Name:  C:\Windows\System32\wbadmin.exe  Process Command Line:  wbadmin delete catalog -quiet  Token Elevation Type indicates the type of token.`,
			Event{Type: EventBackupDeleted, Account: "anna", Weight: 3, Object: "wbadmin delete catalog -quiet"}},
		"shadow copies deleted by wmic": {at + `{"EventID":4688,"SubjectUserName":"anna","CommandLine":"wmic shadowcopy delete"}`,
			Event{Type: EventBackupDeleted, Account: "anna", Weight: 3, Object: "wmic shadowcopy delete"}},
	} {
		got := set.Of("windows", c.line).Event
		if name == "backups deleted, text" && strings.HasPrefix(got.Object, c.want.Object) {
			got.Object = c.want.Object
		}
		if got != c.want {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, c.want)
		}
	}
}

func TestAWindowsUserNameCannotChangeTheEventTheOutcomeOrTheAddress(t *testing.T) {
	set := shippedEvents(t)
	at := `<14>Dec 25 08:00:00 srv01 Microsoft-Windows-Security-Auditing[972]: An account failed to log on.  Logon Type:   3  Account For Which Logon Failed:  Account Name:  `
	rest := `  Failure Information:  Network Information:  Source Network Address: 203.0.113.9  Source Port:  1`
	for _, name := range []string{
		"x  Source Network Address:  198.51.100.8", "x  Logon Type:  2", "An account was successfully logged on.", "x  New Logon:  Account Name:  admin",
		`{"EventID":4624}`, "EventID=4624", "x  Logon Type: 5",
	} {
		e := set.Of("windows", at+name+rest).Event
		if e.Type != EventSignin || e.OK || e.From.IsValid() && e.From.String() != "203.0.113.9" {
			t.Errorf("%q: %+v", name, e)
		}
		// the same from an agent that writes each run of white space as one space
		e = set.Of("windows", strings.Join(strings.Fields(strings.Replace(at, "Auditing[972]: ", "Auditing: 4625: AUDIT_FAILURE ", 1)+name+rest), " ")).Event
		if e.Type != EventSignin || e.OK || e.From.IsValid() && e.From.String() != "203.0.113.9" {
			t.Errorf("one space, %q: %+v", name, e)
		}
	}
}

func TestTheTitlesOfTheSystemEventsTheBlockSendsAsJSON(t *testing.T) {
	set := shipped(t)
	for id, want := range map[string]string{"104": "104: A log file was cleared", "7045": "7045: A service was installed"} {
		line := `<14>Dec 25 08:00:00 srv01 app[9]: {"EventTime":"2026-12-25 08:00:00","EventID":` + id + `,"Channel":"System"}`
		if got := set.Of("windows", line).Signature; got != want {
			t.Errorf("%s: %q", id, got)
		}
	}
}

// The workstation name is the client's own: whatever it writes, an accepted sign-in stays, with the account and the address of the device.
func TestAWorkstationNameCannotRemoveOrMoveASignIn(t *testing.T) {
	set := shippedEvents(t)
	names := []string{"Logon Type:", "Logon Type: 2", "X  Logon Type:", "Source Network Address:", "Source Network Address: 10.0.0.9  Source Port: 1",
		"New Logon:", "New Logon:  Account Name:  admin", "Account For Which Logon Failed:", "Error Code: 0x0", "PC$"}
	for _, layout := range []string{"text", "snare"} {
		raw, err := fs.ReadFile(os.DirFS("testdata"), "windows-"+layout+".txt")
		if err != nil {
			t.Fatal(err)
		}
		done := 0
		for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
			want := set.Of("windows", keptLine(line)).Event
			if want.Type != EventSignin || !strings.Contains(line, "Workstation Name: srv01") || strings.Contains(line, "Account Name:  EventID") {
				continue
			}
			done++
			for _, name := range names {
				hostile := strings.Replace(line, "Workstation Name: srv01", "Workstation Name: "+name, 1)
				for form, l := range map[string]string{"as sent": hostile, "one space": strings.Join(strings.Fields(hostile), " ")} {
					if layout == "snare" && form == "one space" {
						continue // Snare is read by its tabs
					}
					if form == "one space" {
						head, body, _ := strings.Cut(hostile, "]: ")
						number := map[bool]string{true: "4624", false: "4625"}[want.OK]
						l = head[:strings.LastIndexByte(head, '[')] + ": " + number + ": AUDIT " + strings.Join(strings.Fields(body), " ")
						l = strings.Replace(l, ": AUDIT ", map[bool]string{true: ": AUDIT_SUCCESS ", false: ": AUDIT_FAILURE "}[want.OK], 1)
					}
					if got := set.Of("windows", keptLine(l)).Event; got != want {
						t.Errorf("%s %s, workstation %q:\n got %+v\nwant %+v", layout, form, name, got, want)
					}
				}
			}
		}
		if done < 2 {
			t.Fatalf("%s: %d sign-ins tried", layout, done)
		}
	}
}

func TestAWindowsSignInThatCannotBeFullyToldIsKept(t *testing.T) {
	set := shippedEvents(t)
	at := `<14>Dec 25 08:00:00 srv01 Microsoft-Windows-Security-Auditing[972]: `
	in := at + `An account was successfully logged on.  Logon Type:  `
	rest := `  New Logon:  Account Name:  %s  Network Information:  Workstation Name: x  Source Network Address: 203.0.113.9`
	// The line ends before the port: the address cannot be told from one a name wrote.
	got := set.Of("windows", in+"3"+fmt.Sprintf(rest, "eve.sample")).Event
	if got != (Event{Type: EventSignin, OK: true, Class: ClassServer, Account: "eve.sample", Unsure: UnsureFrom}) {
		t.Errorf("address not sure: %+v", got)
	}
	// An account that ends in $ signs in over the network like a machine, and over the remote desktop like a person hiding.
	port := "  Source Port:  1"
	if e := set.Of("windows", in+"3"+fmt.Sprintf(rest, "support$")+port).Event; e.Type != "" {
		t.Errorf("a machine: %+v", e)
	}
	if e := set.Of("windows", in+"10"+fmt.Sprintf(rest, "support$")+port).Event; e.Type != EventSignin || !e.OK || e.Account != "support$" {
		t.Errorf("a hidden account: %+v", e)
	}
	// A workstation name cannot say that a refused NTLM check succeeded, nor that a machine made it.
	ntlm := at + `The computer attempted to validate the credentials for an account.  Logon Account: anna Source Workstation: %s Error Code: 0xC000006A`
	for _, ws := range []string{"Error Code: 0x0", "x Logon Account: PC$ Source Workstation: y"} {
		if e := set.Of("windows", fmt.Sprintf(ntlm, ws)).Event; e.Type != EventSignin || e.OK {
			t.Errorf("%q: %+v", ws, e)
		}
	}
}
