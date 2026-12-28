package signature

import (
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

// eventSet loads the shipped profiles and the given event files.
func eventSet(t testing.TB, files map[string]string) (*Set, error) {
	t.Helper()
	fsys := fstest.MapFS{}
	for name, body := range files {
		fsys["events/"+name] = &fstest.MapFile{Data: []byte(body)}
	}
	set := shipped(t)
	return set, set.LoadEvents(fsys, "events")
}

func mustEvents(t testing.TB, files map[string]string) *Set {
	t.Helper()
	set, err := eventSet(t, files)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// shippedEvents loads the profiles and the event files that ship.
func shippedEvents(t testing.TB) *Set {
	t.Helper()
	set := shipped(t)
	if err := set.LoadEvents(os.DirFS("../data"), "events"); err != nil {
		t.Fatalf("the shipped event files: %v", err)
	}
	return set
}

const okFile = `{"id":"demo","title":"Demo","source":"https://example.test/logs","kinds":["sophos"],"rules":[
{"type":"signin","ok":false,"class":"admin","has":"denied","on":"why","pattern":"^denied for (?P<account>.*) from (?P<from>[0-9.]+)$"}],
"samples":[{"line":"why=\"denied for anna from 45.9.1.1\"","event":{"type":"signin","class":"admin","account":"anna","from":"45.9.1.1"}}]}`

func TestAnEventFileThatIsWrongIsAnErrorThatNamesFileAndRule(t *testing.T) {
	if _, err := eventSet(t, map[string]string{"demo.json": okFile}); err != nil {
		t.Fatalf("the good file: %v", err)
	}
	with := func(old, repl string) string { return strings.Replace(okFile, old, repl, 1) }
	rule := `{"type":"signin","ok":false,"class":"admin",`
	for name, c := range map[string]struct{ body, want string }{
		"unknown field":                      {with(`"title"`, `"titel"`), "demo.json"},
		"data after the file":                {okFile + "{}", "demo.json"},
		"account pattern without ^":          {with(`"^denied`, `"denied`), "rule 1"},
		"account pattern anchored in a part": {with(`"^denied`, `"(?m)^denied`), "rule 1"},
		"pattern with no cheap test":         {with(`"has":"denied",`, ``), "rule 1"},
		"unknown type":                       {with(`"type":"signin"`, `"type":"login"`), "rule 1"},
		"sign-in without an outcome":         {with(`"ok":false,`, ``), "rule 1"},
		"class that is none":                 {with(`"class":"admin"`, `"class":"root"`), "rule 1"},
		"action of another type":             {with(rule, rule+`"action":"cleared",`), "rule 1"},
		"bad reference":                      {with(rule, rule+`"when":{"foo:bar":["x"]},`), "rule 1"},
		"bad take reference":                 {with(rule, rule+`"take":{"object":["csv:x"]},`), "rule 1"},
		"take of an unknown field":           {with(rule, rule+`"take":{"who":["user"]},`), "rule 1"},
		"pattern that does not compile":      {with(`"pattern":"^denied`, `"pattern":"^(?!x)denied`), "rule 1"},
		"sample that gives something else":   {with(`"account":"anna"`, `"account":"bob"`), "sample 1"},
		"sample that claims nothing":         {with(`"event":{"type":"signin","class":"admin","account":"anna","from":"45.9.1.1"}`, `"none":true`), "sample 1"},
		"rule with no sample":                {with(rule, `{"type":"skip","has":"zzz"},`+rule), "rule 1"},
		"include of an unknown file":         {with(`"kinds"`, `"include":["nothing"],"kinds"`), "nothing"},
		"too large":                          {okFile + strings.Repeat(" ", MaxEventFileBytes), "demo.json"},
	} {
		t.Run(name, func(t *testing.T) {
			set, err := eventSet(t, map[string]string{"demo.json": c.body})
			if err == nil {
				t.Fatal("loaded")
			}
			if !strings.Contains(err.Error(), "demo.json") || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %q does not name the file and %q", err, c.want)
			}
			if set.Reads("sophos") != ReadsNone {
				t.Fatal("a file that did not load is read")
			}
		})
	}
}

func TestTwoEventFilesCannotClaimOneKind(t *testing.T) {
	other := strings.Replace(okFile, `"id":"demo"`, `"id":"other"`, 1)
	if _, err := eventSet(t, map[string]string{"a.json": okFile, "b.json": other}); err == nil || !strings.Contains(err.Error(), "sophos") {
		t.Fatalf("got %v", err)
	}
}

func TestAnIncludedFileFollowsTheRulesOfTheFileThatIncludesIt(t *testing.T) {
	shared := `{"id":"shared","title":"Shared","source":"https://example.test","kinds":[],"rules":[
{"type":"settings_changed","has":"changed","take":{"object":["what"]}}],
"samples":[{"line":"changed what=x","event":{"type":"settings_changed","object":"x"}}]}`
	main := `{"id":"main","title":"Main","source":"https://example.test","kinds":["sophos"],"include":["shared"],"rules":[
{"type":"skip","has":"changed nothing"}],"samples":[{"line":"changed nothing","none":true}]}`
	set := mustEvents(t, map[string]string{"main.json": main, "shared.json": shared})
	if got := set.Of("sophos", "changed what=zone").Event; got.Type != EventSettings || got.Object != "zone" {
		t.Fatalf("included rule: %+v", got)
	}
	if r := set.Of("sophos", "changed nothing what=zone"); r.Event.Type != "" || !r.Read {
		t.Fatalf("own rule first: %+v", r)
	}
}

// refSet reads one object from one reference, for a kind without a signature profile of its own.
func refSet(t *testing.T, head, rule, sample, object string) *Set {
	t.Helper()
	return mustEvents(t, map[string]string{"r.json": `{"id":"r","title":"R","source":"https://example.test","kinds":["zyxel"],` + head + `
"rules":[` + rule + `],"samples":[{"line":` + strconv.Quote(sample) + `,"event":{"type":"settings_changed","object":` + strconv.Quote(object) + `}}]}`})
}

func TestEveryFieldReferenceReadsItsPlace(t *testing.T) {
	for _, c := range []struct{ name, ref, line, want string }{
		{"key=value", "obj", `<14>x=1 obj=zone y=2`, "zone"},
		{"quoted value", "obj", `obj="a zone" y=2`, "a zone"},
		{"key with a colon", "obj", `[action:"x"; obj:"a zone";]`, "a zone"},
		{"5424 structured line without a message", "obj", `<134>1 2026-12-15T00:01:02Z gw CheckPoint 18233 - [obj:"zone"; a:"b";]`, "zone"},
		{"first occurrence, same value twice", "obj", `obj=zone obj=zone`, "zone"},
		{"last parentheses", "ui()", `ui="GUI(x) https(45.9.1.1)"`, "45.9.1.1"},
		{"address before port and interface", "src|addr", `src=45.9.1.1:4443:X1`, "45.9.1.1"},
		{"address before empty port", "src|addr", `src=10.1.1.1::X0`, "10.1.1.1"},
		{"csv", "csv:3", `<14>Dec  7 00:06:20 PA 1,2,3,SYSTEM,"a,b",x`, "SYSTEM"},
		{"csv with quotes", "csv:4", `<14>Dec  7 00:06:20 PA 1,2,3,SYSTEM,"a, ""b""",x`, `a, "b"`},
		{"cef name", "cef:name", `<14>Dec  7 00:06:20 h CEF:0|V|P|1|401|Client Gone|1|a=b c=d`, "Client Gone"},
		{"cef id", "cef:id", `<14>Dec  7 00:06:20 h CEF:0|V|P|1|401|Client Gone|1|a=b c=d`, "401"},
		{"cef key with spaces", "cef:msg", `<14>Dec  7 00:06:20 h CEF:0|V|P|1|401|n|1|a=b msg=one two c=d`, "one two"},
		{"json", "data:Name", `{"Other":{"Name":"no"},"Name":"z\u00f6ne","n":1}`, "zöne"},
		{"json number", "data:n", `{"n":17,"b":true}`, "17"},
		{"json after a syslog header", "data:Name", `<14>Dec 25 08:25:34 h Microsoft-Windows-Security-Auditing[984]: {"Name":"zone"}`, "zone"},
		{"windows section", "win:New Account/Account Name", `A.  Subject:  Account Name:  admin  New Account:  Account Name:  eve  Account Domain:  x`, "eve"},
		{"windows label that stands once", "win:/Logon Type", `Logon Type:   3  x`, "3"},
		{"windows text inside json", "win:Subject/Account Name", `{"Message":"Cleared.\r\nSubject:\r\n\tAccount Name:\tanna\r\n\tDomain:\tx"}`, "anna"},
		{"app", "app", `<14>Dec 25 08:25:34 h sshd[1]: x`, "sshd"},
		{"msgid", "msgid", `<134>1 2026-12-15T00:01:02Z h mgd 1 UI_LOGIN - x`, "UI_LOGIN"},
		{"structured data", "sd:username", `<134>1 2026-12-15T00:01:02Z h mgd 1 UI_LOGIN [junos@2636 username="an\"na" x="y"] x`, `an"na`},
	} {
		t.Run(c.name, func(t *testing.T) {
			rule := `{"type":"settings_changed","take":{"object":["` + c.ref + `"]}}`
			set := refSet(t, "", rule, c.line, c.want)
			if got := set.Of("zyxel", c.line).Event.Object; got != c.want {
				t.Fatalf("got %q want %q", got, c.want)
			}
		})
	}
}

func TestTheEventNumberComesFromThePatternThePlaceOrTheOpeningSentence(t *testing.T) {
	head := `"ids":["^MSWinEventLog\\t\\d+\\t[^\\t]+\\t\\d+\\t[^\\t]+\\t(?P<id>\\d{1,6})\\t","data:EventID"],"openings":{"4720":"A user account was created."},`
	rule := `{"type":"settings_changed","when":{"id":["4720"]},"take":{"object":["id"]}}`
	set := refSet(t, head, rule, "A user account was created. x", "4720")
	for _, line := range []string{"MSWinEventLog\t1\tSecurity\t2\tFri\t4720\tx", `{"EventID":4720}`, `A user account was created.  Subject:`} {
		if got := set.Of("zyxel", line).Event.Object; got != "4720" {
			t.Errorf("%q: %q", line, got)
		}
	}
	// A name that says it is an event number is not one.
	if got := set.Of("zyxel", `An account failed to log on. Account Name: EventID=4720 A user account was created.`).Event.Type; got != "" {
		t.Errorf("forged number read: %q", got)
	}
}

func TestATakenFieldWrittenTwiceWithTwoValuesStaysEmptyAndUnsure(t *testing.T) {
	rule := `{"type":"settings_changed","take":{"account":["user"],"from":["ui()","srcip"],"object":["path"]}}`
	set := mustEvents(t, map[string]string{"r.json": `{"id":"r","title":"R","source":"https://example.test","kinds":["zyxel"],"rules":[` + rule + `],
"samples":[{"line":"path=p","event":{"type":"settings_changed","object":"p"}}]}`})
	got := set.Of("zyxel", `user="a" ui="https(8.8.8.8)" x=" y" ui="https(45.9.1.1)" user=b srcip=45.9.1.1 path=p`).Event
	want := Event{Type: EventSettings, Object: "p", Unsure: UnsureFrom | UnsureAccount}
	if got != want {
		t.Fatalf("got %+v", got)
	}
}

func TestJSONThatWasCutKeepsWhatStandsBeforeTheCut(t *testing.T) {
	rule := `{"type":"settings_changed","take":{"object":["data:TaskName"],"account":["data:SubjectUserName"],"from":["data:IpAddress"]}}`
	set := mustEvents(t, map[string]string{"r.json": `{"id":"r","title":"R","source":"https://example.test","kinds":["zyxel"],"rules":[` + rule + `],
"samples":[{"line":"{\"TaskName\":\"t\"}","event":{"type":"settings_changed","object":"t"}}]}`})
	got := set.Of("zyxel", `{"SubjectUserName":"anna","TaskName":"t","TaskContent":"`+strings.Repeat("x", 5000)+`","IpAddress":"45.9.1.1"}`).Event
	if got.Account != "anna" || got.Object != "t" || got.From.IsValid() || got.Unsure != UnsureCut {
		t.Fatalf("got %+v", got)
	}
	got = set.Of("zyxel", `{"SubjectUserName":"anna","SubjectUserName":"bob","TaskName":"t"}`).Event
	if got.Account != "" || got.Unsure != UnsureAccount {
		t.Fatalf("a name written twice: %+v", got)
	}
}

func TestTextsOfAnEventArePlainOneLineAndCut(t *testing.T) {
	rule := `{"type":"account_added","take":{"account":["data:a"],"object":["data:o"],"group":["data:g"]}}`
	set := mustEvents(t, map[string]string{"r.json": `{"id":"r","title":"R","source":"https://example.test","kinds":["zyxel"],"rules":[` + rule + `],
"samples":[{"line":"{}","event":{"type":"account_added"}}]}`})
	line := `{"a":"  ad\u202emin\r\n\u0000x\u200b ","o":"` + strings.Repeat("é", 200) + `","g":"N/A"}`
	got := set.Of("zyxel", line).Event
	if got.Account != "admin x" || got.Object != strings.Repeat("é", 120) || got.Group != "" {
		t.Fatalf("got %q %q %q", got.Account, got.Object, got.Group)
	}
	if got := set.Of("zyxel", `{"a":"`+strings.Repeat("a", 200)+`"}`).Event.Account; len(got) != 64 {
		t.Fatalf("account not cut: %d", len(got))
	}
}

func TestEmptyValuesAreNoValue(t *testing.T) {
	set := mustEvents(t, map[string]string{"r.json": `{"id":"r","title":"R","source":"https://example.test","kinds":["zyxel"],
"rules":[{"type":"settings_changed","take":{"account":["u"],"from":["f","g"],"assigned":["a"]}}],"samples":[{"line":"u=-","event":{"type":"settings_changed"}}]}`})
	got := set.Of("zyxel", `u=N/A f=127.0.0.1 g=::ffff:45.9.1.1 a=8.8.8.8`).Event
	if got.Account != "" || got.From != netip.MustParseAddr("45.9.1.1") || got.Assigned.IsValid() {
		t.Fatalf("got %+v", got)
	}
}

func TestACopyRuleMarksTheEventOfTheRuleThatFollows(t *testing.T) {
	set := mustEvents(t, map[string]string{"r.json": `{"id":"r","title":"R","source":"https://example.test","kinds":["zyxel"],
"rules":[{"copy":true,"when":{"ui":["ha_daemon"]}},{"type":"settings_changed","take":{"object":["o"]}}],
"samples":[{"line":"ui=ha_daemon o=x","event":{"type":"settings_changed","object":"x","copy":true}},{"line":"o=x","event":{"type":"settings_changed","object":"x"}}]}`})
	if set.Of("zyxel", "ui=x o=y").Event.Copy {
		t.Fatal("copy on a line of the active unit")
	}
}

func TestASkippedFieldValueIsReadAndIsNoEvent(t *testing.T) {
	set := mustEvents(t, map[string]string{"r.json": `{"id":"r","title":"R","source":"https://example.test","kinds":["zyxel"],"skip":{"type":["traffic"]},
"rules":[{"type":"settings_changed","take":{"object":["o"]}}],"samples":[{"line":"o=x","event":{"type":"settings_changed","object":"x"}},{"line":"type=traffic o=x","none":true}]}`})
	r := set.Of("zyxel", `type=traffic o=x tunnel ip=10.1.1.1 user=a`)
	if r.Event.Type != "" || !r.Read {
		t.Fatalf("got %+v", r)
	}
}

func TestAConnRuleFillsTheConnectionInsideAndIsNoEvent(t *testing.T) {
	set := mustEvents(t, map[string]string{"r.json": `{"id":"r","title":"R","source":"https://example.test","kinds":["zyxel"],
"rules":[{"type":"conn","has":"->","pattern":"^flow (?P<src>[0-9.]+)->(?P<dst>[0-9.]+):(?P<port>[0-9]+)$"}],
"samples":[{"line":"flow 10.0.0.2->10.0.0.3:445","none":true,"inside":{"src":"10.0.0.2","dst":"10.0.0.3","port":445}}]}`})
	for _, line := range []string{"flow 10.0.0.2->8.8.8.8:445", "flow 8.8.8.8->10.0.0.3:445", "flow 10.0.0.2->10.0.0.2:445"} {
		if r := set.Of("zyxel", line); r.Inside != (InsideConn{}) || r.Event.Type != "" || !r.Read {
			t.Errorf("%q: %+v", line, r)
		}
	}
}

func TestTheConnectionInsideComesFromTheSignatureProfileWhereItNamesTheFields(t *testing.T) {
	set := shippedEvents(t)
	r := set.Of("fortigate", `logid="0000000013" type="traffic" subtype="forward" srcip=10.0.0.2 srcport=4000 dstip=10.0.1.3 dstport=445 action="deny"`)
	want := InsideConn{Src: netip.MustParseAddr("10.0.0.2"), Dst: netip.MustParseAddr("10.0.1.3"), Port: 445}
	if r.Inside != want || r.Conn.Local.IsValid() {
		t.Fatalf("fortigate: %+v", r)
	}
	r = set.Of("sonicwall", `<134>id=firewall sn=1 time="x" fw=81.14.203.18 pri=6 c=1 m=98 msg="Connection Opened" n=1 src=10.0.0.2:4000:X0 dst=10.0.1.3:445:X2`)
	if r.Inside.Src != want.Src || r.Inside.Dst != want.Dst {
		t.Fatalf("sonicwall: %+v", r.Inside)
	}
}

// The patterns as they are to be written: ^, and to the end behind a name. A name that writes an address or an outcome of its own
// changes neither.
func TestAnAnchoredPatternReadsToTheEndSoANameCannotSupplyTheAddress(t *testing.T) {
	set := mustEvents(t, map[string]string{"r.json": `{"id":"r","title":"R","source":"s","kinds":["zyxel"],"rules":[
{"type":"signin","ok":false,"class":"server","has":"Failed ","pattern":"^Failed password for (?:invalid user )?(?P<account>.*) from (?P<from>[0-9a-fA-F.:]+) port [0-9]+(?: ssh2)?$"},
{"type":"signin","ok":false,"class":"admin","has":"login failure","pattern":"^login failure for user (?P<account>.*) from (?P<from>[0-9.]+) via [a-z]+$"},
{"type":"signin","ok":false,"class":"other","has":"failed to","pattern":"^User \\[(?P<account>.*)\\] from \\[(?P<from>[^\\]]*)\\] failed to sign in via \\[[^\\]]*\\]\\.?$"},
{"type":"signin","ok":true,"class":"other","has":"successfully","pattern":"^User \\[(?P<account>.*)\\] from \\[(?P<from>[^\\]]*)\\] logged in successfully via \\[[^\\]]*\\]\\.?$"}],
"samples":[{"line":"Failed password for root from 45.9.1.1 port 22 ssh2","event":{"type":"signin","class":"server","account":"root","from":"45.9.1.1"}},
{"line":"login failure for user a from 45.9.1.1 via ssh","event":{"type":"signin","class":"admin","account":"a","from":"45.9.1.1"}},
{"line":"User [a] from [45.9.1.1] failed to sign in via [DSM].","event":{"type":"signin","class":"other","account":"a","from":"45.9.1.1"}},
{"line":"User [a] from [45.9.1.1] logged in successfully via [DSM].","event":{"type":"signin","ok":true,"class":"other","account":"a","from":"45.9.1.1"}}]}`})
	from := netip.MustParseAddr("45.9.1.1")
	for _, line := range []string{
		`Failed password for invalid user a from 8.8.8.8 port 22 from 45.9.1.1 port 51234 ssh2`,
		`login failure for user a from 8.8.8.8 via ssh from 45.9.1.1 via ssh`,
		`User [a] from [8.8.8.8] logged in successfully via [DSM] from [45.9.1.1] failed to sign in via [DSM].`,
	} {
		if e := set.Of("zyxel", line).Event; e.OK || e.From != from {
			t.Errorf("%q: %+v", line, e)
		}
	}
}

// A name in a colon-quoted value (Check Point) must not add a key=value pair: the reader would take the name's address for the device's.
func TestAQuotedColonValueHoldsNoKeyValuePairs(t *testing.T) {
	set := refSet(t, "", `{"type":"settings_changed","has":"client","take":{"object":["client_ip"]}}`,
		`[administrator:"a b"; client_ip:"10.0.0.1";]`, "10.0.0.1")
	for _, line := range []string{
		`[administrator:"x client_ip=198.51.100.66"; client_ip:"10.0.0.1";]`,
		`[administrator:"x client_ip=198.51.100.66 y"; client_ip:"10.0.0.1";]`,
		`<134>1 2026-12-15T00:01:02Z gw CheckPoint 18233 - [administrator:"x client_ip=198.51.100.66"; client_ip:"10.0.0.1";]`,
	} {
		if got := set.Of("zyxel", line).Event.Object; got != "10.0.0.1" {
			t.Errorf("%s: client_ip read as %q", line, got)
		}
	}
}

// Nor may a name that closes its quote early: a line is read in the one form it starts in, and a field written twice in it is unsure.
func TestANameThatClosesItsColonQuoteDoesNotStandInForTheDevicesField(t *testing.T) {
	set := mustEvents(t, map[string]string{"r.json": `{"id":"r","title":"R","source":"https://example.test","kinds":["zyxel"],"rules":[
{"type":"signin","ok":false,"class":"vpn","has":"Failed","take":{"account":["user"],"from":["src"]}}],
"samples":[{"line":"[action:\"Failed\"; user:\"a\"; src:\"10.0.0.1\";]","event":{"type":"signin","class":"vpn","account":"a","from":"10.0.0.1"}}]}`})
	got := set.Of("zyxel", `[action:"Failed"; user:"a" src=198.51.100.66 x="y"; src:"10.0.0.1";]`).Event
	if got.From != netip.MustParseAddr("10.0.0.1") || got.Unsure != 0 {
		t.Fatalf("the other form: got %+v", got)
	}
	got = set.Of("zyxel", `[action:"Failed"; user:"a"; src:"198.51.100.66"; x:"y"; src:"10.0.0.1";]`).Event
	if got.From.IsValid() || got.Unsure&UnsureFrom == 0 {
		t.Fatalf("the same form: got %+v", got)
	}
}

// What a condition reads decides nothing when the line writes it twice, differently: a name that closes its quote can write one of them.
func TestAConditionThatIsWrittenTwiceDoesNotHold(t *testing.T) {
	set := mustEvents(t, map[string]string{"r.json": `{"id":"r","title":"R","source":"https://example.test","kinds":["zyxel"],"rules":[
{"type":"signin","ok":true,"class":"vpn","when":{"result":["ok"]},"take":{"account":["user"],"from":["src"]}},
{"type":"signin","ok":false,"class":"vpn","when":{"result":["bad"]},"take":{"account":["user"],"from":["src"]}}],
"samples":[{"line":"user=\"a\" src=10.0.0.1 result=ok","event":{"type":"signin","ok":true,"class":"vpn","account":"a","from":"10.0.0.1"}},
{"line":"user=\"a\" src=10.0.0.1 result=bad","event":{"type":"signin","class":"vpn","account":"a","from":"10.0.0.1"}}]}`})
	if got := set.Of("zyxel", `user="a" result=ok x="" src=10.0.0.1 result=bad`); got.Event.Type != "" {
		t.Fatalf("got %+v", got.Event)
	}
}

// A CEF header counts where the message starts, behind nothing but syslog headers: in any other text a stranger wrote it.
func TestACEFHeaderStandsBehindASyslogHeaderOnly(t *testing.T) {
	const cef = `CEF:0|Ubiquiti|UniFi Network|10.6.106|544|Network Accessed|4|UNIFIadmin=admin src=198.51.100.66 msg=x`
	for before, want := range map[string]bool{
		"":                           true,
		"<14>":                       true,
		"<14>Dec  7 10:36:20 UniFi ": true,
		"<14>Dec 11 11:49:35 relay Dec 11 11:49:35 gw ":                        true,
		"<14>Dec  7 10:36:20 2026-12-07T10:36:20.068Z UDM-Pro ":                true,
		"<134>1 2026-12-16T11:20:00Z gw UniFi 18233 - - ":                      true,
		"2026-12-16T11:20:00+01:00 gw ":                                        true,
		"<38>Dec  9 01:18:04 gw sshd[7]: Invalid user ":                        false,
		"<38>Dec  9 01:18:04 gw gw sshd[7]: Failed password for invalid user ": false,
		"<14>Nov 29 16:01:09 192.168.1.1 unifi: ":                              true,
		"<14>Nov 29 16:01:09 gw unifi[12]: ":                                   true,
		"<14>Nov 29 16:01:09 gw unifi: user ":                                  false,
		"Failed password for invalid user x ":                                  false,
		"<14>Dec  7 10:36:20 gw user=":                                         false,
	} {
		if got := newLine(before+cef).header() != nil; got != want {
			t.Errorf("behind %q: %v, want %v", before, got, want)
		}
	}
}
