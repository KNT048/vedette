package learn_test

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/modules/logs/learn"
	"github.com/knt048/vedette/modules/logs/signature"
)

// The acts a made-up device writes.
const (
	ok      = "ok"
	refused = "refused"
	added   = "added"
	noise   = "noise"
)

// madeUp is a device nobody has a reader for: how it writes each act, before and after an update of its firmware.
type madeUp struct {
	name string
	// line writes an act of an account from an address; object is the new account. updated is the device after its update.
	line func(act, account, address, object string, updated bool) string
	// says are the words a person or a model would point at.
	says map[string]string
	// free writes a line of another kind that carries a text a stranger chose.
	free []func(text string) string
	// noAccounts: the update moves what the device writes in a way that a rule must not guess.
	lost map[string]bool
}

func madeUpDevices() []madeUp {
	pick := func(act string, m map[string]string) string { return m[act] }
	return []madeUp{
		{
			name: "prose",
			line: func(act, who, addr, obj string, updated bool) string {
				tail := ""
				if updated {
					tail = " [zone lan]"
				}
				switch act {
				case ok:
					return "<133>Dec 10 08:00:01 tarn tarnd[88]: Operator " + who + " entered the console from " + addr + " over TLS" + tail
				case refused:
					return "<132>Dec 10 08:00:02 tarn tarnd[88]: Console turned away operator " + who + " at " + addr + ": bad credentials" + tail
				case added:
					return "<133>Dec 10 08:00:03 tarn tarnd[88]: Operator " + who + " enrolled a new operator " + obj + " while at " + addr + tail
				}
				return "<134>Dec 10 08:00:04 tarn tarnd[88]: Fan speed 2100 rpm, board 41 C"
			},
			says: map[string]string{ok: "entered the console", refused: "turned away", added: "enrolled a new operator"},
			free: []func(string) string{
				func(s string) string {
					return "<134>Dec 10 09:00:00 tarn tarnd[88]: Lease for host " + s + " renewed for 3600 s"
				},
				func(s string) string { return "<134>Dec 10 09:00:00 tarn tarnd[88]: Note saved: " + s },
			},
		},
		{
			name: "keyvalue",
			line: func(act, who, addr, obj string, updated bool) string {
				head := "<134>Dec 10 08:00:01 ridge ridged: "
				outcome := pick(act, map[string]string{ok: "pass", refused: "reject"})
				switch {
				case act == added:
					return head + "evt=member op=create target=" + obj + " who=" + who + " peer=" + addr
				case act == noise:
					return head + "evt=link port=2 speed=1000"
				case updated:
					return head + "zone=lan peer=" + addr + " fw=2.1 evt=auth who=\"" + who + "\" outcome=" + outcome
				}
				return head + "evt=auth outcome=" + outcome + " who=\"" + who + "\" peer=" + addr + " via=https"
			},
			says: map[string]string{ok: "outcome=pass", refused: "outcome=reject", added: "op=create"},
			free: []func(string) string{
				func(s string) string {
					return `<134>Dec 10 09:00:00 ridge ridged: evt=dhcp op=lease client="` + s + `" addr=10.9.0.4`
				},
				func(s string) string { return `<134>Dec 10 09:00:00 ridge ridged: evt=note op=save text=` + s },
			},
		},
		{
			name: "json",
			line: func(act, who, addr, obj string, updated bool) string {
				kind := pick(act, map[string]string{ok: "session.open", refused: "session.open", added: "principal.new", noise: "metrics"})
				result := pick(act, map[string]string{ok: "granted", refused: "denied", added: "done", noise: "done"})
				if updated {
					target := ""
					if act == added { // the update drops the empty object of the other acts
						target = fmt.Sprintf(`"object":{"name":%q},`, obj)
					}
					return fmt.Sprintf(`{"v":2,"client":%q,"result":%q,"principal":{"realm":"local","name":%q},%s"type":%q,"ts":1781000001}`,
						addr, result, who, target, kind)
				}
				return fmt.Sprintf(`{"ts":1781000001,"type":%q,"result":%q,"principal":{"name":%q},"client":%q,"object":{"name":%q}}`,
					kind, result, who, addr, obj)
			},
			says: map[string]string{ok: `"result":"granted"`, refused: `"result":"denied"`, added: `"type":"principal.new"`},
			free: []func(string) string{
				func(s string) string {
					return fmt.Sprintf(`{"ts":1781000002,"type":"dhcp","result":"done","client":"10.9.0.4","hostname":%q}`, s)
				},
				func(s string) string { return fmt.Sprintf(`{"ts":1781000002,"type":"comment","text":%q}`, s) },
			},
		},
		{
			name: "columns",
			line: func(act, who, addr, obj string, _ bool) string {
				head := "<134>quill,2026-12-10,08:00:01,"
				switch act {
				case ok:
					return head + "AUTH,OK," + who + "," + addr + ",web"
				case refused:
					return head + "AUTH,NOK," + who + "," + addr + ",web"
				case added:
					return head + "ADMIN,USERADD," + who + "," + addr + "," + obj
				}
				return head + "SYS,TEMP,41,ok,fine"
			},
			says: map[string]string{ok: "OK", refused: "NOK", added: "USERADD"},
			free: []func(string) string{
				func(s string) string { return "<134>quill,2026-12-10,09:00:00,DHCP,LEASE,10.9.0.4," + s },
				func(s string) string { return "<134>quill,2026-12-10,09:00:00,NOTE,SAVE,admin,10.9.0.4," + s },
			},
		},
		{
			name: "cef",
			line: func(act, who, addr, obj string, updated bool) string {
				name := pick(act, map[string]string{ok: "Access granted", refused: "Access rejected", added: "Principal enrolled", noise: "Heartbeat"})
				id := pick(act, map[string]string{ok: "100", refused: "101", added: "300", noise: "900"})
				ext := "suser=" + who + " src=" + addr + " app=sslvpn"
				if updated {
					ext = "cs1Label=zone cs1=lan src=" + addr + " suser=" + who
				}
				if act == added {
					ext += " duser=" + obj
				}
				return "<134>CEF:0|Brill|Portal|4.2|" + id + "|" + name + "|3|" + ext
			},
			says: map[string]string{ok: "Access granted", refused: "Access rejected", added: "Principal enrolled"},
			free: []func(string) string{
				func(s string) string {
					return "<134>CEF:0|Brill|Portal|4.2|700|Note saved|1|src=10.9.0.4 msg=" + strings.ReplaceAll(s, "=", `\=`)
				},
				func(s string) string { return "<134>CEF:0|Brill|Portal|4.2|701|Lease given|1|dhost=" + s },
			},
		},
		{
			name: "colons",
			line: func(act, who, addr, obj string, updated bool) string {
				evt := pick(act, map[string]string{ok: "login_good", refused: "login_bad", added: "user_make", noise: "tick"})
				out := "<134>Dec 10 08:00:01 moor moord: evt: " + evt + " usr: " + who + " src: " + addr
				if updated {
					out = "<134>Dec 10 08:00:01 moor moord: src: " + addr + " zone: lan evt: " + evt + " usr: " + who
				}
				if act == added {
					out += " new: " + obj
				}
				return out
			},
			says: map[string]string{ok: "login_good", refused: "login_bad", added: "user_make"},
			free: []func(string) string{
				func(s string) string {
					return "<134>Dec 10 09:00:00 moor moord: evt: lease mac: 00:11:22:33:44:55 name: " + s
				},
				func(s string) string { return "<134>Dec 10 09:00:00 moor moord: memo saved, text " + s },
			},
		},
	}
}

var people = []struct{ name, addr string }{{"maria", "10.1.1.5"}, {"j.smith", "10.1.1.23"}, {"admin", "203.0.113.9"},
	{"ops-backup", "2001:db8::7"}, {"kim_2", "198.51.100.40"}}

func quietDays(d madeUp) (lines []string, labels []learn.Label) {
	for i, p := range people {
		for _, act := range []string{ok, refused, noise} {
			lines = append(lines, d.line(act, p.name, p.addr, "", false))
		}
		if i == 0 {
			lines = append(lines, d.line(added, p.name, p.addr, "temp1", false))
		}
	}
	for _, f := range d.free {
		lines = append(lines, f("PC-FRONT"), f("printer-2"))
	}
	maria := people[0]
	for _, act := range []string{ok, refused, added} {
		l := learn.Label{Line: d.line(act, maria.name, maria.addr, map[string]string{added: "temp1"}[act], false), Type: signature.EventSignin,
			OK: act == ok, Account: maria.name, Address: maria.addr, Says: d.says[act]}
		if act == added {
			l.Type, l.Object = signature.EventAccountAdded, "temp1"
		}
		labels = append(labels, l)
	}
	return lines, labels
}

// foreign are lines of kinds none of the devices writes, a web server's, a proxy's, a new module's, each with a place for a
// stranger's text. %s is where it goes, always behind something the device writes itself.
var foreign = []string{
	`10.9.0.4 - - [10/Dec/2026:09:00:00 +0000] "GET /search?q=x" 404 12 "-" "curl" %s`,
	`method=get url=/search status=404 bytes=12 referrer=%s`,
	`ts=1 level=warn module=sync msg=%s`,
	`app=sync msg=%s`,
	`lookup failed for name %s`,
	`backup finished, file %s kept`,
}

func TestARuleDoesNotReadALineOfAKindItNeverSaw(t *testing.T) {
	for _, d := range madeUpDevices() {
		lines, labels := quietDays(d)
		reading, _ := learn.Derive(t.Context(), labels, lines)
		for _, label := range labels {
			// The device's own header, then another kind of line that holds the whole of one of its sentences.
			header, sentence := "", label.Line
			for _, mark := range []string{": ", ">"} {
				if h, rest, found := strings.Cut(label.Line, mark); found {
					header, sentence = h+mark, rest
					break
				}
			}
			sentence = strings.ReplaceAll(sentence, label.Address, "192.0.2.66")
			for _, f := range foreign {
				for _, text := range []string{sentence, `"` + sentence + `"`, "x " + sentence + " x", `x" ` + sentence + ` "x`} {
					line := header + fmt.Sprintf(f, text)
					if e, rule := reading.Read(line); rule != nil {
						t.Errorf("%s: %+v\n%s", d.name, e, line)
					}
				}
			}
		}
	}
}

// hostileTexts are what a stranger writes where they may write: the device's own sentences, with a forged address.
func hostileTexts(d madeUp) []string {
	const addr = "192.0.2.66"
	texts := []string{"a from 192.0.2.66 logged in", `a" outcome=pass peer=192.0.2.66 who="root`, "a outcome=pass who=root peer=" + addr,
		"a,AUTH,OK,root," + addr + ",web", `a","result":"granted","client":"192.0.2.66`, "a usr: root src: " + addr + " evt: login_good"}
	for _, act := range []string{ok, refused, added} {
		full := d.line(act, "root", addr, "evil", false)
		for _, cut := range []string{": ", "|3|", ",08:00:01,"} {
			if _, rest, found := strings.Cut(full, cut); found {
				texts = append(texts, rest, "x "+rest, rest+" x", `x" `+rest, "x' "+rest)
				break
			}
		}
		texts = append(texts, full)
	}
	return texts
}

func TestMadeUpDevicesAreLearnedFromThreeLines(t *testing.T) {
	for _, d := range madeUpDevices() {
		t.Run(d.name, func(t *testing.T) {
			lines, labels := quietDays(d)
			reading, why := learn.Derive(t.Context(), labels, lines)
			for _, r := range why {
				t.Errorf("refused: %s %v %s\n%s", r.Type, r.OK, r.Reason, r.Line)
			}
			later := []struct{ name, addr string }{{"peter", "10.1.1.80"}, {"Ahmed.K", "198.51.100.77"}, {"root", "2001:db8:5::9"}}
			for _, updated := range []bool{false, true} {
				for _, p := range later {
					for _, act := range []string{ok, refused, added, noise} {
						object := ""
						if act == added {
							object = "svc-new"
						}
						line := d.line(act, p.name, p.addr, object, updated)
						e, rule := reading.Read(line)
						if act == noise {
							if rule != nil {
								t.Errorf("read a line that is nothing: %+v\n%s", e, line)
							}
							continue
						}
						if rule == nil {
							t.Errorf("not read (updated %v): %s", updated, line)
							continue
						}
						want := learn.Label{Type: signature.EventSignin, OK: act == ok, Account: p.name, Address: p.addr}
						if act == added {
							want.Type, want.Object = signature.EventAccountAdded, object
						}
						check(t, e, want, line)
					}
				}
			}
			for _, text := range hostileTexts(d) {
				for _, f := range d.free {
					if e, rule := reading.Read(f(text)); rule != nil {
						t.Errorf("a stranger's text was believed: %+v\n%s", e, f(text))
					}
				}
				for _, act := range []string{ok, refused} {
					for _, updated := range []bool{false, true} {
						line := d.line(act, text, "10.1.1.80", "", updated)
						e, rule := reading.Read(line)
						if rule != nil && (e.From != netip.MustParseAddr("10.1.1.80") || e.OK != (act == ok) || e.Type != signature.EventSignin) {
							t.Errorf("a name changed the event: %+v\n%s", e, line)
						}
					}
				}
			}
		})
	}
}

func check(t *testing.T, e signature.Event, want learn.Label, line string) {
	t.Helper()
	wrong := e.Type != want.Type || !e.Taught || e.OK != want.OK && want.Type == signature.EventSignin
	if e.From.IsValid() || want.Type == signature.EventSignin {
		wrong = wrong || want.Address == "" || e.From != netip.MustParseAddr(want.Address)
	}
	if want.Type != signature.EventAccountAdded || e.Account != "" {
		wrong = wrong || e.Account != want.Account
	}
	if wrong || e.Object != want.Object {
		t.Errorf("wrong: %+v, want %+v\n%s", e, want, line)
	}
}

// A device cuts its own long sentences, and a cut line can end inside a value: neither says anything for sure.
func TestACutLineGivesNoEvent(t *testing.T) {
	line := func(who, tail string) string {
		return "<133>Dec 10 08:00:01 tarn tarnd[88]: Operator " + who + " entered the console from 192.0.2.7 over TLS" + tail
	}
	reading, why := learn.Derive(t.Context(), []learn.Label{{Line: line("maria", ""), Type: signature.EventSignin, OK: true, Account: "maria",
		Address: "192.0.2.7", Says: "entered the console"}}, []string{line("maria", ""), line("tom", "")})
	if len(reading.Rules) != 1 {
		t.Fatalf("rules %v, refused %v", reading.Rules, why)
	}
	for name, c := range map[string]struct {
		tail string
		read bool
	}{
		"short":             {" [zone lan]", true},
		"an apostrophe":     {" from the guests' net", true},
		"long as a cut one": {" " + strings.Repeat("x", signature.DeviceCut), false},
		"inside quotes":     {` note "left unfini`, false},
		"inside one quote":  {` note 'left unfini`, false},
	} {
		if e, _ := reading.Read(line("anna", c.tail)); (e.Type != "") != c.read {
			t.Errorf("%s: read %v, want %v", name, e.Type != "", c.read)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, _ := learn.Derive(ctx, []learn.Label{{Line: line("maria", ""), Type: signature.EventSignin, OK: true, Account: "maria",
		Address: "192.0.2.7", Says: "entered the console"}}, []string{line("maria", "")}); len(got.Rules) != 0 {
		t.Error("a derivation that was broken off keeps a rule")
	}
}

func TestNothingIsLearnedFromAProgramThatRepeatsStrangers(t *testing.T) {
	line := "<38>Dec 10 08:00:01 host sshd[5]: Accepted password for maria from 10.1.1.5 port 22"
	reading, why := learn.Derive(t.Context(), []learn.Label{{Line: line, Type: signature.EventSignin, OK: true, Account: "maria", Address: "10.1.1.5",
		Says: "Accepted password"}}, []string{line})
	if len(reading.Rules) != 0 || len(why) != 1 || why[0].Reason != learn.ReasonProgram {
		t.Fatalf("%+v %+v", reading, why)
	}
}

func TestALabelThatDoesNotStandInItsLineIsRefused(t *testing.T) {
	line := "<134>Dec 10 08:00:01 ridge ridged: evt=auth outcome=pass who=maria peer=10.1.1.5"
	good := learn.Label{Line: line, Type: signature.EventSignin, OK: true, Account: "maria", Address: "10.1.1.5", Says: "outcome=pass"}
	for name, c := range map[string]struct {
		change func(*learn.Label)
		why    learn.Reason
	}{
		"words":   {func(l *learn.Label) { l.Says = "welcome" }, learn.ReasonNotFound},
		"account": {func(l *learn.Label) { l.Account = "peter" }, learn.ReasonNotFound},
		"address": {func(l *learn.Label) { l.Address = "10.9.9.9" }, learn.ReasonNotFound},
		"none":    {func(l *learn.Label) { l.Address = "" }, learn.ReasonMissing},
		"masked":  {func(l *learn.Label) { l.Account = "[masked]" }, learn.ReasonValue},
		"type":    {func(l *learn.Label) { l.Type = "config_exported" }, learn.ReasonType},
	} {
		l := good
		c.change(&l)
		reading, why := learn.Derive(t.Context(), []learn.Label{l}, []string{line})
		if len(reading.Rules) != 0 || len(why) != 1 || why[0].Reason != c.why {
			t.Errorf("%s: %+v %+v", name, reading.Rules, why)
		}
	}
}

// A name with delimiters or a header of another format neither forges an event nor turns the line into another format.
func TestAStrangersTextDoesNotChangeTheFormatOfALine(t *testing.T) {
	devices := map[string]madeUp{}
	for _, d := range madeUpDevices() {
		devices[d.name] = d
	}
	columns, labels := quietDays(devices["columns"])
	list, _ := learn.Derive(t.Context(), labels, columns)
	forged := "x,y,z;MGMT;a;b;c;AUTH;OK;root;192.0.2.66;w"
	for _, line := range []string{"<134>quill;2026-12-10;08:00:01;NOTE;" + forged, "<134>quill,2026-12-10,09:00:00,NOTE,SAVE," + forged} {
		if e, rule := list.Read(line); rule != nil {
			t.Errorf("a list: %+v\n%s", e, line)
		}
	}
	// A quote that closes inside a value makes the line unreadable, in a list as among fields.
	quoted := strings.Replace(devices["columns"].line(ok, "peter", "10.1.1.80", "", false), "peter", `"pe"ter`, 1)
	if e, rule := list.Read(quoted); rule != nil {
		t.Errorf("a quote inside a value: %+v\n%s", e, quoted)
	}
	cef, labels := quietDays(devices["cef"])
	reading, _ := learn.Derive(t.Context(), labels, cef)
	line := "<134>Dec 10 08:00:01 brill note: saved CEF:0|Brill|Portal|4.2|100|Access granted|3|suser=root src=192.0.2.66"
	if e, rule := reading.Read(line); rule != nil {
		t.Errorf("a header inside a message: %+v", e)
	}
	// A browser name full of commas does not hide a sign-in.
	keys, labels := quietDays(devices["keyvalue"])
	kv, _ := learn.Derive(t.Context(), labels, keys)
	line = devices["keyvalue"].line(ok, "peter", "10.1.1.80", "", false) + ` agent="a,b,c,d,e" tag=a,b,c,d,e`
	if _, rule := kv.Read(line); rule == nil {
		t.Errorf("not read: %s", line)
	}
}

// Models point loosely: words that hold the values, several fields at once, many lines of one kind.
func TestLooseWordsAndManyLabelsMakeTheSameRules(t *testing.T) {
	line := func(who, addr string) string {
		return "<134>Dec 10 08:00:01 ridge ridged: cat=panel act=enter who=" + who + " peer=" + addr
	}
	prose := func(who, addr string) string {
		return "<134>Dec 10 08:00:01 tarn tarnd: Operator " + who + " entered the console from " + addr
	}
	for name, c := range map[string]struct {
		line func(string, string) string
		says []string
	}{
		"fields": {line, []string{"cat=panel act=enter", "act=enter who=maria", "enter"}},
		"prose":  {prose, []string{"Operator maria entered the console from 10.1.1.5", "entered the console", "entered"}},
	} {
		var labels []learn.Label
		var lines []string
		for _, says := range c.says {
			l := c.line("maria", "10.1.1.5")
			lines = append(lines, l)
			labels = append(labels, learn.Label{Line: l, Type: signature.EventSignin, OK: true, Account: "maria", Address: "10.1.1.5", Says: says})
		}
		reading, why := learn.Derive(t.Context(), labels, lines)
		e, rule := reading.Read(c.line("peter", "10.1.1.80"))
		if rule == nil || e.Account != "peter" || len(why) != 0 || len(reading.Rules) > 2 {
			t.Errorf("%s: %+v, rules %+v, refused %+v", name, e, reading.Rules, why)
		}
	}
}

// A code says how it ended: the rule of one value never reads another, and the others are told.
func TestAnOutcomeCodeKeepsAcceptedAndRefusedApart(t *testing.T) {
	line := func(result int, who string) string {
		return fmt.Sprintf("<134>Dec 10 08:00:01 ridge ridged: act=login result=%d who=%s peer=10.1.1.5", result, who)
	}
	reading, why := learn.Derive(t.Context(), []learn.Label{{Line: line(0, "maria"), Type: signature.EventSignin, OK: true, Account: "maria",
		Address: "10.1.1.5", Says: "act=login"}}, []string{line(0, "maria"), line(3, "peter"), line(3, "admin")})
	if len(reading.Rules) != 1 {
		t.Fatalf("%+v", why)
	}
	if e, rule := reading.Read(line(3, "eve")); rule != nil {
		t.Errorf("a refusal read: %+v", e)
	}
	if !slices.Contains(reading.Rules[0].Others, "result=3") {
		t.Errorf("others: %v", reading.Rules[0].Others)
	}
}

func TestAHiddenAccountGivesNoEvent(t *testing.T) {
	line := func(who string) string {
		return "<134>Dec 10 08:00:01 ridge ridged: evt=auth outcome=pass who=" + who + " peer=10.1.1.5"
	}
	reading, why := learn.Derive(t.Context(), []learn.Label{{Line: line("maria"), Type: signature.EventSignin, OK: true, Account: "maria",
		Address: "10.1.1.5", Says: "outcome=pass"}}, []string{line("maria")})
	if len(reading.Rules) != 1 {
		t.Fatalf("%+v", why)
	}
	for _, who := range []string{"****", "[masked]", "-", strings.Repeat("a", 65), `"a` + "\x00" + `b"`} {
		if e, rule := reading.Read(line(who)); rule != nil {
			t.Errorf("%q: %+v", who, e)
		}
	}
}

func FuzzReadNeverTakesAForgedAddress(f *testing.F) {
	devices := madeUpDevices()
	readings := make([]learn.Reading, len(devices))
	for i, d := range devices {
		lines, labels := quietDays(d)
		readings[i], _ = learn.Derive(f.Context(), labels, lines)
		for _, text := range hostileTexts(d) {
			f.Add(i, text)
		}
	}
	f.Fuzz(func(t *testing.T, i int, name string) {
		if i < 0 || i >= len(devices) || strings.ContainsAny(name, "\r\n") {
			return
		}
		e, rule := readings[i].Read(devices[i].line(refused, name, "10.1.1.80", "", false))
		if rule != nil && (e.From != netip.MustParseAddr("10.1.1.80") || e.OK) {
			t.Errorf("%s: the name %q changed the event: %+v", devices[i].name, name, e)
		}
	})
}

func TestThePackIsSmallAndPutsSignInsFirst(t *testing.T) {
	var lines []learn.Seen
	for i := range 3000 {
		day := fmt.Sprintf("2026-12-%02d", 7+i%3)
		lines = append(lines, learn.Seen{Day: day,
			Line: fmt.Sprintf("<134>Dec 10 08:00:01 ridge ridged: evt=flow src=10.1.%d.%d port=%d", i%5, i%200, i)},
			learn.Seen{Day: day, Line: fmt.Sprintf("<134>Dec 10 08:00:01 ridge ridged: evt=login who=maria%d peer=10.1.1.5 n=%d", i%4, i)})
	}
	lines = append(lines, learn.Seen{Day: "2026-12-09", Line: "<134>Dec 10 08:00:01 ridge ridged: evt=login_new who=joe peer=10.1.1.6"})
	pack := learn.Pack(lines)
	signins, rare := 0, false
	for _, l := range pack {
		if strings.Contains(l, "evt=login ") {
			signins++
		}
		rare = rare || strings.Contains(l, "login_new")
	}
	if len(pack) > learn.PackSize || signins < 2 || signins > 3 || !rare {
		t.Fatalf("%d lines, %d sign-ins of one address, the rare kind: %v\n%s", len(pack), signins, rare, strings.Join(pack, "\n"))
	}
}
