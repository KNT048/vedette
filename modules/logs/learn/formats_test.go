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
	// lost are acts that are not read after the update: the words of the line do not say how they ended, and it has something new.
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
			lost: map[string]bool{ok: true},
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
			lost: map[string]bool{added: true},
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
							if !updated || !d.lost[act] {
								t.Errorf("not read (updated %v): %s", updated, line)
							}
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
		return "<133>Dec 10 08:00:01 tarn tarnd[88]: Operator " + who + " logged in from 192.0.2.7 over TLS" + tail
	}
	reading, why := learn.Derive(t.Context(), []learn.Label{{Line: line("maria", ""), Type: signature.EventSignin, OK: true, Account: "maria",
		Address: "192.0.2.7", Says: "logged in"}}, []string{line("maria", ""), line("tom", "")})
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
		Address: "192.0.2.7", Says: "logged in"}}, []string{line("maria", "")}); len(got.Rules) != 0 {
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

// oneSided is a device whose words say that somebody signed in or tried to, and something else in the line how it ended.
type oneSided struct {
	name, says string
	good       func(who, addr string, n int) string
	bad        []string // what a refused one looks like: %s who, %s from where
}

func oneSidedDevices() []oneSided {
	head := "<134>Dec 10 08:00:01 ridge ridged: "
	return []oneSided{
		{"fields", "login", func(who, addr string, n int) string {
			return fmt.Sprintf("%slogin user=%s src=%s id=%d", head, who, addr, 40000+n*17)
		}, []string{
			head + `login user=%s src=%s id=41007 reason="invalid password"`, head + `login user=%s src=%s id=41007 msg="authentication failed"`,
			head + `login user=%s src=%s id=41007 auth_status=1`, head + `login user=%s src=%s id=41007 ret=5`, head + `login user=%s src=%s id=41007 left=4`,
			head + `login user=%s src=%s id=41007 denied`, head + `login user=%s src=%s id=41007 KO`, head + `login user=%s src=%s`,
			head + `login user=%s src=%s id=41007 - unauthorized`, head + `login user=%s src=%s id=- `, head + `login user=%s src=%s id=41007 note="mot de passe incorrect"`,
		}},
		{"a code", "login", func(who, addr string, n int) string {
			return fmt.Sprintf("%slogin user=%s src=%s x=0 port=%d", head, who, addr, 50000+n*31)
		}, []string{head + `login user=%s src=%s x=7 port=51007`, head + `login user=%s src=%s x=1042 port=51007`}},
		{"a level", "login", func(who, addr string, _ int) string {
			return head + "level=info event=login user=" + who + " src=" + addr
		}, []string{head + "level=warning event=login user=%s src=%s", head + "level=alert event=login user=%s src=%s"}},
		{"json", `"event":"login"`, func(who, addr string, n int) string {
			return fmt.Sprintf(`{"ts":%d,"event":"login","user":%q,"ip":%q}`, 1781000000+n, who, addr)
		}, []string{
			`{"ts":1781000009,"event":"login","user":"%s","ip":"%s","error_message":"wrong password"}`,
			`{"ts":1781000009,"event":"login","user":"%s","ip":"%s","errors":["wrong password"]}`,
			`{"ts":1781000009,"event":"login","user":"%s","ip":"%s","granted":false}`,
			`{"ts":1781000009,"event":"login","user":"%s","ip":"%s","detail":{"tries":3}}`,
		}},
		{"json, a flag", `"event":"login"`, func(who, addr string, n int) string {
			return fmt.Sprintf(`{"ts":%d,"event":"login","user":%q,"ip":%q,"mfa":true,"denied":false}`, 1781000000+n, who, addr)
		}, []string{
			`{"ts":1781000009,"event":"login","user":"%s","ip":"%s","mfa":true,"denied":true}`,
			`{"ts":1781000009,"event":"login","user":"%s","ip":"%s","mfa":false,"denied":false}`,
		}},
		{"list", "AUTH", func(who, addr string, n int) string {
			return fmt.Sprintf("<134>quill,2026-12-10,08:00:%02d,AUTH,0,%s,%s,web", n%60, who, addr)
		}, []string{"<134>quill,2026-12-10,08:00:09,AUTH,1,%s,%s,web", "<134>quill,2026-12-10,08:00:09,AUTH,12,%s,%s,web", "<134>quill,2026-12-10,08:00:09,AUTH,0,%s,%s,-"}},
		{"prose", "Login", func(who, addr string, n int) string {
			return fmt.Sprintf("%sLogin of %s from %s port %d", head, who, addr, 51000+n*7)
		}, []string{
			head + "Login of %s from %s port 51007: bad credentials", head + "Login of %s from %s port 51007 - unauthorized", head + "Login of %s from %s port 51007 KO",
			head + "Login of %s from %s port 51007 (abgelehnt)", head + "Login of %s from %s", head + "Login of %s from %s port 51007, second factor missing",
			head + "Login of %s from %s port 51007 result=7", head + "Login of %s from %s port 51007 success=0", head + "Login of %s from %s port 51007 left=2",
		}},
		{"prose, a code", "Login", func(who, addr string, n int) string {
			return fmt.Sprintf("%sLogin of %s from %s port %d result 0", head, who, addr, 51000+n*7)
		}, []string{head + "Login of %s from %s port 51007 result 7", head + "Login of %s from %s port 51007 result 12"}},
		{"cef", "Login", func(who, addr string, _ int) string {
			return "<134>CEF:0|Brill|Portal|4.2|100|Login|3|suser=" + who + " src=" + addr + " cs1Label=how cs1=web"
		}, []string{
			"<134>CEF:0|Brill|Portal|4.2|100|Login|7|suser=%s src=%s cs1Label=how cs1=web", "<134>CEF:0|Brill|Portal|4.2|101|Login|3|suser=%s src=%s cs1Label=how cs1=web",
			"<134>CEF:0|Brill|Portal|4.2|100|Login|3|suser=%s src=%s cs1Label=how cs1=web msg=bad pin", "<134>CEF:0|Brill|Portal|4.2|100|Login|3|suser=%s src=%s cs1Label=how cs1=web cs2Label=why cs2=pin",
		}},
		{"colons", "login", func(who, addr string, _ int) string {
			return head + "evt: login usr: " + who + " src: " + addr + " how: web"
		}, []string{head + "evt: login usr: %s src: %s how: web why: pin", head + "evt: login usr: %s src: %s how: web, turned away"}},
	}
}

// Only one side of a device was labelled, in words that do not say how it ended: a line that ended the other way is never read as that side,
// whether or not such lines were among those the rule was made from.
func TestASideThatWasNotLabelledIsNotReadAsTheOther(t *testing.T) {
	for _, d := range oneSidedDevices() {
		for _, labelled := range []bool{true, false} { // the accepted ones, the refused ones
			for _, bad := range d.bad {
				write := map[bool]func(who, addr string, n int) string{true: d.good, false: func(who, addr string, n int) string {
					return strings.ReplaceAll(fmt.Sprintf(bad, who, addr), "1007", fmt.Sprint(1000+n*13)) // each line has its own port or number
				}}
				for _, known := range []bool{false, true} {
					var lines []string
					var labels []learn.Label
					for i, p := range people {
						line := write[labelled](p.name, p.addr, i)
						lines = append(lines, line)
						if i < 2 {
							labels = append(labels, learn.Label{Line: line, Type: signature.EventSignin, OK: labelled, Account: p.name, Address: p.addr, Says: d.says})
						}
						if known {
							lines = append(lines, write[!labelled]("other"+p.name, p.addr, i+20))
						}
					}
					reading, _ := learn.Derive(t.Context(), labels, lines)
					line := write[!labelled]("root", "203.0.113.50", 77)
					if e, rule := reading.Read(line); rule != nil && e.OK == labelled {
						t.Errorf("%s: read as accepted %v (such lines known %v): %s", d.name, e.OK, known, line)
					}
					if same := write[labelled]("root", "203.0.113.50", 78); labelled {
						if _, rule := reading.Read(same); rule == nil {
							t.Errorf("%s: not read (such lines known %v): %s", d.name, known, same)
						}
					}
				}
			}
		}
	}
}

// That the refused ones begin otherwise does not say that all the others got in.
func TestASentenceIsReadAsAcceptedOnlyAsFarAsItWasSeen(t *testing.T) {
	for _, good := range []string{"Login of", "Accepted login of"} {
		line := func(what, who, addr string) string {
			return "<134>Dec 10 08:00:01 ridge ridged: " + what + " " + who + " from " + addr + " via web"
		}
		labels := []learn.Label{
			{Line: line(good, "maria", "10.1.1.5"), Type: signature.EventSignin, OK: true, Account: "maria", Address: "10.1.1.5", Says: good},
			{Line: line("Failed login of", "tom", "10.1.1.6"), Type: signature.EventSignin, Account: "tom", Address: "10.1.1.6", Says: "Failed login"},
		}
		reading, why := learn.Derive(t.Context(), labels, []string{labels[0].Line, labels[1].Line})
		for _, tail := range []string{": second factor pending", ": one-time code required", " success=0", " status=401", " reason=2fa", ": account locked"} {
			if e, rule := reading.Read(line(good, "root", "203.0.113.50") + tail); rule != nil {
				t.Errorf("%s: read as accepted %v: %s", good, e.OK, tail)
			}
		}
		for _, tail := range []string{" abgelehnt", " code 7", " mfa=later"} { // "Accepted" says it by itself
			if _, rule := reading.Read(line(good, "root", "203.0.113.50") + tail); (rule != nil) != strings.HasPrefix(good, "Accepted") {
				t.Errorf("%s: read %v: %s", good, rule != nil, tail)
			}
		}
		if e, rule := reading.Read(line(good, "root", "203.0.113.50")); rule == nil || !e.OK {
			t.Errorf("%s: not read (%v)", good, why)
		}
	}
}

// A line that is nearly one the rules read is told apart from all others: it is what the source is learned again for.
func TestLookSaysWhatIsNearlyRead(t *testing.T) {
	head := "<134>Dec 10 08:00:01 gate authd: "
	at := func(line, says string) learn.Label {
		return learn.Label{Line: line, Type: signature.EventSignin, OK: true, Account: "maria", Address: "10.1.1.5", Says: says}
	}
	for _, c := range []struct {
		label         learn.Label
		nearly, other []string
	}{
		{at(`{"event":"auth","status":200,"user":"maria","ip":"10.1.1.5"}`, `"status":200`),
			[]string{`{"event":"auth","status":401,"user":"root","ip":"203.0.113.50"}`, `{"event":"auth","status":200,"error":"late","user":"root","ip":"203.0.113.50"}`},
			[]string{`{"event":"flow","bytes":7,"src":"10.1.1.5"}`, `{"event":"auth","status":401,"user":"","ip":"203.0.113.50"}`, `not a line`}},
		{at(head+"login user=maria src=10.1.1.5 rc=0", "rc=0"),
			[]string{head + "login user=root src=203.0.113.50 rc=3", head + "login user=root src=203.0.113.50 rc=0 denied"},
			[]string{head + "logout user=root rc=0", head + "fan rpm=2100"}},
		{at(head+"Login of maria from 10.1.1.5 result 0", "Login of"),
			[]string{head + "Login of root from 203.0.113.50 result 7", head + "Login of root from 203.0.113.50 result 0 (late)"},
			[]string{head + "Logout of root from 203.0.113.50", head + "Fan 0 at 2100 rpm"}},
	} {
		reading, why := learn.Derive(t.Context(), []learn.Label{c.label}, []string{c.label.Line})
		if _, rule, differs := reading.Look(c.label.Line); rule == nil || differs != "" {
			t.Errorf("not read: %s %v", c.label.Line, why)
		}
		had := map[string]bool{}
		for _, line := range c.nearly {
			_, rule, differs := reading.Look(line)
			if rule != nil || differs == "" || had[differs] {
				t.Errorf("read %v, differs in %q: %s", rule != nil, differs, line)
			}
			had[differs] = true
		}
		for _, line := range c.other {
			if _, rule, differs := reading.Look(line); rule != nil || differs != "" {
				t.Errorf("read %v, differs in %q: %s", rule != nil, differs, line)
			}
		}
	}
}

// A number each request has of its own says nothing: one example is enough to know it by its name.
func TestANumberOfTheRequestDoesNotStopARule(t *testing.T) {
	for _, name := range []string{"reqid", "request_id", "conn", "sessionId", "txn"} {
		line := func(who, addr string, n int) string {
			return fmt.Sprintf("<134>Dec 10 08:00:01 gate authd: login user=%s src=%s %s=%d", who, addr, name, n)
		}
		label := learn.Label{Line: line("maria", "10.1.1.5", 471), Type: signature.EventSignin, OK: true, Account: "maria", Address: "10.1.1.5", Says: "login"}
		reading, why := learn.Derive(t.Context(), []learn.Label{label}, []string{label.Line})
		if e, rule := reading.Read(line("root", "203.0.113.50", 472)); rule == nil || !e.OK {
			t.Errorf("%s: not read (%v)", name, why)
		}
	}
}

// One refused sign-in, as a person tries it, is enough: what differs from line to line is known from the lines around it.
func TestOneTryIsEnough(t *testing.T) {
	line := func(who, addr, rc string, n int) string {
		return fmt.Sprintf("<134>Dec 10 08:00:01 gate authd: session user=%s peer=%s x=%s id=%d", who, addr, rc, 4000+n*13)
	}
	var lines []string
	for i, p := range people {
		lines = append(lines, line(p.name, p.addr, "0", i))
	}
	tried := line("maria", "10.1.1.5", "3", 40)
	lines = append(lines, tried)
	reading, why := learn.Derive(t.Context(), []learn.Label{
		{Line: tried, Type: signature.EventSignin, Account: "maria", Address: "10.1.1.5", Says: "x=3"},
		{Line: lines[0], Type: signature.EventSignin, OK: true, Account: "maria", Address: "10.1.1.5", Says: "x=0"},
	}, lines)
	for rc, want := range map[string]string{"3": "refused", "0": "accepted", "5": "nothing"} {
		e, rule := reading.Read(line("root", "203.0.113.50", rc, 90))
		got := "nothing"
		if rule != nil {
			got = map[bool]string{true: "accepted", false: "refused"}[e.OK]
		}
		if got != want {
			t.Errorf("x=%s: %s, want %s (%v)", rc, got, want, why)
		}
	}
}

// A line says when it was written, in words too: a rule learned on a Thursday morning in December reads on, on a Friday afternoon in January.
func TestARuleReadsOnInAnotherMonth(t *testing.T) {
	for name, write := range map[string]func(when, who, addr string) string{
		"a sentence": func(when, who, addr string) string {
			return "<134>gate authd: " + when + " Login of " + who + " from " + addr
		},
		"behind the sentence": func(when, who, addr string) string {
			return "<134>gate authd: Login of " + who + " from " + addr + " at " + when
		},
		"a field": func(when, who, addr string) string {
			return "<134>gate authd: do=Login seen=\"" + when + "\" user=" + who + " src=" + addr
		},
		"beside fields": func(when, who, addr string) string {
			return "<134>gate authd: " + when + " do=Login user=" + who + " src=" + addr
		},
		"a list": func(when, who, addr string) string {
			return "<134>gate|" + when + "|Login|" + who + "|" + addr + "|web"
		},
		"in words that say it": func(when, who, addr string) string {
			return "<134>gate authd: " + when + " Accepted login of " + who + " from " + addr
		},
	} {
		var lines []string
		var labels []learn.Label
		for i, p := range people {
			line := write(fmt.Sprintf("Thu Dec 10 2026 08:%02d:01 AM", i), p.name, p.addr)
			lines = append(lines, line)
			labels = append(labels, learn.Label{Line: line, Type: signature.EventSignin, OK: true, Account: p.name, Address: p.addr, Says: "Login"})
		}
		if strings.Contains(lines[0], "Accepted") {
			for i := range labels {
				labels[i].Says = "Accepted login"
			}
		}
		reading, why := learn.Derive(t.Context(), labels[:3], lines)
		line := write("Fri Jan 1 2027 04:30:59 PM", "root", "203.0.113.50")
		if e, rule := reading.Read(line); rule == nil || e.Account != "root" || !e.OK {
			t.Errorf("%s: not read in January: %s\n%+v %v", name, line, reading.Rules, why)
		}
	}
}
