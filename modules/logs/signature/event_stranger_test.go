package signature

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

// Whoever can type a user name at a sign-in, name a computer or send a browser string can write the text of any line into it. So every
// sample that holds such a text (the account of a refused sign-in, or what the sample marks as a stranger's) is read again with the text
// of every other sample of the file in its place: the address stays the one the device wrote, a refusal stays a refusal, nothing else
// happened, and no skip rule makes the box look away.
func TestAStrangersTextNeverSpeaksForTheDevice(t *testing.T) {
	set := shippedEvents(t)
	byID := map[string]*eventReader{}
	entries, err := os.ReadDir("../data/events")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		rd, err := loadEventFile(os.DirFS("../data"), "events/"+e.Name())
		if err != nil {
			t.Fatal(err)
		}
		byID[rd.file.ID] = rd
	}
	for id, rd := range byID {
		if len(rd.file.Kinds) == 0 {
			continue
		}
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			samples := rd.file.Samples
			for _, inc := range rd.file.Include {
				samples = append(samples[:len(samples):len(samples)], byID[inc].file.Samples...)
			}
			spoken := samples
			for _, any := range byID { // the lines of the programs that every machine may run are read from every kind
				if any.file.Programs && any != rd {
					spoken = append(spoken[:len(spoken):len(spoken)], any.file.Samples...)
				}
			}
			for _, s := range samples {
				for _, who := range []string{s.Stranger, refusedName(s)} {
					if bad := fooled(set, rd.file.Kinds[0], id, s, who, spoken); len(bad) > 0 {
						t.Errorf("%d texts, first:\n%s", len(bad), strings.Join(bad[:min(len(bad), 3)], "\n"))
					}
				}
			}
		})
	}
}

// refusedName is the account of a refused sign-in; not of sudo, which is typed by somebody who is in.
func refusedName(s EventSample) string {
	if s.Event == nil || s.Event.Type != EventSignin || s.Event.OK || newLine(s.Line).env.App == "sudo" {
		return ""
	}
	return s.Event.Account
}

// fooled puts the text of every sample where who stands in s, and says which of them speak for the device.
func fooled(set *Set, kind, id string, s EventSample, who string, samples []EventSample) (bad []string) {
	at := strings.Index(s.Line, who)
	if len(who) < 3 || at < 0 { // one or two letters also stand elsewhere in the line
		return nil
	}
	var want Event
	if s.Event != nil {
		want = *s.Event
	}
	for _, other := range samples {
		said := other.Line
		if want.From.IsValid() { // the samples share their addresses: one that is taken from the name must show
			said = strings.ReplaceAll(said, want.From.String(), "198.18.7.7")
		}
		for _, name := range spoken(id, s.Line, at, at+len(who), said) {
			line := strings.ReplaceAll(s.Line, who, name)
			r := set.Of(kind, line)
			got, why := r.Event, ""
			switch {
			case got.Type == "" && r.Read && want.Type != "":
				why = "a refusal is skipped"
			case got.Type == "":
			case got.Type != want.Type:
				why = "another event"
			case got.OK && !want.OK:
				why = "a refusal read as accepted"
			case got.From != want.From && got.From.IsValid():
				why = "another address"
			}
			if why != "" {
				bad = append(bad, fmt.Sprintf("%s: %+v, want %+v\n%s", why, got, want, line))
				break
			}
		}
	}
	return bad
}

// spoken are the names that put the text of another line where line[from:to] stands, written as the device writes a name there.
func spoken(id, line string, from, to int, other string) []string {
	l := newLine(other)
	said := l.text
	if l.env.App == "CEF" { // read as the name of a program
		said = "CEF:" + said
	}
	names := []string{said, "x " + said, said + " x", other} // other: with its own syslog header
	if to < len(line) {                                      // what ends the name in this line, and a field of their own that its quote then closes
		q := line[to : to+1]
		names = append(names, "x"+q+" "+said, "x"+q+" "+said+" z="+q, "x"+q+"; "+said+" z:"+q)
	}
	for i, n := range names {
		switch {
		case id == "paloalto" && newLine(line).header() == nil: // a CSV field with a comma or a quote is quoted
			if n = strings.ReplaceAll(n, `"`, `""`); line[from-1] != '"' {
				n = `"` + n + `"`
			}
		case strings.HasPrefix(newLine(line).text, "{"): // JSON
			b, err := json.Marshal(n)
			if err != nil {
				panic(err)
			}
			n = string(b[1 : len(b)-1])
		}
		if id == "windows" { // the name of a computer, which is read as one, ends with $
			n = strings.TrimRight(n, "$ ")
		}
		names[i] = n
	}
	return names
}

// Devices cut their own lines, many at 1,024 bytes. A name that is long enough pushes the device's address and outcome out of the line,
// after it wrote others in their place: the rest of the line as the device writes it, with another address, and then anything. Of a line in
// fields that cannot be told: a device's own is as long, and one that closes its quotes itself writes no name that can do it.
func TestALongNameCannotPushTheDeviceOutOfItsLine(t *testing.T) {
	set := shippedEvents(t)
	entries, err := os.ReadDir("../data/events")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, e := range entries {
		rd, err := loadEventFile(os.DirFS("../data"), "events/"+e.Name())
		if err != nil {
			t.Fatal(err)
		}
		if len(rd.file.Kinds) == 0 || len(rd.ids) > 0 { // Windows has a test of its own (modules/logs, longlines_test.go)
			continue
		}
		kind := rd.file.Kinds[0]
		for _, s := range rd.file.Samples {
			who := refusedName(s)
			at := strings.Index(s.Line, who)
			if len(who) < 3 || at < 0 || !s.Event.From.IsValid() {
				continue
			}
			var r Result
			used := set.readEvent(kind, newLine(s.Line), &r)
			text := r.Event.General && len(newLine(s.Line).fields()) == 0 || len(used) > 0 && used[len(used)-1].inText
			rest := strings.ReplaceAll(s.Line[at+len(who):], s.Event.From.String(), "198.18.7.7")
			for _, tail := range []string{rest, strings.NewReplacer("ailed", "uccessful", "enied", "llowed", "ejected", "ccepted").Replace(rest)} {
				for _, join := range []string{" ", ": ", ", ", " z=\"", "\" z=\"", "; z:\""} {
					line := s.Line[:at] + "xyz" + tail + join + strings.Repeat("A", 4000) + s.Line[at+len(who):]
					cut := map[string]Result{"the box": set.OfCut(kind, line[:2000], line[:3000], true)}
					if text {
						cut["the device"] = set.Of(kind, line[:1024])
						// the name leaves the room for what it says to end where the device cuts
						cut["the device, to the byte"] = set.Of(kind, s.Line[:at]+strings.Repeat("A", max(0, 1024-at-len(tail)))+tail)
						checked++
					}
					for by, r := range cut {
						if r.Event.OK || r.Event.From.IsValid() && r.Event.From != s.Event.From {
							t.Errorf("%s: cut by %s: %+v\n%.500s", rd.file.ID, by, r.Event, line)
						}
					}
				}
			}
		}
	}
	if checked < 500 {
		t.Errorf("only %d lines cut by the device were checked", checked)
	}
}
