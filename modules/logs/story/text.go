package story

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/knt048/vedette/modules/logs/signature"
)

// StepText is the one sentence that says what a row is: the diary and the incident use the same words. It is built from the fields only,
// never from a raw line.
func StepText(r Row, n Names) string {
	on := " on " + sourceName(n, r.SourceID)
	who := quoted(r.Account)
	if who == "" {
		who = "Someone"
	}
	from := ""
	if r.From.IsValid() {
		from = " from " + addrName(n, r.From)
	}
	times := ""
	if r.Count > 1 {
		times = " (" + strconv.Itoa(r.Count) + " times)"
	}
	note := ""
	if r.Copy {
		note = " (reported by the standby unit only)"
	}
	var verb string
	switch r.Type {
	case RowNoticed:
		return noticedText(r, n)
	case signature.EventSignin:
		if !r.OK {
			return refusedText(r, from, on)
		}
		as := map[string]string{signature.ClassAdmin: " (administrator)", signature.ClassVPN: " (VPN)", signature.ClassServer: " (server)"}[r.Class]
		return cut(who+" signed in"+from+on+as+times, 300)
	case RowScan:
		return cut(addrName(n, r.From)+" tried "+strconv.Itoa(r.Targets)+" devices inside the network, seen"+on, 300)
	case RowListed:
		if r.Listed == nil {
			return ""
		}
		did := " connected to "
		switch {
		case r.Listed.Blocked:
			did = " tried to reach (blocked) "
		case r.Listed.LookedUp:
			did = " looked up "
		}
		return cut(addrName(n, r.From)+did+clean(r.Listed.Dest, 120)+", listed by "+clean(r.Listed.Lists, 120)+times, 300)
	case RowReport:
		return cut("You said this was not you: "+who+from+on, 300)
	case RowAnswer:
		by := "Somebody"
		if r.Answer != nil && r.Answer.By != "" {
			by = clean(r.Answer.By, 64)
		}
		if r.Answer != nil && r.Answer.Value == AnswerNo {
			return cut(by+" answered: no, this was not us", 300)
		}
		return cut(by+" answered: yes, this was us", 300)
	case RowLearned:
		return cut("Sign-ins"+on+" have been read long enough to know what is usual", 300)
	case signature.EventSignout:
		return cut(who+" signed out"+from+on, 300)
	case signature.EventSession:
		return cut(who+" got the office address "+addrName(n, r.Assigned)+" through the VPN"+on, 300)
	case signature.EventAccountAdded:
		verb = "added " + thing("the account", "an account", r.Object)
	case signature.EventAccountRights:
		switch r.Action {
		case signature.ActionGranted:
			verb = "gave administrator rights to " + thing("", "an account", r.Object)
		case signature.ActionReset:
			verb = "set a new password for " + thing("", "an account", r.Object)
		case signature.ActionRemoved:
			verb = "removed " + thing("the account", "an account", r.Object)
		case signature.ActionRoot:
			verb = "ran a command as administrator"
		default:
			verb = "changed " + thing("the account", "an account", r.Object)
		}
	case signature.EventServiceAdded:
		verb = "installed " + thing("the service", "a service", r.Object)
	case signature.EventVMOff:
		verb = "stopped " + thing("the virtual machine", "a virtual machine", r.Object)
	case signature.EventSnapshotRemoved:
		verb = "removed a snapshot"
	case signature.EventBackupDeleted:
		verb = "deleted a backup or snapshot"
		if r.Action == signature.ActionMachine {
			verb = "deleted " + thing("the virtual machine", "a virtual machine", r.Object)
		}
	default:
		if verb = deedOnce(&r); verb == "" {
			return ""
		}
	}
	if from == "" {
		note += " (address not in the line)"
	}
	return cut(who+from+" "+verb+on+times+note, 300)
}

// StepDetail is what exactly was done, as the device wrote it: the setting, the command, the name. It is the text of a stranger, on one
// line, and shown as such; "" when the sentence of StepText says it already, or there is none.
func StepDetail(r Row) string {
	if !isChange(r.Type) || r.Object == "" {
		return ""
	}
	switch r.Type {
	case signature.EventAccountAdded, signature.EventAccountRights, signature.EventServiceAdded, signature.EventVMOff:
		if r.Action != signature.ActionRoot && isPlain(r.Object) {
			return ""
		}
	case signature.EventBackupDeleted:
		if r.Action == signature.ActionMachine && isPlain(r.Object) {
			return ""
		}
	}
	return clean(r.Object, 120)
}

// thing names what something was done to, when its name can stand in a sentence ("the account anna"), else it says only what it is.
func thing(named, unnamed, object string) string {
	if !isPlain(object) {
		return unnamed
	}
	return strings.TrimSpace(named + " " + quoted(object))
}

func isPlain(s string) bool {
	return s != "" && (plainName.MatchString(s) || spacedName.MatchString(s))
}

func refusedText(r Row, from, on string) string {
	s := strconv.Itoa(max(r.Count, 1)) + " wrong password"
	if r.Count > 1 {
		s += "s"
	}
	s += from + on
	tried := r.Tried
	if len(tried) == 0 && r.Account != "" {
		tried = []string{r.Account}
	}
	var names []string
	for _, t := range tried[:min(len(tried), 3)] {
		names = append(names, quoted(t))
	}
	if len(names) > 0 {
		s += " for " + strings.Join(names, ", ")
		if len(tried) > 3 || r.MoreTried {
			s += " and others"
		}
	}
	return cut(s, 300)
}

var (
	plainName  = regexp.MustCompile(`^[\p{L}\p{M}\p{N}_.\-@\\$]+$`)
	spacedName = regexp.MustCompile(`^[\p{L}\p{M}\p{N}_.\-@\\$ ]+$`)
)

// quoted is a name from a log as a sentence can carry it: a name is shown as it is, one with spaces in quotes so that it cannot read as
// words of the sentence, and anything else is not shown.
func quoted(s string) string {
	switch {
	case s == "":
		return ""
	case plainName.MatchString(s):
		return cut(s, 32)
	case spacedName.MatchString(s):
		return `"` + cut(s, 32) + `"`
	}
	return "an unusual name"
}

// clean makes a text of a stranger one plain line.
func clean(s string, most int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	return cut(s, most)
}

// cut shortens a text to most characters.
func cut(s string, most int) string {
	n := 0
	for i := range s {
		if n == most-1 {
			if len([]rune(s[i:])) > 1 {
				return s[:i] + "…"
			}
			return s
		}
		n++
	}
	return s
}

func addrName(n Names, a netip.Addr) string {
	if !a.IsValid() {
		return "an unknown address"
	}
	return clean(n.Name(a), 64)
}

func sourceName(n Names, id string) string {
	if name := n.Source(id).Name; name != "" {
		return clean(name, 64)
	}
	return "a device"
}
