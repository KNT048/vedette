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
	object := quoted(r.Object)
	if object == "" {
		object = "an unnamed one"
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
		if r.Listed.Blocked {
			did = " tried to reach (blocked) "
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
		verb = "added the account " + object
	case signature.EventAccountRights:
		switch r.Action {
		case signature.ActionGranted:
			verb = "gave administrator rights to " + object
		case signature.ActionReset:
			verb = "set a new password for " + object
		case signature.ActionRemoved:
			verb = "removed the account " + object
		case signature.ActionRoot:
			verb = "became administrator and ran " + object
		default:
			verb = "changed the account " + object
		}
	case signature.EventSettings:
		verb = "changed settings"
	case signature.EventAccessOpened:
		verb = "opened new access"
	case signature.EventConfigExported:
		verb = "downloaded the settings"
	case signature.EventLoggingOff:
		switch r.Action {
		case signature.ActionCleared:
			verb = "deleted the logs"
		case signature.ActionRemoved:
			verb = "removed a log server"
		case signature.ActionAdded:
			verb = "added a log server"
		case signature.ActionChanged:
			verb = "changed where logs go"
		default:
			verb = "switched off logging"
		}
	case signature.EventMgmtChanged:
		verb = "changed DNS or remote management"
	case signature.EventScriptAdded:
		verb = "added a scheduled job"
	case signature.EventServiceAdded:
		verb = "installed the service " + object
	case signature.EventVMOff:
		verb = "stopped the virtual machine " + object
	case signature.EventSnapshotRemoved:
		verb = "removed a snapshot of " + object
	case signature.EventBackupDeleted:
		verb = "deleted a backup or snapshot"
		if r.Object != "" {
			verb += " (" + object + ")"
		}
	default:
		return ""
	}
	if from == "" {
		note += " (address not in the line)"
	}
	return cut(who+from+" "+verb+on+times+note, 300)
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
