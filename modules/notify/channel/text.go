package channel

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits on untrusted text, applied before any rendering.
const (
	maxTitle  = 200
	maxLine   = 1000
	maxItem   = 320 // a digest line: product, CVE, devices and the finding's reasons line
	maxItems  = 20
	maxDevice = 200
)

// MaxApprovalWhat is how much of an approval message the text of the change may take (runes); the title, the question and the link
// keep a Telegram message under its 4096 characters.
const MaxApprovalWhat = 3000

// clean makes untrusted text safe to print: invalid UTF-8 becomes U+FFFD,
// control characters and Unicode format characters (bidi overrides, zero-width
// marks) are dropped, tabs become spaces, and line separators become "\n" when
// multiline is true or a space otherwise.
func clean(s string, multiline bool) string {
	s = strings.ToValidUTF8(s, "�")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == ' ' || r == ' ' || r == '\u0085':
			if multiline {
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
		case r == '\t':
			b.WriteByte(' ')
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == '￾', r == '￿':
			// dropped
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Line cleans untrusted text into one line of at most n runes with the cleaner the adapters use (control and bidi
// characters dropped, line breaks become spaces, ends trimmed).
func Line(s string, n int) string { return truncRunes(strings.TrimSpace(clean(s, false)), n) }

// truncRunes cuts s to at most n runes, ending with an ellipsis when it cut.
func truncRunes(s string, n int) string {
	if n <= 0 || utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

// norm returns a copy of m with every text field cleaned and size-limited. It is
// the only way adapters read the fields.
func (m Message) norm() Message {
	one := func(s string, n int) string { return truncRunes(strings.TrimSpace(clean(s, false)), n) }
	multi := func(s string, n int) string { return truncRunes(strings.TrimSpace(clean(s, true)), n) }
	what := maxLine
	if m.Kind == "approval" {
		what = MaxApprovalWhat // an approver reads the whole change before deciding
	}
	out := Message{
		ID:           one(m.ID, 100),
		Kind:         one(m.Kind, 30),
		Severity:     m.Severity,
		Title:        one(m.Title, maxTitle),
		Device:       one(m.Device, maxDevice),
		What:         multi(m.What, what),
		Action:       multi(m.Action, maxLine),
		Link:         m.Link,
		IncidentKind: one(m.IncidentKind, 30),
		Incident:     one(m.Incident, 100),
		Resolved:     m.Resolved,
		Updated:      m.Updated,
		Doc:          m.Doc, // cleaned and escaped when it is rendered
	}
	for i, d := range m.Devices {
		if i == maxItems {
			break
		}
		if d.Name = one(d.Name, maxDevice); d.Name != "" {
			out.Devices = append(out.Devices, DeviceRef{ID: one(d.ID, 96), Name: d.Name})
		}
	}
	out.More = min(max(m.More, 0), 1_000_000)
	for i, it := range m.Items {
		if i == maxItems {
			out.More += len(m.Items) - maxItems
			break
		}
		if it = one(it, maxItem); it != "" {
			out.Items = append(out.Items, it)
		}
	}
	return out
}

// moreLine is the line after the listed items when some are not listed; "" when all are.
func (m Message) moreLine() string {
	if m.More <= 0 {
		return ""
	}
	return fmt.Sprintf("and %d more: open Vedette to see them all", m.More)
}

// fitItems drops whole Items lines from the end of m until render(m) is at most limit runes, counting each in More, so the text an
// adapter cuts to its limit never ends in half a line and its "and N more" line stays true. m must be normalised.
func fitItems(m Message, limit int, render func(Message) string) Message {
	for len(m.Items) > 0 && utf8.RuneCountInString(render(m)) > limit {
		m.Items = m.Items[: len(m.Items)-1 : len(m.Items)-1]
		m.More++
	}
	return m
}

// chatText is the plain text of a chat channel with a limit (Telegram, Zalo): feed text defanged, whole item lines dropped until it
// fits, then fit, which keeps the last line (the "and N more" line with the link) whole.
func chatText(m Message, link string, limit int) string {
	return fit(fitChat(m, link, limit).lines(link), limit)
}

func fitChat(m Message, link string, limit int) Message {
	return fitItems(m.mapText(defang), limit, func(x Message) string { return strings.Join(x.lines(link), "\n") })
}

// Listed is how many of m's Items the adapter of t sends whole: Telegram and Zalo cut their text at a limit and drop the item
// lines that do not fit; the other channels send them all. The notify module counts a finding as told only when its line is sent.
func Listed(t Type, m Message) int {
	link, _ := safeLink(m.Link)
	n := m.norm()
	switch t {
	case Telegram:
		return len(fitChat(n, link, telegramTextMax).Items)
	case Zalo, ZaloPersonal:
		return len(fitChat(n, link, zaloTextMax).Items)
	}
	return len(n.Items)
}

// head is the first line of a text rendering (and the email subject): "High: title" for an incident or an approval. A vulnerability
// notice is its title alone: the title names the finding's status ("exploited in the wild", "public exploit available"), the words
// every screen uses, while the severity a channel judges it at is a routing level (an exploited flaw is Critical whatever its CVSS
// score), so "Critical:" over a finding the app shows as Low 2.7 would contradict the app. A test message and the daily summary are
// their title too.
func (m Message) head() string {
	if m.Kind == "vuln" || m.Kind == "test" || m.Kind == KindSummary || m.Resolved {
		return m.Title
	}
	return severityLabel[m.Severity] + ": " + m.Title
}

// lines is the plain-text layout shared by chat channels (and, with a greeting,
// email): what happened, where, what to do first, the detail lines and the link.
// m must be normalised.
func (m Message) lines(link string) []string {
	l := []string{m.head()}
	if m.Device != "" {
		l = append(l, "Device: "+m.Device)
	}
	if m.What != "" {
		l = append(l, m.What)
	}
	var action, items []string
	if m.Action != "" {
		action = []string{"What to do first: " + m.Action}
	}
	for _, it := range m.Items {
		items = append(items, "- "+it)
	}
	if m.IncidentKind == "access" { // the items are what happened: they come before what to do about it
		action, items = items, action
	}
	l = append(append(l, action...), items...)
	last := "Details: " + link
	if link == "" {
		last = openVedetteLine
	}
	if more := m.moreLine(); more != "" { // joined to the last line, which fit never cuts: "and N more" always survives
		last = "- " + more + "\n" + last
	}
	return append(l, last)
}

// openVedetteLine replaces the link line when the message has no link (the box address is not configured).
const openVedetteLine = "Open Vedette to see details."

// mapText applies f to every feed-sourced field (title, device, what, action,
// items). ID, Kind, Severity and Link are not feed text: the link is the box's
// own and stays a real link.
func (m Message) mapText(f func(string) string) Message {
	m.Title, m.Device, m.What, m.Action = f(m.Title), f(m.Device), f(m.What), f(m.Action)
	items := make([]string, len(m.Items))
	for i, it := range m.Items {
		items[i] = f(it)
	}
	m.Items = items
	return m
}

var zwj = string(rune(0x200d)) // zero-width joiner

// defang stops chat apps that render plain text from turning feed text into
// links, mentions or bot commands: an "@" or "/" that is not glued to a
// preceding letter or digit (so "://", "@user", "/start" and "(/cmd)", but not
// "and/or" or "a@b") gets a zero-width joiner after it. Bare domain names,
// email addresses, hashtags and phone numbers are still auto-linked by some
// apps: that residue is documented, not neutralised.
func defang(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	prev := ' '
	for _, r := range s {
		b.WriteRune(r)
		if (r == '@' || r == '/') && !unicode.IsLetter(prev) && !unicode.IsDigit(prev) {
			b.WriteString(zwj)
		}
		prev = r
	}
	return b.String()
}

// slackFormat neutralises Slack mrkdwn formatting in feed text. Slack has no
// escape for * _ ~ ` so each is replaced by a look-alike that formats nothing;
// an underscore between two letters or digits (snake_case, which Slack never
// formats) is kept.
func slackFormat(s string) string {
	r := []rune(s)
	var b strings.Builder
	b.Grow(len(s))
	word := func(i int) bool { return i >= 0 && i < len(r) && (unicode.IsLetter(r[i]) || unicode.IsDigit(r[i])) }
	for i, c := range r {
		switch {
		case c == '*':
			c = 0x2217
		case c == '~':
			c = 0x223C
		case c == '`':
			c = 0x02CB
		case c == '_' && (!word(i-1) || !word(i+1)):
			c = 0xFF3F
		}
		b.WriteRune(c)
	}
	return b.String()
}

// MaxItemRunes is the most runes of one detail line; a longer one is cut at the end.
const MaxItemRunes = maxItem

// MaxItems is how many detail lines a message shows; beyond it the adapters write "…and more".
const MaxItems = maxItems
