package feeds

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/versionscheme"
)

// Versions in words. CVE JSON 5 has a field for each end of a range, and CNAs write the range into the text of one all the same ("All driver
// versions prior to 591.59", "2025.2.1 and earlier", "13.0.1 to 13.0.2", "6.1.x"), or put words beside the number in a field that says it
// already (lessThan "4.0.0.0 or later", "< 26.2.7"). Read into the bounds the fields would give, for any CNA, by a closed list of words and
// a few forms of a sentence. One word outside the list leaves the text unread, because it may limit or turn what the rest says, unless it
// follows one whole statement and cannot turn it (phraseNote); so does a date or a bare build number, which no program's release compares with.

// phraseWords are the words that say nothing about which versions a text means.
var phraseWords = map[string]bool{"all": true, "any": true, "version": true, "versions": true, "ver": true, "vers": true, "v": true,
	"release": true, "releases": true, "driver": true, "drivers": true, "firmware": true, "software": true, "the": true, "affected": true,
	"inclusive": true, "included": true, "hotfix": true, "platform-hotfix": true,
	// the channel a release came out on, or that it did: "9.4.0.25 LTS", "9.3.5.1 CD", "25.2 RTM"
	"lts": true, "ltsr": true, "ltsc": true, "ltsb": true, "cd": true, "ga": true, "rtm": true}

// phraseForms are the ways a relation is written, a longer one before one it starts with, and its one-letter mark: b before, u through, e and
// earlier, l and later, a after, f from, t to (between two versions), s the versions of a line ("4.1 series").
var phraseForms = []struct{ words, mark string }{
	{"up to and including", "u"}, {"prior to and including", "u"}, {"up to but not including", "b"}, {"up to", "u"}, {"through", "u"},
	{"thru", "u"}, {"until", "u"}, {"<=", "u"}, {"=<", "u"},
	{"prior to", "b"}, {"earlier than", "b"}, {"lower than", "b"}, {"less than", "b"}, {"older than", "b"}, {"previous to", "b"},
	{"before", "b"}, {"below", "b"}, {"fixed in", "b"}, {"<", "b"},
	{"starting from", "f"}, {"starting with", "f"}, {"from", "f"}, {"since", "f"}, {">=", "f"}, {"=>", "f"},
	{"next of", "a"}, {"later than", "a"}, {"newer than", "a"}, {"higher than", "a"}, {"after", "a"}, {">", "a"},
	{"and prior to it", "e"}, {"and earlier", "e"}, {"or earlier", "e"}, {"and prior", "e"}, {"or prior", "e"}, {"and previous", "e"},
	{"or previous", "e"}, {"and below", "e"}, {"or below", "e"}, {"and lower", "e"}, {"or lower", "e"}, {"and older", "e"}, {"or older", "e"},
	{"and later", "l"}, {"or later", "l"}, {"and above", "l"}, {"or above", "l"}, {"and higher", "l"}, {"or higher", "l"},
	{"and newer", "l"}, {"or newer", "l"}, {"and up", "l"}, {"onwards", "l"}, {"onward", "l"},
	{"to", "t"}, {"-", "t"}, {"series", "s"}, {"branch", "s"}, {"and", "&"}, {"&", "&"}, {",", ","}, {";", ";"}, {"=", "="},
}

// turning are the words that may turn the statement before them into another one, joining those that may go on with it, and limiting those that
// say for whom it holds.
var (
	turning = map[string]bool{"not": true, "no": true, "except": true, "excluding": true, "excluded": true, "unaffected": true, "unless": true,
		"other": true, "without": true, "but": true, "fixed": true, "patched": true}
	joining  = map[string]bool{"and": true, "or": true, "/": true}
	limiting = map[string]bool{"only": true, "for": true, "on": true, "in": true, "when": true, "if": true, "running": true}
	// leading are the words of a start that only leads to the end beside it ("all versions prior to" lessThan "23.4").
	leading = map[string]bool{"prior": true, "to": true, "before": true, "up": true, "below": true, "earlier": true, "than": true}
)

var (
	// numberedVersion is a release with the word "version" joined to it: "Ver.9.4.7.1".
	numberedVersion = regexp.MustCompile(`^(?i:ver(?:sion)?s?\.?|v\.)([0-9].*)$`)
	// phraseVersion is a release in a phrase: numbers, and what a maker writes after them without a blank.
	phraseVersion = regexp.MustCompile(`^[vV]?[0-9][0-9A-Za-z._+~-]*$`)
	// phraseDate is a day, a month or a bare build number: nothing a program's release compares with.
	phraseDate = regexp.MustCompile(`^(?:(?:19|20)[0-9]{2}(?:-[0-9]{1,2}){0,2}|[0-9]{5,})$`)
	// releaseDay is the day a release came out, in brackets after it.
	releaseDay = regexp.MustCompile(`^(?:19|20)[0-9]{2}([-/])[0-9]{1,2}[-/][0-9]{1,2}$`)
	// buildNumber, relNumber and stageNumber are words after a release's numbers that say which build of it: "build250812", "Rel.112508", "HF3".
	buildNumber = regexp.MustCompile(`^build[0-9]+$`)
	relNumber   = regexp.MustCompile(`^rel\.?[0-9]+[a-z]?$`)
	stageNumber = regexp.MustCompile(`^([a-z]+)[0-9]+$`)
	// releaseInNote is a dotted release in brackets after the name of one ("2019 (14.0)").
	releaseInNote = regexp.MustCompile(`^[^()]*\(v?([0-9]+(?:\.[0-9]+)+)\)$`)
)

const (
	phraseMaxText     = 300 // bytes of a text
	phraseMaxVersions = 40
)

// phrase is a text's versions and the relations between them: marks has one letter a version ("x" a release, "w" a line written with a
// wildcard, "4.1.x") or relation (phraseForms), in order.
type phrase struct {
	marks    string
	versions []string
	note     phraseNote
}

// phraseNote is what the words after a whole statement say of it.
type phraseNote int

const (
	noNote      phraseNote = iota
	noteLimits             // for whom it holds: "prior to 582.78 Only GPUs based on …", "15.64.10 (Legacy Windows 7 & 8)"
	noteFurther            // where in the release it ends: "7.0.3 Interim Fix 18", "7.0.3 (build 1234)"
)

// readPhrase splits s into versions and relations.
func readPhrase(s string) (p phrase, ok bool) {
	words := phraseSplit(s)
	if len(words) == 0 {
		return p, false
	}
	marks := []byte{}
	for i := 0; i < len(words); {
		w := plainNumber(words[i])
		if w == "(" {
			end := slices.Index(words[i:], ")")
			if end < 0 {
				return p, false
			}
			in := slices.DeleteFunc(slices.Clone(words[i+1:i+end]), func(n string) bool { return phraseWords[strings.ToLower(n)] })
			switch last := len(p.versions) - 1; {
			case len(in) == 0, len(in) == 1 && last >= 0 && releaseDay.MatchString(in[0]): // "(inclusive)", "5.0.0.4 ( 2026/01/20 )"
			case len(in) == 1 && last >= 0 && marks[len(marks)-1] == 'x' && inFull(p.versions[last], in[0]): // "10.3 HF1 (10.3.0.105)"
				p.versions[last] = in[0]
			case string(marks) == "bx" && len(in) == 2 && strings.EqualFold(in[0], "including") && in[1] == p.versions[0]:
				marks = []byte("ux") // "below 5.7.13 (including 5.7.13)"
			default:
				return p.noted(marks, words[i:])
			}
			i += end + 1
			continue
		}
		if n := versionTail(words[i:]); n > 0 && len(marks) > 0 && marks[len(marks)-1] == 'x' {
			// one version of several words: "V5.3.8 build 260825", "2026.4.1 HF3", "0.9.0 3.2.2 v6095.0 Build 260717 Rel.67188n"
			whole := strings.TrimRight(string(marks), "x")
			from := len(p.versions) - (len(marks) - len(whole))
			p.versions = append(p.versions[:from:from], strings.Join(slices.Concat(p.versions[from:], words[i:i+n]), " "))
			marks = append([]byte(whole), 'x')
			i += n
			continue
		}
		if mark, n := phraseForm(words[i:]); n > 0 {
			marks = append(marks, mark)
			i += n
			continue
		}
		if phraseWords[strings.ToLower(strings.TrimRight(w, ".:"))] {
			i++
			continue
		}
		v, plus := strings.CutSuffix(strings.TrimRight(w, ".:"), "+") // "3.2+": 3.2 or later
		mark := byte('x')
		if line, ok := lineOf(v); ok {
			v, mark = line, 'w'
		} else if !comparableRelease(v) {
			return p.noted(marks, words[i:])
		}
		if p.versions = append(p.versions, v); len(p.versions) > phraseMaxVersions {
			return p, false
		}
		if marks = append(marks, mark); plus {
			marks = append(marks, 'l')
		}
		i++
	}
	p.marks = strings.TrimPrefix(string(marks), "=")
	return p, len(p.versions) > 0
}

// comparableRelease says word s of a phrase is a release a program's own compares with.
func comparableRelease(s string) bool {
	return phraseVersion.MatchString(s) && comparedVersion(s) && !phraseDate.MatchString(s)
}

// plainNumber is a release without the word "version" joined to it ("Ver.9.4.7.1"), any other text as it is.
func plainNumber(s string) string {
	if m := numberedVersion.FindStringSubmatch(s); m != nil && comparableRelease(m[1]) {
		return m[1]
	}
	return s
}

// phraseSplit is s in words, comparison signs and separators; nil for a text too long or not printable.
func phraseSplit(s string) (words []string) {
	s = strings.NewReplacer("–", "-", "—", "-", "≤", "<=", "≥", ">=", "\u00a0", " ").Replace(s)
	if len(s) > phraseMaxText || !printableASCII(s) {
		return nil
	}
	for s = strings.TrimSpace(s); s != ""; s = strings.TrimSpace(s) {
		n := strings.IndexAny(s, " ,;&()<>=")
		switch {
		case n < 0:
			n = len(s)
		case n == 0 && strings.IndexByte("<>=", s[0]) >= 0:
			n = len(s) - len(strings.TrimLeft(s, "<>="))
		case n == 0:
			n = 1
		}
		words, s = append(words, s[:n]), s[n:]
	}
	return words
}

// phraseForm is the relation words begin with and how many words it takes; words that say nothing may stand inside one ("and all earlier").
func phraseForm(words []string) (mark byte, n int) {
	for _, f := range phraseForms {
		i := 0
		for k, want := range strings.Fields(f.words) {
			for k > 0 && i < len(words) && phraseWords[strings.ToLower(words[i])] {
				i++
			}
			if i >= len(words) || !strings.EqualFold(strings.TrimRight(words[i], "."), want) {
				i = 0
				break
			}
			i++
		}
		if i > 0 {
			return f.mark[0], i
		}
	}
	return 0, 0
}

// versionTail is how many of words go on a release before them: the number of a build ("build 260825", "Build 250908 Rel.112508") or of a stage
// the match orders ("HF3", "beta 2").
func versionTail(words []string) int {
	low := strings.ToLower(words[0])
	number := len(words) > 1 && strings.Trim(words[1], "0123456789") == ""
	switch m := stageNumber.FindStringSubmatch(low); {
	case buildNumber.MatchString(low), low == "build" && number:
		n := 1
		if low == "build" {
			n = 2
		}
		if n < len(words) && relNumber.MatchString(strings.ToLower(words[n])) {
			n++
		}
		return n
	case m != nil && staged(m[1]):
		return 1
	case staged(low) && number:
		return 2
	}
	return 0
}

// inFull says full is release s with all its numbers ("10.3" and "10.3.0.18").
func inFull(s, full string) bool {
	a, okA := leadNums(s)
	b, okB := leadNums(full)
	return okA && okB && trainEndRE.MatchString(full) && len(b) > len(a) && slices.Equal(a, b[:len(a)])
}

func staged(word string) bool {
	return len(word) > 1 && (versionscheme.PreRelease[word] > 0 || versionscheme.PostRelease[word])
}

// noted is p, one whole statement of where the affected versions end or one release, with the words after it as a note; ok is false for
// anything else, for a note that may turn the statement, and for one with another version.
func (p phrase) noted(marks []byte, words []string) (phrase, bool) {
	p.marks = strings.TrimPrefix(string(marks), "=")
	if !slices.Contains([]string{"x", "bx", "ux", "xe"}, p.marks) {
		return p, false
	}
	limits, letters, joined := limiting[strings.ToLower(words[0])], false, false
	if words[0] == "(" && len(words) > 1 {
		limits = versionTail(words[1:]) == 0 // "(build 1234)" says which build
	}
	for _, w := range words {
		w = strings.ToLower(strings.Trim(w, ".:"))
		if turning[w] || strings.Contains(w, ".") && strings.ContainsAny(w, "0123456789") {
			return p, false
		}
		letters = letters || strings.ContainsAny(w, "abcdefghijklmnopqrstuvwxyz")
		joined = joined || joining[w]
	}
	if p.note = noteFurther; limits && letters { // "Only GPUs based on the Maxwell, Volta, and Pascal architectures are affected"
		p.note = noteLimits
	}
	return p, p.note == noteLimits || !joined
}

// lineOf is the release line a wildcard names, with every wildcard part off its end ("5.0.x.x" is 5.0).
func lineOf(s string) (string, bool) {
	parts := strings.Split(strings.TrimLeft(s, "vV"), ".")
	n := len(parts)
	for n > 1 && (parts[n-1] == "*" || parts[n-1] != "" && strings.Trim(parts[n-1], "xX") == "") {
		n--
	}
	if n == len(parts) {
		return "", false
	}
	return wildcardLine(strings.Join(parts[:n+1], "."))
}

// lineAfter is the line after line ("4.1" is followed by "4.2").
func lineAfter(line string) (string, bool) {
	nums, ok := leadNums(line)
	if !ok {
		return "", false
	}
	nums[len(nums)-1]++
	return dotted(nums), true
}

// wordedVersions reads an affected version written as a phrase; every part of a list must read.
func wordedVersions(s string) ([]notedVersion, bool) {
	p, ok := readPhrase(s)
	switch {
	case !ok:
		return nil, false
	case p.note != noNote && p.marks == "x": // "24.08 (x64)", "22.0.5 (Build 63914)": the release, though maybe not every build of it
		return []notedVersion{{start: strings.ReplaceAll(p.versions[0], " ", "-"), partly: true}}, true
	case p.note == noteFurther: // before the release the note goes into, all are affected
		return []notedVersion{{end: p.versions[0], incl: p.marks != "bx", bounded: true, partly: true}}, true
	}
	return p.read(";,&")
}

// read is the versions p states: one statement, or a list of them parted by the first of seps it holds. A list with a part that names one end
// only reads when it is the one such part and lies past the others: "before 4.1 and 3.9.2" gives the fixed release of two lines, and ">= 3.2,
// and before 4.1" one range, not two.
func (p phrase) read(seps string) ([]notedVersion, bool) {
	if v, ok := p.statement(); ok {
		return []notedVersion{v}, true
	}
	for i := range len(seps) {
		if strings.IndexByte(p.marks, seps[i]) < 0 {
			continue
		}
		var out []notedVersion
		at := 0
		for _, part := range strings.Split(p.marks, seps[i:i+1]) {
			n := strings.Count(part, "x") + strings.Count(part, "w")
			if part = strings.Trim(part, "&"); part == "" { // "1.2, and 1.3"
				continue
			}
			got, ok := phrase{marks: part, versions: p.versions[at : at+n]}.read(seps[i+1:])
			if !ok {
				return nil, false
			}
			out, at = append(out, got...), at+n
		}
		return out, len(out) > 0 && apart(out)
	}
	return nil, false
}

// apart says no part of a list may belong to another one's statement: a part that names only the fixed release ("before 4.1") stands beside
// parts that name both their ends, and a part without an end starts past all the others.
func apart(list []notedVersion) bool {
	below := func(v notedVersion) bool { return v.start == "" && !v.incl }
	for i, v := range list {
		for j, w := range list {
			switch {
			case i == j:
			case below(v) && (!w.bounded || below(w) || w.end == "*"):
				return false
			case v.end == "*":
				if c, ok := cmpStaged(cmp.Or(w.end, w.start), v.start); !ok || c >= 0 {
					return false
				}
			}
		}
	}
	return true
}

// statement is the one version or range p states.
func (p phrase) statement() (notedVersion, bool) {
	marks := strings.NewReplacer("xs", "w", "ws", "w").Replace(p.marks) // "4.1 series", "4.1.x series"
	n := strings.Count(marks, "x") + strings.Count(marks, "w")
	if n != len(p.versions) || n == 0 || n > 2 {
		return notedVersion{}, false
	}
	if n == 2 {
		return p.span(marks)
	}
	v, next := p.versions[0], ""
	if strings.Contains(marks, "w") {
		var ok bool
		if next, ok = lineAfter(v); !ok {
			return notedVersion{}, false
		}
	}
	out := notedVersion{bounded: true}
	switch marks {
	case "x":
		return notedVersion{start: strings.ReplaceAll(v, " ", "-")}, true // one release, as a CPE can name it
	case "w":
		out.start, out.end, out.line = v, next, true
	case "bx", "bw": // "before 4.1.x": before the line
		out.end = v
	case "ux", "xe":
		out.end, out.incl = v, true
	case "uw", "we":
		out.end, out.line = next, true
	case "fx", "xl", "fxl", "fw", "wl", "fwl":
		out.start, out.end = v, "*"
	case "ax":
		out.start, out.startExcl, out.end = v, true, "*"
	case "aw":
		out.start, out.end = next, "*"
	default:
		return notedVersion{}, false
	}
	return out, true
}

// span is the range between p's two versions: "3.2 to 4.1", "4.x before 4.1", "from 3.2 and before 4.1", ">= 3.2, < 4.1".
func (p phrase) span(marks string) (notedVersion, bool) {
	from := strings.IndexByte("fa", marks[0]) >= 0
	if from || strings.Contains(marks, "l") { // the first version is said to be the start: what parts it from the end is no list
		marks = strings.NewReplacer(",", "", "&", "", "l", "").Replace(marks)
	}
	n := notedVersion{start: p.versions[0], startExcl: marks[0] == 'a', end: p.versions[1], bounded: true}
	switch strings.TrimLeft(marks, "fa") {
	case "xbx", "xbw", "wbx", "wbw":
	case "xtx", "xux", "wtx", "wux":
		n.incl = true
	case "xtw", "xuw", "wtw", "wuw":
		end, ok := lineAfter(n.end)
		if !ok {
			return notedVersion{}, false
		}
		n.end, n.line = end, true
	default:
		return notedVersion{}, false
	}
	c, ok := cmpStaged(n.start, n.end)
	return n, ok && c < 0
}

// wordedEnd is range n with its end read, which a CNA wrote with words in its field: "4.0.0.0 or later" after lessThan is the fixed release,
// "< 26.2.7" that release again, and a wildcard ("6.1.*") the end of its line.
func (n notedVersion) wordedEnd() (notedVersion, bool) {
	p, ok := readPhrase(n.end)
	if !ok || len(p.versions) != 1 {
		return n, false
	}
	n.end = p.versions[0]
	if p.marks == "bx" {
		n.incl = false
	}
	if p.note == noteFurther { // an end inside the release: the last affected build of it is of it, the build that fixes it too
		n.incl, n.partly = n.incl || p.marks == "ux" || p.marks == "xe", true
		return n, true
	}
	switch p.marks {
	case "x", "bx":
		return n, true
	case "xl":
		return n, !n.incl
	case "ux", "xe":
		n.incl = true
		return n, true
	case "w", "uw", "we": // CVE JSON 5: an arbitrarily large number at the star, so to the line's end
		n.end, ok = lineAfter(n.end)
		n.incl, n.line = false, true
		return n, ok
	}
	return n, false
}

// wordedStart is range n with its start read, which a CNA wrote with words. Of several lines ("4.1.x, 4.0.x") the lowest starts it. A text of
// words alone names no start: everything before the end, and when a word may say more ("SaaS") no whole list.
func (n notedVersion) wordedStart() (notedVersion, bool) {
	s := n.start
	n.start = ""
	if !strings.ContainsAny(s, "0123456789") {
		words := strings.Fields(strings.ToLower(strings.Trim(s, " ?")))
		n.partly = n.partly || slices.ContainsFunc(words, func(w string) bool { return !phraseWords[w] && !leading[w] })
		return n, !slices.ContainsFunc(words, func(w string) bool { return turning[w] || joining[w] })
	}
	if m := releaseInNote.FindStringSubmatch(s); m != nil {
		a, okA := leadNums(m[1])
		b, okB := leadNums(n.end)
		n.start = m[1]
		return n, okA && okB && a[0] == b[0]
	}
	p, ok := readPhrase(s)
	if !ok {
		return n, false
	}
	switch p.marks {
	case "x", "w", "fx", "fw", "xl", "wl":
		n.start = p.versions[0]
		return n, true
	case "ax":
		n.start, n.startExcl = p.versions[0], true
		return n, true
	}
	if strings.Trim(p.marks, "w,&") != "" {
		return n, false
	}
	for _, v := range p.versions {
		if c, ok := cmpLead(v, cmp.Or(n.start, v)); !ok {
			return n, false
		} else if n.start == "" || c < 0 {
			n.start = v
		}
	}
	return n, true
}

// boundOK says s may bound a range: a version that can be compared (cnaVersionOK), or one of several words the reader made (versionTail).
func boundOK(s string) bool { return cnaVersionOK(strings.ReplaceAll(s, " ", "-")) }

// joinedHalves is entry a with each range it states in two halves read as one: "7.13.0" lessThan "unspecified", then "unspecified" lessThan
// "7.13.7", as records of the format before CVE JSON 5 were converted.
func joinedHalves(a cnaAffected) cnaAffected {
	out := make([]cnaVersion, 0, len(a.Versions))
	for i := 0; i < len(a.Versions); i++ {
		v := a.Versions[i]
		if i+1 < len(a.Versions) {
			from, _ := halfRange(v)
			_, to := halfRange(a.Versions[i+1])
			if from && to {
				i++
				start := v.Version
				v = a.Versions[i]
				v.Version = start
			}
		}
		out = append(out, v)
	}
	a.Versions = out
	return a
}

// halfRange says affected range v names only where it starts (from), or only where it ends (to).
func halfRange(v cnaVersion) (from, to bool) {
	end := v.LessThan
	if end == nil {
		end = v.LessThanOrEqual
	}
	if !affectedVersion(v) || end == nil || len(v.Changes) > 0 {
		return false, false
	}
	none := func(s string) bool { s = strings.ToLower(strings.TrimSpace(s)); return saysNothing[s] && s != "0" }
	return none(*end), none(v.Version) && !none(*end)
}
