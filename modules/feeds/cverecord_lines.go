package feeds

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/knt048/vedette/core/versionscheme"
)

// Release lines. A flaw is fixed on every release line its maker keeps, and records say so in several ways: a range for each line that names
// only its end ("before 7.8.6", "before 7.9.8", "before 8.0.2"), one range with the fixed release of each older line as an unaffected version
// ("0" to "11.11.7", 11.7.12 unaffected), a line's range inside a longer one ("15.64.0" to "15.64.10" and "before 15.82"), or the fixed
// releases alone, everything else being affected. Taken one by one, the longest range holds every fixed release of the lines below its own,
// and a device at its line's fix would be called affected. So each fix closes its own line, from the fix to the line after it; every other
// version the CNA calls affected stays so, a line no fix names too. NVD reads these lists so.

// lineStop is where a line of an affected range stops being affected: before text, or after it (incl). The range goes on at next, "" when it
// does not. own: it closes the release line text is on, so next is the line after it (goOn).
type lineStop struct {
	text      string
	incl, own bool
	next      string
}

// lineDepth is how many numbers name a release line in a rising list of releases: down to the first number two neighbours differ in, where it
// is not their last ("15.8.2", "26.7.2", "27.2": one; "7.19.16", "8.3.4", "8.4.4": two).
func lineDepth(list [][]int) int {
	depth := 1
	for i := 1; i < len(list); i++ {
		a, b, k := list[i-1], list[i], 0
		for k < len(a) && k < len(b) && a[k] == b[k] {
			k++
		}
		if k < len(a)-1 {
			depth = max(depth, k+1)
		}
	}
	return depth
}

// lineNums is the release line of a release's numbers.
func lineNums(nums []int, depth int) []int { return padded(slices.Clone(nums), depth)[:depth] }

// goOn is stops, in rising order, with the place the range goes on at after each that closes its own line; end is where the range ends, "" for
// nowhere: past the last of such a range's stops nothing is affected. A line may be the range's last ("before 27", 26.7 unaffected): 26.8 has the
// fix of 26.7, and nothing up to 27 is affected.
func goOn(stops []lineStop, end string) []lineStop {
	var list [][]int
	for _, s := range stops {
		if nums, ok := leadNums(s.text); ok && s.own {
			list = append(list, nums)
		}
	}
	if nums, ok := leadNums(end); ok {
		list = append(list, nums)
	}
	depth := lineDepth(list)
	for i, s := range stops {
		if nums, ok := leadNums(s.text); ok && s.own && (end != "" || i < len(stops)-1) {
			line := lineNums(nums, depth)
			line[depth-1]++
			stops[i].next = dotted(line)
		}
	}
	return stops
}

// closeLines is affected range r with the line of each stop closed; stops are in rising order and inside r. ok is false when r says something
// else than its stops: it starts at one, or ends on a line one of them closed.
func closeLines(r Range, stops []lineStop) (out []Range, ok bool) {
	first := r.StartIncl + r.StartExcl
	start, excl := first, r.StartExcl != ""
	from := func(end Range) Range {
		end.StartIncl, end.StartExcl = start, ""
		if excl {
			end.StartIncl, end.StartExcl = "", start
		}
		return end
	}
	for _, s := range stops {
		if start != "" {
			c, ok := cmpStaged(s.text, start)
			lead, _ := cmpLead(s.text, start)
			switch {
			case !ok || c <= 0 && start == first && !s.incl:
				return nil, false
			case lead < 0: // on a line closed below it
				continue
			case c <= 0 && !s.incl: // its line's first release, or a build before that
				out = append(out, earlyBuilds(r, s.text)...)
				if s.next == "" {
					return out, true
				}
				start, excl = s.next, false
				continue
			}
		}
		p := r
		p.EndIncl, p.EndExcl, p.Fixed, p.wholeLine = "", s.text, "", false
		if s.incl {
			p.EndIncl, p.EndExcl = s.text, ""
		}
		out = append(out, from(p))
		if s.next == "" {
			return out, true
		}
		start, excl = s.next, false
	}
	if end := r.EndIncl + r.EndExcl; end != "" && start != "" {
		c, ok := cmpLead(start, end)
		if !ok || c > 0 {
			return nil, false
		}
		if c == 0 && r.EndExcl != "" { // its last line's first release, or a build before that
			return append(out, earlyBuilds(r, r.EndExcl)...), true
		}
	}
	return append(out, from(r)), true
}

// earlyBuilds is what affected range r holds of a line fixed at its first release: nothing, but where the fix is a build before that release
// ("6.0.0-alpha8") the builds from the first to it, written as semantic versions write the first ("6.0.0-0").
func earlyBuilds(r Range, fix string) []Range {
	first := numbersOf(fix)
	if c, ok := cmpStaged(fix, first); !ok || c >= 0 {
		return nil
	}
	r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl = first+versionscheme.FirstBuild, "", "", fix
	return []Range{r}
}

// numbersOf is the numbers a release begins with, as written ("6.0.0" of "6.0.0-alpha8").
func numbersOf(s string) string {
	s = strings.TrimLeft(s, "vV")
	return strings.TrimRight(s[:len(s)-len(strings.TrimLeft(s, "0123456789."))], ".")
}

// spanOf is the versions row r states, as entryVersions compares them.
func spanOf(r Range) cnaSpan {
	return cnaSpan{start: r.StartIncl + r.StartExcl, end: r.EndIncl + r.EndExcl, incl: r.EndIncl != ""}
}

// closeRows is the affected rows of an entry with the lines of its unaffected releases closed (fixStop): each row a stop is inside of. Of
// several rows without an end only the one that starts lowest is read (">= 8.0.0", ">= 8.0.1"), and past the highest stop of such a row
// nothing is affected; where the entry gives a later line a range of its own, it reaches no further than that (readTo) and its stops are those below.
// ok is false when the entry contradicts itself (closeLines).
func closeRows(rows []Range, stops []lineStop) (out []Range, ok bool) {
	slices.SortStableFunc(stops, func(a, b lineStop) int { c, _ := cmpStaged(a.text, b.text); return c })
	low := -1
	for i, r := range rows {
		if spanOf(r).end != "" {
			continue
		}
		if low < 0 {
			low = i
		} else if c, ok := cmpLead(spanOf(r).start, spanOf(rows[low]).start); ok && c < 0 {
			low = i
		}
	}
	for i, r := range rows {
		sp := spanOf(r)
		if sp.end == "" && i != low {
			if c, ok := cmpLead(sp.start, spanOf(rows[low]).start); ok && c >= 0 || spanOf(rows[low]).start == "" {
				continue
			}
		}
		to := readTo(rows, i)
		in := slices.DeleteFunc(slices.Clone(stops), func(s lineStop) bool { return !within(s.text, to) })
		if len(in) == 0 {
			out = append(out, r)
			continue
		}
		got, ok := fixedRows(r, in)
		if !ok {
			return nil, false
		}
		out = append(out, got...)
	}
	return out, true
}

// readTo is the versions of row at, one without an end up to where the next line starts that rows give a range of its own, as readers cut it
// (CutCatchAll): "16.1.0" and later beside "17.1.0" before "17.1.3.1" says nothing of 17.1.3.1.
func readTo(rows []Range, at int) cnaSpan {
	sp := spanOf(rows[at])
	if sp.start == "" || sp.end != "" {
		return sp
	}
	sp.end = trainAbove(rows, sp.start, func(o Range) bool { x := spanOf(o); return x.start != "" && x.end != "" && x.start != x.end })
	return sp
}

// fixedLines is affected range r with the line of each change closed; ok is false unless every one is a plain release from which its line is not
// affected (changeRows; the changes are in order and inside r).
func fixedLines(r Range, cuts []cnaChange) ([]Range, bool) {
	stops := make([]lineStop, 0, len(cuts))
	for _, c := range cuts {
		if c.affected || !trainEndRE.MatchString(strings.TrimLeft(c.at, "vV")) {
			return nil, false
		}
		stops = append(stops, lineStop{text: c.at, own: true})
	}
	return fixedRows(r, stops)
}

// listedFixes is entry a with each range whose end is the list of its own changes ("11.2.10-h2, 11.2.7-h8, 11.2.4-h15") ended at the highest of them,
// as other records of its CNA write it.
func listedFixes(a cnaAffected) cnaAffected {
	copied := false
	for i, v := range a.Versions {
		if v.LessThan == nil || !strings.Contains(*v.LessThan, ",") {
			continue
		}
		at := map[string]bool{}
		for _, c := range v.Changes {
			at[strings.TrimSpace(c.At)] = true
		}
		high := ""
		for _, s := range strings.Split(*v.LessThan, ",") {
			s = strings.TrimSpace(s)
			c, ok := cmpStaged(s, cmp.Or(high, s))
			if !ok || !at[s] {
				high = ""
				break
			}
			if high == "" || c > 0 {
				high = s
			}
		}
		if high == "" {
			continue
		}
		if !copied {
			a.Versions, copied = slices.Clone(a.Versions), true
		}
		a.Versions[i].LessThan = &high
	}
	return a
}

// hotfixLines is affected range r read by the fixes of its maintenance releases, as Palo Alto writes them ("10.2.0" before "10.2.7-h24", and
// "10.2.8-h21", "10.2.9-h21", "10.2.14" unaffected as well): a hotfix closes the release it is of, the range goes on at the one after it, and past the
// last fix nothing is affected, whichever of them the range names as its end (end, "" when it names none of them). ok is false unless one of them is a hotfix, and
// for changes that say anything else.
func hotfixLines(r Range, end string, cuts []cnaChange) (out []Range, ok bool) {
	type fix struct{ text, next string } // next: the release after the one a hotfix is of
	var fixes []fix
	hot := false
	for _, c := range append([]cnaChange{{at: end}}, cuts...) {
		if c.at == "" && !c.affected {
			continue
		}
		nums, ok := leadNums(c.at)
		if !ok || c.affected || len(nums) < 2 {
			return nil, false
		}
		f := fix{text: c.at}
		if o, staged := versionscheme.CompareStage(c.at, numbersOf(c.at)); staged && o > 0 {
			nums[len(nums)-1]++
			f.next, hot = dotted(nums), true
		} else if !trainEndRE.MatchString(strings.TrimLeft(c.at, "vV")) {
			return nil, false
		}
		fixes = append(fixes, f)
	}
	if !hot {
		return nil, false
	}
	slices.SortStableFunc(fixes, func(a, b fix) int { c, _ := cmpStaged(a.text, b.text); return c })
	start := r.StartIncl + r.StartExcl
	for i, f := range fixes {
		if i > 0 && fixes[i-1].next == "" {
			return nil, false // a release fixes every later one of its line
		}
		if c, ok := cmpStaged(start, f.text); start != "" && (!ok || c >= 0) {
			if !ok || i == 0 {
				return nil, false
			}
			continue // the first fix of a release counts, and so does a release that has it from the start
		}
		p := r
		p.EndIncl, p.EndExcl, p.Fixed, p.wholeLine = "", f.text, f.text, false
		if len(out) > 0 {
			p.StartIncl, p.StartExcl = start, ""
		}
		out, start = append(out, p), f.next
	}
	return out, true
}

// fixedRows is affected range r with the lines of its stops closed, each stop the fix of the rows that end at it.
func fixedRows(r Range, stops []lineStop) ([]Range, bool) {
	got, ok := closeLines(r, goOn(stops, spanOf(r).end))
	for i, g := range got {
		if g.EndExcl != "" && g.EndExcl != r.EndExcl {
			got[i].Fixed = g.EndExcl
		}
	}
	return got, ok
}

// fixStop is the stop unaffected version v of entry a makes in an affected range: at a release stated alone or with later ones (">= 8.3.3",
// "8.3.3 and later", "11.3.12 to 11.3.13"), for its own line; at the start of a range ("5.8.4" lessThan "5.9.0", "26.8.3" lessThanOrEqual "26.8.*"), up to its end.
// ok is false for a version that is no plain release, and for a range whose end names no place to go on at.
func fixStop(a cnaAffected, v cnaVersion) (lineStop, bool) {
	text := withoutProduct(strings.TrimSpace(v.Version), a)
	if revisionTypes[strings.ToLower(strings.TrimSpace(v.VersionType))] || len(v.Changes) > 0 {
		return lineStop{}, false
	}
	end, incl := v.LessThan, false
	if end == nil {
		end, incl = v.LessThanOrEqual, true
	}
	if end == nil {
		if from, ok := startOf(text); ok {
			text = from
		}
	}
	if !trainEndRE.MatchString(strings.TrimLeft(text, "vV")) {
		return lineStop{}, false
	}
	if end == nil {
		return lineStop{text: text, own: true}, true
	}
	to := withoutProduct(strings.TrimSpace(*end), a)
	if line, ok := endLine(to); ok {
		return lineStop{text: text, next: line}, true
	}
	if to == "*" {
		return lineStop{text: text}, true
	}
	return lineStop{text: text, next: to}, !incl && cnaVersionOK(to)
}

// startOf is the release a text names with later ones: every one (">= 8.3.3", "8.3.3 and later", "8.3.3+") or up to another of its line, the
// newest when the record was written ("11.3.12 to 11.3.13").
func startOf(s string) (string, bool) {
	p, ok := readPhrase(s)
	if !ok || p.note != noNote {
		return "", false
	}
	switch p.marks {
	case "fx", "xl", "fxl":
		return p.versions[0], true
	case "xtx", "xux", "fxtx", "fxux":
		return p.versions[0], sameTrain(p.versions[0], p.versions[1])
	}
	return "", false
}

// sameTrain says two releases differ in their last number only ("11.3.12" and "11.3.15").
func sameTrain(a, b string) bool {
	x, okA := leadNums(a)
	y, okB := leadNums(b)
	return okA && okB && len(x) == len(y) && len(x) > 1 && slices.Equal(x[:len(x)-1], y[:len(y)-1])
}

// trainFixes gives each affected row the first of the lone unaffected releases after its end on the same train ("10.2.0" to "10.2.6", 10.2.7
// unaffected). It returns the others: a release above every row, of another train (highestAbove), and one that is no fix.
func trainFixes(rows []Range, lone []string) (others []string) {
	for _, y := range lone {
		at := -1 // the row of y's train that ends last
		for i, r := range rows {
			end := spanOf(r).end
			if !sameTrain(y, end) {
				continue
			}
			if c, ok := cmpLead(end, spanOf(rows[max(at, 0)]).end); at < 0 || ok && c > 0 {
				at = i
			}
		}
		if at < 0 {
			others = append(others, y)
			continue
		}
		r := &rows[at]
		c, _ := cmpLead(y, spanOf(*r).end)
		if c < 0 || c == 0 && r.EndIncl != "" {
			others = append(others, y)
			continue
		}
		if c, ok := cmpLead(y, r.Fixed); r.EndIncl != "" && (r.Fixed == "" || ok && c < 0) { // an excluded end is its fix already
			r.Fixed = y
		}
	}
	return others
}

// fixesAlone reads an entry that lists nothing but unaffected releases while everything else is affected, as the fix of each of those releases'
// lines: "12.9.0.3", "12.10.0.1" and "12.11.0.0" unaffected. It is the same entry with "every version" as its affected range, which its
// fixes close (closeRows), and no word on the versions past them. ok is false unless every one of them is a release (fixStop).
func fixesAlone(a cnaAffected) (cnaAffected, bool) {
	if cnaDefault(a.DefaultStatus) != DefaultAffected || len(a.Versions) == 0 || distributionPackage(a) {
		return a, false
	}
	for _, v := range a.Versions {
		if !strings.EqualFold(strings.TrimSpace(v.Status), "unaffected") || v.LessThan != nil || v.LessThanOrEqual != nil {
			return a, false
		}
		if _, ok := fixStop(a, v); !ok {
			return a, false
		}
	}
	all := "*"
	a.DefaultStatus = DefaultUnknown
	a.Versions = append([]cnaVersion{{Version: "0", Status: "affected", LessThan: &all, VersionType: a.Versions[0].VersionType}}, a.Versions...)
	return a, true
}

// ownLines reads a product's ranges as each about its own release line, within one set of systems and what its CNA calls one product (names, a
// row's): the numbers of another product or package of the record are not this one's lines.
func ownLines(rows []Range, names []string) []Range {
	by := map[string][]Range{}
	var order []string
	for i, r := range rows {
		k := names[i] + "\x00" + strings.Join(r.Platforms, "\x00")
		if by[k] == nil {
			order = append(order, k)
		}
		by[k] = append(by[k], r)
	}
	out := make([]Range, 0, len(rows))
	for _, k := range order {
		out = append(out, linesClosed(by[k])...)
	}
	return out
}

// linesClosed closes in each range the lines the others fix inside it (closeLines): in the highest of those from one start ("before 7.8.6", "before
// 8.0.2"), which holds the others of them, and in one that starts at a line below theirs ("15.0" before "15.84", "15.64.0" before "15.64.11").
func linesClosed(rows []Range) []Range {
	var starts []string
	high := map[string][]int{} // by start, where the range that ends last does
	for _, r := range rows {
		sp := spanOf(r)
		nums, ok := leadNums(sp.end)
		if !ok || sp.start == sp.end {
			continue
		}
		if high[sp.start] == nil {
			starts = append(starts, sp.start)
		}
		if slices.Compare(nums, high[sp.start]) > 0 {
			high[sp.start] = nums
		}
	}
	slices.SortStableFunc(starts, func(a, b string) int { return cmp.Compare(boolInt(a != ""), boolInt(b != "")) }) // those from no start hold the rest
	for _, start := range starts {
		at := slices.IndexFunc(rows, func(r Range) bool {
			sp := spanOf(r)
			nums, ok := leadNums(sp.end)
			return ok && sp.start == start && sp.start != sp.end && slices.Equal(nums, high[start])
		})
		if at < 0 {
			continue
		}
		if got, ok := closedBy(rows, at); ok {
			rows = got
		}
	}
	return rows
}

// closedBy is rows with the lines the others fix inside row at closed in it: a range from the same start ("9.3.0.0" to "9.3.0.41" and to
// "9.3.5.1"), and one whose start is on its end's own line ("15.64.0" to "15.64.10"; in a range that has a start only one that names the fix, since
// both call what is past a last affected release affected or not). Of two on one line the higher speaks for it. What names a whole line names no fix of
// it: a wildcard ("7.2.*"), nor a last affected release that is the line's first (Arista's "4.32.0" for every 4.32 release). ok is false when there
// is none.
func closedBy(rows []Range, at int) (out []Range, ok bool) {
	type lineEnd struct {
		nums []int
		row  int
	}
	r := spanOf(rows[at])
	last, ok := leadNums(r.end)
	if !ok || r.start == r.end { // one release listed says nothing of the others of its line
		return nil, false
	}
	var ends []lineEnd
	for i := range rows {
		sp := spanOf(rows[i])
		nums, ok := leadNums(sp.end)
		if i == at || !ok || sp.start == sp.end || slices.Compare(nums, last) > 0 {
			continue
		}
		if sp.start != r.start { // else both name only where they end
			if c, ok := cmpLead(sp.start, dotted(train(nums))); !ok || c < 0 {
				continue
			}
			if c, ok := cmpLead(sp.start, r.start); r.start != "" && (!ok || c <= 0 || sp.incl) {
				continue
			}
		}
		ends = append(ends, lineEnd{nums, i})
	}
	if len(ends) == 0 {
		return nil, false
	}
	slices.SortStableFunc(ends, func(a, b lineEnd) int { return slices.Compare(a.nums, b.nums) })
	list := make([][]int, 0, len(ends)+1)
	for _, e := range ends {
		list = append(list, e.nums)
	}
	list = append(list, last)
	depth := lineDepth(list)
	var own []int // the line a range up to a line's end is said to be affected on, whatever ends in it
	if rows[at].wholeLine {
		own = slices.Clone(last)
		own[len(own)-1]--
	}
	var stops []lineStop
	var from []int
	for i, e := range ends {
		if rows[e.row].wholeLine || own != nil && slices.Equal(lineNums(e.nums, len(own)), own) {
			continue
		}
		if spanOf(rows[e.row]).incl && !slices.ContainsFunc(e.nums[min(depth, len(e.nums)):], func(n int) bool { return n != 0 }) {
			continue
		}
		if len(e.nums) < 2 || slices.Equal(lineNums(e.nums, depth), lineNums(last, depth)) || slices.Equal(lineNums(e.nums, depth), lineNums(list[i+1], depth)) {
			continue
		}
		sp := spanOf(rows[e.row])
		stops, from = append(stops, lineStop{text: sp.end, incl: sp.incl, own: true}), append(from, e.row)
	}
	if len(stops) == 0 {
		return nil, false
	}
	got, ok := closeLines(rows[at], goOn(stops, r.end))
	if !ok {
		return nil, false
	}
	pieces := map[int]Range{}
	for _, g := range got {
		i := at
		if k := slices.IndexFunc(stops, func(s lineStop) bool { return s.text == spanOf(g).end }); k >= 0 {
			i = from[k]
		}
		p := rows[i]
		p.StartIncl, p.StartExcl = g.StartIncl, g.StartExcl
		pieces[i] = p
	}
	for i, o := range rows {
		if p, ok := pieces[i]; ok {
			out = append(out, p)
		} else if i != at && (spanOf(o).start != r.start || spanOf(o).end == "") {
			out = append(out, o)
		}
	}
	return out, true
}

// dotted is a release's numbers as it is written.
func dotted(nums []int) string {
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ".")
}
