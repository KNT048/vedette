package learn

import "strings"

// dates finds the numbers of a text that are part of a date, a time, a version or an address with its port. Their values are those of one
// day and say nothing about what happened: a rule that asked for them would read no line of the next day. The keys are where they begin.
func dates(s string) map[int]bool {
	toks := tokens(s)
	text := func(i int) string { return s[toks[i].start:toks[i].end] }
	is := make([]bool, len(toks))
	// next is the number next to a token, with only a space or a separator between; -1 when there is none.
	next := func(i, step int) int {
		for n := 0; n < 3; n++ {
			if i += step; i < 0 || i >= len(toks) {
				return -1
			}
			switch toks[i].kind {
			case tokNum:
				return i
			case tokSpace:
			case tokPunct:
				if !strings.Contains(",.-/+", text(i)) {
					return -1
				}
			default:
				return -1
			}
		}
		return -1
	}
	joined := func(i, sep, other int) bool {
		return sep >= 0 && sep < len(toks) && other >= 0 && other < len(toks) && toks[sep].kind == tokPunct &&
			(toks[other].kind == tokNum || toks[other].kind == tokAddr) && ofDate(text(sep), text(i), text(other))
	}
	for i, t := range toks {
		if t.kind == tokNum && (calendar(text(i)) || joined(i, i+1, i+2) || joined(i, i-1, i-2) || compactDate(text(i))) {
			is[i] = true
		}
	}
	for i := range toks {
		switch {
		case toks[i].kind != tokNum:
		case month(text(i)): // "Dec 10" or "10 Dec", never the number on the other side of it
			if day := next(i, 1); day >= 0 && ofMonth(text(day)) {
				is[day] = true
			} else if day := next(i, -1); day >= 0 && ofMonth(text(day)) {
				is[day] = true
			}
		case halfOfDay(text(i)):
			if hour := next(i, -1); hour >= 0 && ofMonth(text(hour)) {
				is[hour] = true
			}
		}
	}
	for i := range toks { // what follows a date: the year ("Dec 10 08:00:01 CET 2026"), the time of a compact one, the zone ("08:00:01 -0500")
		if toks[i].kind != tokNum || is[i] {
			continue
		}
		before := next(i, -1)
		if before < 0 || !is[before] {
			continue
		}
		v := text(i)
		is[i] = len(v) == 4 && digits(v) && (v >= "2020" && v < "2060" || i > 0 && (text(i-1) == "+" || text(i-1) == "-")) ||
			len(v) == 6 && digits(v) && compactDate(text(before))
	}
	out := map[int]bool{}
	for i, t := range toks {
		if is[i] {
			out[t.start] = true
		}
	}
	return out
}

// ofDate says whether two numbers with a character between them are part of a date, a time, a version, or an address and its port. A
// message number ("ASA-6-605004") is none.
func ofDate(sep, a, b string) bool {
	switch sep {
	case ":", "/", ".":
		return true
	case "-":
		return len(a) <= 4 && len(b) <= 4 && (len(a) >= 2 || len(b) >= 2)
	}
	return false
}

func digits(s string) bool { return strings.Trim(s, "0123456789") == "" }

// ofMonth says whether a number can be the day of a month (or an hour).
func ofMonth(s string) bool {
	return digits(s) && (len(s) == 1 && s != "0" || len(s) == 2 && s <= "31" && s > "00")
}

// compactDate is a day written as "20261210", also with its time behind it ("20261210T080001Z").
func compactDate(s string) bool {
	return len(s) >= 8 && (len(s) == 8 || s[8] == 'T' || s[8] == 't') && digits(s[:8]) && strings.HasPrefix(s, "20") && s[4:6] >= "01" && s[4:6] <= "12" && ofMonth(s[6:8])
}

func month(word string) bool {
	switch strings.ToLower(word) {
	case "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "sept", "oct", "nov", "dec", "january", "february", "march", "april", "june",
		"july", "august", "september", "october", "november", "december":
		return true
	}
	return false
}

func halfOfDay(word string) bool {
	return strings.EqualFold(word, "am") || strings.EqualFold(word, "pm")
}

// calendar says whether a word is part of a date or a time: a rule learned in December reads on in January, in the afternoon, and when the
// clock changes.
func calendar(word string) bool {
	if len(word) < 2 || len(word) > 9 {
		return false
	}
	switch strings.ToLower(word) {
	case "mon", "tue", "tues", "wed", "thu", "thur", "thurs", "fri", "sat", "sun", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
		// the zones whose name is another in summer
		"gmt", "bst", "cet", "cest", "wet", "west", "eet", "eest", "ist", "idt", "est", "edt", "cst", "cdt", "mst", "mdt", "pst", "pdt", "akst", "akdt", "aest",
		"aedt", "acst", "acdt", "nzst", "nzdt", "mez", "mesz":
		return true
	}
	return month(word) || halfOfDay(word)
}
