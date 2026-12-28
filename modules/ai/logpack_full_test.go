package ai

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A pack that is too full keeps what matters most, and a padded line takes the room of its content only.

func TestALineOfPaddingIsWrittenOnceWithItsCount(t *testing.T) {
	t.Parallel()
	guid := "id 00000000-0000-0000-0000-000000000000 end"
	for _, c := range []struct{ in, want string }{
		{"ua=" + strings.Repeat("A", 2000) + " end", "ua=AAAAAAAA…[x2000] end"},
		{"a " + strings.Repeat("-=", 300) + " b", "a -=-=-=-=…[x300] b"},
		{strings.Repeat("abc ", 100), "abc abc …[x99]abc"},
		{guid, guid},
		{strings.Repeat("=", 31), strings.Repeat("=", 31)},
	} {
		got := packSeen().line(LogLine{At: judgeNow, Source: "FW", Text: c.in})
		if !strings.HasSuffix(got, "FW: "+c.want) {
			t.Errorf("%.40q is read as %.120q, want %.120q", c.in, got, c.want)
		}
	}
	// padding does not take the room of other lines
	var lines []LogLine
	for i := range 40 {
		lines = append(lines, LogLine{Ref: fmt.Sprint("p.", i), At: judgeNow, Source: "FW", Text: fmt.Sprintf("line-%d ", i) + strings.Repeat("*", 590)})
	}
	seen := packSeen()
	text, _ := watchPack(seen, watchInput{now: judgeNow, around: lines})
	seen.show(text)
	if seen.read() != 40 {
		t.Errorf("%d of 40 padded lines fit", seen.read())
	}
}

// firewallLines are n lines of 340 characters, one a minute from 11:00, each the first pick of its own moment.
func firewallLines(mark string, n int) []LogLine {
	start := time.Date(judgeNow.Year(), judgeNow.Month(), judgeNow.Day(), 11, 0, 0, 0, time.UTC)
	out := make([]LogLine, n)
	for i := range out {
		at := start.Add(time.Duration(i) * time.Minute)
		out[i] = LogLine{Ref: fmt.Sprint(mark, ".", i), At: at, Source: "FW", Text: fmt.Sprintf("%s-%02d %s", mark, i, filler(330))}
	}
	return out
}

// filler is n characters that are not padding.
func filler(n int) string {
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, "f%d=%d ", i, i*7919%10007)
	}
	return b.String()[:n]
}

func TestAFullPackKeepsTheNewestLines(t *testing.T) {
	t.Parallel()
	seen := packSeen()
	text, _ := watchPack(seen, watchInput{now: judgeNow, around: firewallLines("AR", 60)})
	if !strings.Contains(text, "AR-59 ") {
		t.Error("the newest line was cut")
	}
	if !strings.Contains(text, "more did not fit; log_lines finds them)") {
		t.Errorf("how to read the rest is not said: %s", text[len(text)-200:])
	}
	// what is in is printed in time order
	if a, b := strings.Index(text, "AR-58 "), strings.Index(text, "AR-59 "); a < 0 || a > b {
		t.Errorf("not in time order: %d %d", a, b)
	}
}

func TestAFullCheckKeepsTheSeriousAndNewestSteps(t *testing.T) {
	t.Parallel()
	lines := firewallLines("ST", 60)
	var steps []LogStep
	for i, l := range lines {
		s := LogStep{At: l.At, Source: "FW", Ref: l.Ref, Text: fmt.Sprintf("STEP-%02d %s", i, filler(200))}
		if i == 0 || i == 1 {
			s.Level = "high"
		}
		steps = append(steps, s)
	}
	text := checkPack(packSeen(), checkInput{now: judgeNow, steps: steps, around: lines})
	for _, want := range []string{"STEP-00 ", "STEP-01 ", "STEP-59 ", "STEP-58 "} {
		if !strings.Contains(text, want) {
			t.Errorf("the check lacks %q", want)
		}
	}
	if strings.Index(text, "STEP-00 ") > strings.Index(text, "STEP-59 ") {
		t.Error("the steps are not in time order")
	}
}

func TestTheLinesACheckRestsOnAreAllIn(t *testing.T) {
	t.Parallel()
	var cited []LogLine
	for i := range 10 {
		cited = append(cited, LogLine{Ref: fmt.Sprint("c.", i), At: judgeNow, Source: "FW", Text: fmt.Sprintf("CITED-%d %s", i, filler(590))})
	}
	seen := packSeen()
	text := checkPack(seen, checkInput{now: judgeNow, cited: cited})
	seen.show(text)
	if seen.read() != 10 {
		t.Errorf("%d of the 10 cited lines", seen.read())
	}
}

func TestAPackSaysWhichClockItsTimesAreOf(t *testing.T) {
	t.Parallel()
	seen := newLogSeen(JobLogDigest, time.FixedZone("x", 7*3600), func() time.Time { return judgeNow })
	text := checkPack(seen, checkInput{now: judgeNow})
	for _, want := range []string{"(UTC+07:00", "a time written inside a line is the device's own clock", "order things by the time in front"} {
		if !strings.Contains(strings.ToLower(text), strings.ToLower(want)) {
			t.Errorf("the pack does not say %q: %s", want, text)
		}
	}
}

func TestALookWithoutNewsSaysSoAndNewsPointsAtItsLine(t *testing.T) {
	t.Parallel()
	text, _ := watchPack(packSeen(), watchInput{now: judgeNow})
	if !strings.Contains(text, "NEW SINCE THE LAST LOOK: nothing. This is the daily look") {
		t.Errorf("a daily look: %s", text)
	}
	text, _ = watchPack(packSeen(), watchInput{now: judgeNow, asked: true})
	if !strings.Contains(text, "NEW SINCE THE LAST LOOK: nothing. A person asked for this look.") {
		t.Errorf("an asked look: %s", text)
	}
	news := manyNews("FW", 2)
	news[1].Line = news[0].Line
	text, _ = watchPack(packSeen(), watchInput{now: judgeNow, news: news, waiting: 2})
	if !strings.Contains(text, "(line L1)") {
		t.Errorf("the second news does not name its line: %s", text)
	}
}
