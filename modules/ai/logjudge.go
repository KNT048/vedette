package ai

// What the model may answer for the AI watch and the AI check, and what code makes of it. Nothing it says is taken on its word: a
// line counts only by the number of a line this run was sent, who it is about is read by the box from those lines, and a verdict that
// stands on nothing becomes "cannot tell". No call and no database here.

import (
	"slices"
	"strings"
)

// answerPoint is one point of a check.
type answerPoint struct {
	Text  string    `json:"text"`
	Lines oneOrMore `json:"lines"`
}

// checkAnswer is the answer of a check and of the second look at a finding (answer_check).
type checkAnswer struct {
	Verdict    string        `json:"verdict"` // attack | likely | nothing_found | cannot_tell
	Text       string        `json:"text"`
	Points     []answerPoint `json:"points"`
	More       []oneOrMore   `json:"more"` // lines that belong to the incident and are no step of it
	NotChecked oneOrMore     `json:"not_checked"`
}

var checkAnswerTool = &AnswerTool{Name: "answer_check", Description: "Give your answer about the evidence. It ends the check.", Schema: []byte(
	`{"type":"object","properties":{"verdict":{"type":"string","enum":["attack","likely","nothing_found","cannot_tell"]},"text":{"type":"string"},` +
		`"points":{"type":"array","items":{"type":"object","properties":{"text":{"type":"string"},"lines":{"type":"array","items":{"type":"string"}}},` +
		`"required":["text","lines"],"additionalProperties":false}},"more":{"type":"array","items":{"type":"array","items":{"type":"string"}}},` +
		`"not_checked":{"type":"array","items":{"type":"string"}}},"required":["verdict","text","points","more","not_checked"],"additionalProperties":false}`)}

// The verdicts of a check as the box shows them: unclear also covers "found nothing", told apart by FoundNothing.
const (
	verdictAttack  = "attack"
	verdictLikely  = "likely"
	verdictUnclear = "unclear"
)

// parseCheck reads an answer strictly: the format only, as parseWatchAnswer does (logwatch_task.go). What it says about lines is
// judged, not refused.
func parseCheck(text string) (checkAnswer, error) {
	return decodeAnswer(text, func(a *checkAnswer) error {
		return oneOf("verdict", a.Verdict, "attack", "likely", "nothing_found", "cannot_tell")
	})
}

// The limits of what is kept of an answer.
const (
	sayRunes       = 300
	innocentRunes  = 200
	textRunes      = 400
	pointRunes     = 200
	maxNotChecked  = 5
	maxLookLines   = 10 // of a finding, as the logs take them
	maxPointLines  = 5
	maxPoints      = 6
	maxFacts       = 3 // of a question
	maxMoreGroups  = 5
	maxCheckedMore = 10
)

// aiText is free text of a model as the box keeps it: one line, no link, at most n characters.
func aiText(s string, n int) string {
	s, _ = clipSentence(plainText(cleanText(s)), n)
	return s
}

func aiList(in []string) []string {
	out := []string{}
	for _, s := range in {
		if s = aiText(s, pointRunes); s != "" && len(out) < maxNotChecked {
			out = append(out, s)
		}
	}
	return out
}

// firstSentences is the first n sentences of s.
func firstSentences(s string, n int) string {
	r := []rune(s)
	for i := range r {
		if r[i] != '.' && r[i] != '!' && r[i] != '?' {
			continue
		}
		if (i+1 == len(r) || r[i+1] == ' ') && !abbrevAt(r, i) {
			if n--; n == 0 {
				return string(r[:i+1])
			}
		}
	}
	return s
}

// logRef is a stored line a statement rests on: its reference, and what the page shows of it before it is opened.
type logRef struct {
	Ref      string `json:"ref"`
	At       string `json:"at"`
	Source   string `json:"source"`
	SourceID string `json:"source_id,omitempty"`
}

func refOf(l LogLine) logRef {
	return logRef{Ref: l.Ref, At: FormatTS(l.At), Source: cleanLine(l.Source, 60), SourceID: l.SourceID}
}

// refsOf are the lines behind the numbers a model gave: only those this run was sent, each once, at most n.
func refsOf(seen *logSeen, numbers []string, n int) []logRef {
	out := []logRef{}
	for _, number := range numbers {
		l, ok := seen.lineOf(strings.TrimSpace(number))
		if ok && len(out) < n && !slices.ContainsFunc(out, func(r logRef) bool { return r.Ref == l.Ref }) {
			out = append(out, refOf(l))
		}
	}
	return out
}

func refIDs(refs []logRef) []string {
	out := make([]string, len(refs))
	for i, r := range refs {
		out[i] = r.Ref
	}
	return out
}

// What is still owed for a finding after its look was stored: a second look, or handing it to the rules of the logs.
const (
	todoConfirm = "confirm"
	todoTell    = "tell"
)

// lookResult is what a look keeps (ai_log_run.result of kind watch): references and a few sentences of the model, never a line.
type lookResult struct {
	News    []int64  `json:"news,omitempty"` // what waited for a look and was in its pack
	Read    int      `json:"read"`
	Sources []string `json:"sources,omitempty"`

	Call       string   `json:"call,omitempty"`
	What       string   `json:"what,omitempty"`
	Says       string   `json:"says,omitempty"`
	Innocent   string   `json:"innocent,omitempty"`
	NotChecked []string `json:"not_checked,omitempty"`
	Lines      []logRef `json:"lines,omitempty"`
	Instruct   bool     `json:"instruct,omitempty"` // a line of the look held words addressed to an AI
	Withheld   int      `json:"withheld,omitempty"`
	Unchecked  bool     `json:"unchecked,omitempty"` // it raised something on lines that could not be checked: its news waits once more

	Todo    string `json:"todo,omitempty"`
	Level   string `json:"level,omitempty"` // of the finding: medium | high
	Outcome string `json:"outcome,omitempty"`
	Story   string `json:"story,omitempty"`
	Who     string `json:"who,omitempty"`
}

// judgeWatch is what code makes of the answer of a look. A call for now is looked at a second time before anybody is told; one for
// today goes to the rules as medium; a kind that is no incident, and "no", are notes. A line that speaks to an AI is said and changes
// nothing. Told before, enough today and whom it is about are for the rules of the logs, from the lines themselves.
func judgeWatch(a watchAnswer, seen *logSeen) lookResult {
	r := lookResult{Call: a.Call, What: a.What, Says: aiText(a.Sentence, sayRunes), Innocent: aiText(a.Innocent, innocentRunes),
		NotChecked: aiList(a.NotChecked), Lines: refsOf(seen, a.Lines, maxLookLines), Instruct: seen.spokeToAI(), Withheld: seen.withheld}
	if a.Call == callNo || !noticedIncident(a.What) {
		return r
	}
	switch {
	case len(r.Lines) == 0:
		r.Unchecked = true
	case a.Call == callNow:
		r.Todo = todoConfirm
	default:
		r.Todo, r.Level = todoTell, "medium"
	}
	return r
}

// confirmedLevel is the level of a finding for now after the second look: one that looks like an attack is high, and so is sent. A
// second look that read a line speaking to an AI cannot take that away: whoever wrote the line would choose who is told.
func confirmedLevel(c checkResult) string {
	if c.Said == "attack" || c.Said == "likely" || c.Instruct {
		return "high"
	}
	return "medium"
}

// checkFacts is what code knows of the incident a check read.
type checkFacts struct {
	question bool            // its only news is a question: facts that help to answer, no verdict
	lost     bool            // some events of its sources in its time were only counted
	steps    map[string]bool // the lines that are steps already
}

type checkPoint struct {
	Text  string   `json:"text"`
	Lines []logRef `json:"lines"`
}

// checkResult is what a check keeps (ai_log_run.result of kind check and confirm).
type checkResult struct {
	Ask          bool         `json:"ask,omitempty"`      // queued for its question alone
	Instruct     bool         `json:"instruct,omitempty"` // a line it read held words addressed to an AI
	Verdict      string       `json:"verdict,omitempty"`
	Said         string       `json:"said,omitempty"` // the verdict as the model gave it: what the second look of a finding goes by
	FoundNothing bool         `json:"found_nothing,omitempty"`
	Text         string       `json:"text,omitempty"`
	Points       []checkPoint `json:"points,omitempty"`
	More         []string     `json:"more,omitempty"`
	NotChecked   []string     `json:"not_checked,omitempty"`
	Last         string       `json:"last,omitempty"` // the latest step of the story when it was read
	Todo         string       `json:"todo,omitempty"`
}

// judgeCheck is what code makes of the answer of a check. A point without a line it was sent goes. An attack that rests on no line is
// "cannot tell". "Found nothing" says so only when everything asked for was read: nothing read, cut, withheld, over the quota or a
// line that speaks to an AI, and it is "cannot tell" alone. A story that only asks a question gets no verdict.
func judgeCheck(a checkAnswer, seen *logSeen, f checkFacts) checkResult {
	r := checkResult{Said: a.Verdict, Instruct: seen.spokeToAI(), Verdict: verdictUnclear, Text: aiText(firstSentences(cleanText(a.Text), 2), textRunes), NotChecked: aiList(a.NotChecked)}
	most := maxPoints
	if f.question {
		most = maxFacts
	}
	for _, p := range a.Points {
		text, lines := aiText(p.Text, pointRunes), refsOf(seen, p.Lines, maxPointLines)
		if text != "" && len(lines) > 0 && len(r.Points) < most {
			r.Points = append(r.Points, checkPoint{Text: text, Lines: lines})
		}
	}
	if f.question {
		r.Verdict, r.Text = "", ""
		return r
	}
	switch a.Verdict {
	case "attack", "likely":
		if len(r.Points) > 0 {
			r.Verdict = a.Verdict
		} else {
			r.Text = ""
		}
	case "nothing_found":
		r.FoundNothing = seen.read() > 0 && !seen.cut && seen.withheld == 0 && !f.lost && !seen.spokeToAI()
	}
	var numbers []string
	for _, g := range a.More[:min(len(a.More), maxMoreGroups)] {
		numbers = append(numbers, g...)
	}
	for _, l := range refsOf(seen, numbers, maxCheckedMore) {
		if !f.steps[l.Ref] {
			r.More = append(r.More, l.Ref)
		}
	}
	return r
}
