package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/knt048/vedette/modules/ai/provider"
)

// Lines of the logs reach a model on three paths: a data block, the result of a lookup and the arguments of a lookup. On each of them a
// line is full of what the built-in checks take for personal data or another topic, and one line must never stop a run.

// hostileLines are twenty lines with what stops or masks other text: numbers of 9, 10 and 12 digits, a name after an account word, an
// e-mail address, an off-topic word, and two secrets. Line 7 holds the word the company's hook watches.
func hostileLines() []string {
	lines := []string{
		"L1 14:00:01 FW-HQ: session 123456789 closed",
		"L2 14:00:02 FW-HQ: logid=0100032001 action=accept",
		"L3 14:00:03 FW-HQ: bytes=123456789012",
		"L4 14:00:04 FW-HQ: user=First Last remip=203.0.113.7",
		"L5 14:00:05 MAIL: login john@company.vn from 203.0.113.7",
		"L6 14:00:06 WEB: GET /movie/recipe.php",
		"L7 14:00:07 DC01: opened Bluebird.xlsx",
		"L8 14:00:08 DC01: net user admin Sup3rSecret1 /add",
		"L9 14:00:09 SW: snmp-server community s3cretcommunity RO",
	}
	for i := len(lines) + 1; i <= 20; i++ {
		lines = append(lines, fmt.Sprintf("L%d 14:00:%02d DC01: ordinary line", i, i))
	}
	return lines
}

// untouched are the parts of hostileLines that must reach the model as written.
var untouched = []string{"session 123456789 closed", "logid=0100032001", "bytes=123456789012", "user=First Last remip=203.0.113.7", "john@company.vn", "/movie/recipe.php"}

func checkHostile(t *testing.T, got string, withheld bool) {
	t.Helper()
	for _, w := range untouched {
		if !strings.Contains(got, w) {
			t.Errorf("%q did not reach the model", w)
		}
	}
	if strings.Contains(got, "s3cretcommunity") {
		t.Error("a device secret reached the model")
	}
	if strings.Contains(got, "Bluebird") {
		t.Error("the word of the company's hook reached the model")
	}
	if strings.Contains(got, withheldLine) != withheld {
		t.Errorf("the line %q: present = %v", withheldLine, !withheld)
	}
}

// maskPasswords stands for the masking of the logs module, run a second time.
func maskPasswords(line string) string { return strings.ReplaceAll(line, "Sup3rSecret1", "***") }

func TestLinesOfADataBlockPassTheBuiltInChecksAndTheCompanyRulesLineByLine(t *testing.T) {
	t.Parallel()
	for _, action := range []HookAction{ActionBlock, ActionMask, ActionApprove} {
		t.Run(string(action), func(t *testing.T) {
			t.Parallel()
			e := newEngine(t, func(c *Config) { c.MaskLine = maskPasswords })
			e.add("Claude", LocationCloud)
			e.hook("project names", "Bluebird", BeforeAI, action)
			res, err := e.RunJob(context.Background(), JobSpec{Job: JobLogDigest, Actor: "system", LogRun: true, Task: "Read the lines.", Question: "What is there?",
				Data: []DataBlock{Untrusted(SourceLogLines, "lines", strings.Join(hostileLines(), "\n"))}, MaxTokens: 100, Summary: "Looked"})
			if err != nil {
				t.Fatal(err)
			}
			got := sent(e.requests()[0])
			checkHostile(t, got, action != ActionMask)
			if strings.Contains(got, "Sup3rSecret1") {
				t.Error("the masking of the logs did not run again")
			}
			if want := map[HookAction]int{ActionBlock: 1, ActionApprove: 1, ActionMask: 0}[action]; res.Withheld != want {
				t.Errorf("withheld = %d, want %d", res.Withheld, want)
			}
			if action == ActionMask && !strings.Contains(got, "L7 14:00:07 DC01: opened [masked].xlsx") {
				t.Errorf("the line is not masked: %s", got)
			}
			row := e.lastRow()
			if !strings.Contains(strings.Join(row.Hooks, ","), "project names") {
				t.Errorf("hooks of the row = %v", row.Hooks)
			}
			if action == ActionBlock && !strings.Contains(row.Summary, "1 line withheld by a company rule") {
				t.Errorf("summary = %q", row.Summary)
			}
		})
	}
}

// The same block under another source still stops the run: only the lines of the logs are read line by line.
func TestADataBlockThatIsNotLogLinesIsStillStoppedWhole(t *testing.T) {
	t.Parallel()
	e := newEngine(t)
	e.add("Claude", LocationCloud)
	_, err := e.RunJob(context.Background(), JobSpec{Job: JobLogDigest, Actor: "system", LogRun: true, Task: "Read.", Question: "What is there?",
		Data: []DataBlock{Untrusted(SourceDevice, "a device", "serial 123456789")}, MaxTokens: 100, Summary: "Looked"})
	if err == nil || len(e.requests()) != 0 {
		t.Fatalf("err %v, %d requests", err, len(e.requests()))
	}
}

// linesSession is a tool session of job with one lookup that answers with hostileLines and records the arguments it got.
func linesSession(e *engine, job Job, got *map[string]any, answer ...string) *toolSession {
	ts := e.newToolSession(context.Background(), job)
	ts.impl, ts.tools = map[string]toolImpl{}, nil
	text := strings.Join(hostileLines(), "\n")
	if len(answer) > 0 {
		text = answer[0]
	}
	ts.impl["log_lines"] = toolImpl{Tool: Tool{Name: "log_lines", Access: AccessRead, Enabled: true, Jobs: []Job{job}, Schema: json.RawMessage(`{"type":"object"}`)},
		class: toolBox, lines: true, run: func(_ context.Context, args map[string]any) (toolOut, error) {
			*got = args
			return toolOut{Text: text, Summary: "20 lines", Cite: "Logs: lines", Table: &AskTable{}}, nil
		}}
	ts.tools = append(ts.tools, ts.impl["log_lines"].Tool)
	return ts
}

// permitLogLines lets job call the lookup of these tests.
func permitLogLines(t *testing.T, job Job) {
	t.Helper()
	old := jobPowers[job]
	p := old
	p.classes, p.boxTools = append([]toolClass{toolBox}, old.classes...), append([]string{"log_lines"}, old.boxTools...)
	jobPowers[job] = p
	t.Cleanup(func() { jobPowers[job] = old })
}

// The result of a lookup of lines, in Ask and in the log jobs alike.
func TestTheResultOfALookupOfLinesIsReadLineByLine(t *testing.T) {
	permitLogLines(t, JobAskMyData) // no t.Parallel: the table of powers is shared
	permitLogLines(t, JobLogInvestigate)
	for _, job := range []Job{JobAskMyData, JobLogInvestigate} {
		for _, action := range []HookAction{ActionBlock, ActionMask, ActionApprove} {
			t.Run(string(job)+" "+string(action), func(t *testing.T) {
				e := newEngine(t, func(c *Config) { c.MaskLine = maskPasswords })
				e.hook("project names", "Bluebird", BeforeAI, action)
				var args map[string]any
				ts := linesSession(e, job, &args)
				res := ts.runCall(context.Background(), e.harness.Load().runner, Prompt{Fence: "f3nce"}, toolCall("log_lines", `{"any":["john@company.vn","123456789"]}`), 0, 0)
				if res.IsError {
					t.Fatalf("%+v", res)
				}
				if fmt.Sprint(args["any"]) != "[john@company.vn 123456789]" {
					t.Errorf("the arguments were masked: %v", args)
				}
				if !strings.HasPrefix(res.Content, "<<<DATA-f3nce kind=log_lines ") || !strings.HasSuffix(res.Content, "<<<END-DATA-f3nce>>>") {
					t.Errorf("not fenced as lines: %.80s", res.Content)
				}
				checkHostile(t, res.Content, action != ActionMask)
				if strings.Contains(res.Content, "Sup3rSecret1") {
					t.Error("the masking of the logs did not run again")
				}
				want := map[HookAction]int{ActionBlock: 1, ActionApprove: 1, ActionMask: 0}[action]
				if ts.linesWithheld != want {
					t.Errorf("withheld = %d, want %d", ts.linesWithheld, want)
				}
				if len(ts.cites) != 1 {
					t.Errorf("the source is not named: %v", ts.cites)
				}
				if (ts.table != nil) != (action != ActionBlock && action != ActionApprove && action != ActionMask) {
					t.Errorf("a table of lines a rule acted on: %v", ts.table != nil)
				}
				if len(ts.calls) != 1 || (want == 1 && !strings.Contains(ts.calls[0].Result, "1 line withheld")) {
					t.Errorf("calls = %+v", ts.calls)
				}
			})
		}
	}
}

// A hook of the company on the arguments of a lookup still stops the call.
func TestACompanyRuleOnArgumentsStillStopsALookupOfLines(t *testing.T) {
	permitLogLines(t, JobLogInvestigate)
	e := newEngine(t)
	e.hook("payroll", "payroll", BeforeTool, ActionBlock)
	var args map[string]any
	ts := linesSession(e, JobLogInvestigate, &args)
	res := ts.runCall(context.Background(), e.harness.Load().runner, Prompt{Fence: "f3nce"}, toolCall("log_lines", `{"any":["payroll"]}`), 0, 0)
	if !res.IsError || args != nil {
		t.Fatalf("%+v %v", res, args)
	}
}

// A result longer than one result may be is cut after a whole line, and the run says something was left out.
func TestALongResultOfLinesIsCutAfterAWholeLine(t *testing.T) {
	permitLogLines(t, JobLogInvestigate)
	e := newEngine(t)
	var args map[string]any
	ts := linesSession(e, JobLogInvestigate, &args, strings.Repeat("L1 14:00:00 DC01: "+strings.Repeat("x", 82)+"\n", 400))
	res := ts.runCall(context.Background(), e.harness.Load().runner, Prompt{Fence: "f3nce"}, toolCall("log_lines", `{}`), 0, 0)
	lines := strings.Split(res.Content, "\n")
	if res.IsError || len(res.Content) > 24<<10+200 || lines[len(lines)-2] != "[result truncated]" || !strings.HasSuffix(lines[len(lines)-3], "xxxx") || len(lines[len(lines)-3]) != 100 || !ts.leftOut {
		t.Fatalf("%d bytes, leftOut %v, last lines %q", len(res.Content), ts.leftOut, lines[max(len(lines)-3, 0):])
	}
}

// Ask itself: a lookup of lines in a question, from the question to the answer.
func TestAskReadsLinesThroughALookup(t *testing.T) {
	permitLogLines(t, JobAskMyData)
	e := newEngine(t)
	e.add("Claude", LocationCloud)
	e.hook("project names", "Bluebird", BeforeAI, ActionBlock)
	var args map[string]any
	e.play(reply{calls: []provider.ToolCall{toolCall("log_lines", `{"any":["john@company.vn"]}`)}}, reply{text: "One sign-in."})
	ts := linesSession(e, JobAskMyData, &args)
	_, err := e.RunJob(context.Background(), JobSpec{Job: JobAskMyData, Actor: "op@acme.example", Task: "Answer.", Question: "Who signed in?", tools: ts, MaxTokens: 100, Summary: "Answered"})
	if err != nil {
		t.Fatal(err)
	}
	checkHostile(t, sent(e.requests()[1]), true)
}

// Once a lookup of lines gave a run its lines, nothing goes to a connection outside the network: a line could ask the model to send.
func TestAfterLinesWereReadNoConnectionOutsideTheNetworkIsCalled(t *testing.T) {
	permitLogLines(t, JobAskMyData)
	e := newEngine(t)
	var args map[string]any
	ts := linesSession(e, JobAskMyData, &args)
	outside := 0
	ts.impl["conn_x__read"] = toolImpl{Tool: Tool{Name: "conn_x__read", Access: AccessRead, Enabled: true, Jobs: []Job{JobAskMyData}, ConnectorID: "x", Schema: json.RawMessage(`{"type":"object"}`)},
		class: toolConnOut, run: func(context.Context, map[string]any) (toolOut, error) {
			outside++
			return toolOut{Text: "ok"}, nil
		}}
	ts.tools = append(ts.tools, ts.impl["conn_x__read"].Tool)
	if ts.linesRead {
		t.Fatal("read before anything ran")
	}
	hooks := e.harness.Load().runner
	ts.runCall(context.Background(), hooks, Prompt{Fence: "f3nce"}, toolCall("log_lines", `{}`), 0, 0)
	if !ts.linesRead {
		t.Fatal("the run does not know it read lines")
	}
	res := ts.runCall(context.Background(), hooks, Prompt{Fence: "f3nce"}, toolCall("conn_x__read", `{}`), 1, 0)
	if !res.IsError || !strings.Contains(res.Content, "after log lines were read") || outside != 0 {
		t.Fatalf("%+v, %d calls", res, outside)
	}
}

// The search runs on the words as written; what is kept of them, in the AI log and with an answer, holds no personal data.
func TestTheRecordOfASearchOfLinesHoldsNoPersonalData(t *testing.T) {
	permitLogLines(t, JobLogInvestigate)
	e := newEngine(t)
	var args map[string]any
	ts := linesSession(e, JobLogInvestigate, &args)
	hooks := e.harness.Load().runner
	ts.runCall(context.Background(), hooks, Prompt{Fence: "f3nce"}, toolCall("log_lines", `{"any":["john@company.vn"]}`), 0, 0)
	ts.runCall(context.Background(), hooks, Prompt{Fence: "f3nce"}, toolCall("log_lines", `{"any":["123456789"]}`), 0, 1)
	if fmt.Sprint(args["any"]) != "[123456789]" || len(ts.calls) != 2 {
		t.Fatalf("%v %+v", args, ts.calls)
	}
	for i, w := range []string{"john@company.vn", "123456789"} {
		if strings.Contains(ts.calls[i].Args, w) || strings.Contains(ts.acts[i].Args, w) {
			t.Errorf("%q is recorded: %q, %q", w, ts.calls[i].Args, ts.acts[i].Args)
		}
	}
}

// A line that opens a key block hides what follows it on its own line, never the lines after it: anybody who reaches the network can
// write such a line.
func TestNothingOneLineOfTheLogsHoldsReachesPastItsEnd(t *testing.T) {
	t.Parallel()
	for name, decoy := range map[string]string{
		"key header": "-----BEGIN " + "PRIVATE KEY-----",
		"nbsp":       "-----BEGIN PRIVATE\u00a0" + "KEY-----",
		"ppk":        "Private-Lines: 3",
		"block":      "password: |",
	} {
		r, err := NewHookRunner(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		text := "L1 ua=" + decoy + "\n  ATTACKLINE one\n  ATTACKLINE two\n-----END " + "PRIVATE KEY-----"
		got, err := r.checkLines(context.Background(), text, nil)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(got.Text, "ATTACKLINE") != 2 {
			t.Errorf("%s: %q", name, got.Text)
		}
	}
}
