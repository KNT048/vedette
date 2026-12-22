package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Commands to run by hand (S-AI-5). A person asks how to change a setting; the AI ends its answer by calling answer_with_commands with the
// words of the answer and up to askMaxBlocks blocks. The tool reads and writes nothing: the box checks each block, sends the risky lines back once so
// the AI can write them safer, and shows what is left marked on its line. An accepted call ends the question, so commands cost no extra
// model turn. Vedette never runs a command: the person copies it.

const (
	commandsTool     = "answer_with_commands"
	commandsMaxArgs  = 24 << 10 // the arguments of one call, encoded
	commandsMaxTries = 3        // calls of one question
	askMaxBlocks     = 5
	askMaxHolders    = 8
	askLongText      = 800
)

// AskCommand is one block (contract.ts AskCommand).
type AskCommand struct {
	Title        string           `json:"title"`
	Where        string           `json:"where"`
	Code         string           `json:"code"`
	Placeholders []AskPlaceholder `json:"placeholders"`
	SideEffect   string           `json:"side_effect"`
	Undo         string           `json:"undo"`
	UndoWarnings []ConfigWarning  `json:"undo_warnings"`
	Verify       string           `json:"verify"`
	Basis        string           `json:"basis"`
	BasedOn      string           `json:"based_on"`
	Check        []string         `json:"check"`
	Warnings     []ConfigWarning  `json:"warnings"`
	Device       *AskDevice       `json:"device"`
}

// AskDevice names a device of the inventory.
type AskDevice struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// AskPlaceholder is a value the box does not know, which the person fills in on the page.
type AskPlaceholder struct {
	Name    string `json:"name"`
	Label   string `json:"label"`
	Example string `json:"example"`
}

const (
	basisBox     = "box"
	basisGeneral = "general"
)

const commandsDesc = "Finish the answer with commands or configuration the person runs by hand. Nothing is run by the box. answer is the whole answer in words, its first paragraph one sentence with the conclusion; it ends the question when the box accepts the call. One block per place to run it. lines and undo hold one command per string, exactly as pasted. A value you do not know is a placeholder such as <ADMIN_NETWORK>, explained in placeholders. The box checks each block and may send risky lines back once."

const commandsSchema = `{"type":"object","properties":{"answer":{"type":"string"},"blocks":{"type":"array","items":{"type":"object","properties":{` +
	`"title":{"type":"string","description":"what it does, on which device"},"where":{"type":"string","description":"where to run it, e.g. PowerShell as administrator"},` +
	`"lines":{"type":"array","items":{"type":"string"},"description":"no interactive editor: write a file with tee or the like, change a line with sed after a backup; Windows policy registry values with reg add, never New-Item -Force"},"side_effect":{"type":"string","description":"what stops working, how not to lock yourself out"},` +
	`"undo":{"type":"array","items":{"type":"string"},"description":"reverses every change of lines"},"verify":{"type":"string","description":"how to check it works, from where"},` +
	`"basis":{"type":"string","enum":["box","general"],"description":"box only when a tool result itself gives the change, else general"},"based_on":{"type":"string"},` +
	`"device_id":{"type":"string","description":"the id of the one device it is for, as a tool gave it, else empty"},"placeholders":{"type":"array","items":{"type":"object","properties":{"name":{"type":"string"},"label":{"type":"string"},"example":{"type":"string"}},"required":["name","label","example"],"additionalProperties":false}}},` +
	`"required":["title","where","lines","side_effect","undo","verify","basis","based_on","device_id","placeholders"],"additionalProperties":false}}},"required":["answer","blocks"],"additionalProperties":false}`

type commandsIn struct {
	Answer string      `json:"answer"`
	Blocks []commandIn `json:"blocks"`
}

type commandIn struct {
	Title        string           `json:"title"`
	Where        string           `json:"where"`
	Lines        []string         `json:"lines"`
	SideEffect   string           `json:"side_effect"`
	Undo         []string         `json:"undo"`
	Verify       string           `json:"verify"`
	Basis        string           `json:"basis"`
	BasedOn      string           `json:"based_on"`
	DeviceID     string           `json:"device_id"`
	Placeholders []AskPlaceholder `json:"placeholders"`
}

var placeholderRE = regexp.MustCompile(`<[A-Z][A-Z0-9_]{0,40}>`)

// The kinds of risky line only this answer looks for, next to those of CheckConfig.
const (
	riskRemoteScript = "remote_script"
	riskDestructive  = "destructive"
	riskKeyReset     = "registry_reset"
)

var askRiskText = map[string]string{
	riskRemoteScript: "Downloads a program and runs it at once: whoever controls that address controls the device.",
	riskDestructive:  "Deletes or overwrites data that the undo cannot bring back.",
	riskKeyReset:     "On a key that exists already, New-Item -Force deletes the values in it. Create the key only when it is missing (Test-Path), or use reg add.",
}

const shellName = `(ba|z|k|da|a|fi)?sh`

var (
	fetchRE     = regexp.MustCompile(`(?i)\b(curl|wget|invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer|bitsadmin|certutil)\b`)
	runNameRE   = regexp.MustCompile(`(?i)^(` + shellName + `|python[\d.]*|perl|ruby|php|node|pwsh|powershell|source|\.|chmod|start-process|saps|iex|invoke-expression|msiexec|installer|\./\S+|&)$`)
	substRE     = regexp.MustCompile(`(?i)(\$\(|<\(|` + "`" + `)\s*(sudo\s+)?(curl|wget)\b`)
	remoteRunRE = regexp.MustCompile(`(?i)\b(iex|invoke-expression)\b|downloadstring\s*\(|\bcertutil\b.*-urlcache|\bmshta\s+["']?http|\bregsvr32\b.*http|\bmsiexec\b.*\bhttps?://|\b(powershell|pwsh)(\.exe)?\b.*\s-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{16,}`)
	decodeRE    = regexp.MustCompile(`(?i)\bbase64\s+(-d|--decode)\b`)

	destructiveRE = regexp.MustCompile(`(?i)\bmkfs(\.\w+)?\b|\bdd\b.*\bof=/dev/|\bwipefs\b|\bformat(\.com)?\s+[a-z]:|\bformat-volume\b|\bclear-disk\b|\b(rmdir|rd)\s+(/\S+\s+)*/s\b|\bdel\s+(/\S+\s+)*/s\b|` +
		`\bvssadmin\s+delete\s+shadows|\bwrite\s+erase\b|\berase\s+startup-config\b|\bexecute\s+factoryreset|/system\s+reset-configuration|\bfirstboot\b|\bdrop\s+(database|table)\b`)
	rmRE        = regexp.MustCompile(`(?i)^rm\s+(-\S+\s+)*-(\w*r\w*|-recursive)\b`)
	removeRE    = regexp.MustCompile(`(?i)\bremove-item\b.*\s-recurse\b`)
	rmHarmless  = regexp.MustCompile(`(?i)(^|/)(tmp|cache)/|\.(bak|old|orig|backup)[\w.-]*/?["']?$|\bhk(lm|cu)\b|\$env:temp`)
	keyResetRE  = regexp.MustCompile(`(?i)\bnew-item\b.*\bhk(lm|cu|cr|u|ey_\w+)\b.*\s-force\b`)
	accessRE    = regexp.MustCompile(`(?i)authorized_keys|nopasswd|\badd-localgroupmember\b.*\badministrators\b|\bnet\s+localgroup\s+administrators\b.*/add|\busermod\b.*\b(sudo|wheel|root)\b`)
	authLooseRE = regexp.MustCompile(`(?i)permitrootlogin\s+yes|permitemptypasswords\s+yes|passwordauthentication\s+yes|fdenytsconnections\b.*(-value|/d)\s+0\b|\benablelua\b.*(-value|/d)\s+0\b|allowunauthenticated`)
	protectRE   = regexp.MustCompile(`(?i)\bset-mppreference\b.*\bdisable\w*\s+(1|\$true)|\b(stop|suspend|remove)-service\b.*\b(mpssvc|windefend|bfe|wscsvc|sense)\b|\bset-service\b.*\b(mpssvc|windefend|bfe|sense)\b.*disabled|\bremove-netfirewallrule\b.*\s-all\b|\bdisable-netfirewallrule\b.*\s-all\b|\bufw\b.*\breset\b|\bsc(\.exe)?\s+(stop|delete)\s+(mpssvc|windefend)`)
	urlHostRE   = regexp.MustCompile(`(?i)\b(?:https?|ftp)://(?:[^\s/@"']*@)?([a-z0-9.-]+)`)
)

// checkCommands is CheckConfig plus what a shell can hide from it: it reads each command of a chain (&&, ||, ;, |) by itself, without sudo, a folder or options before
// the subcommand, and a command continued on the next lines as one, and looks for programs that are fetched and run, data that is destroyed and access that is opened.
// It is a net for a person's eyes and not a proof: a line without a mark can still be wrong, which the page says.
func checkCommands(code string) []ConfigWarning {
	out := []ConfigWarning{}
	add := func(line int, kind, text string) {
		if !slices.ContainsFunc(out, func(w ConfigWarning) bool { return w.Line == line && w.Kind == kind }) {
			out = append(out, ConfigWarning{Line: line, Kind: kind, Text: text})
		}
	}
	for _, w := range CheckConfig(code) {
		add(w.Line, w.Kind, w.Text)
	}
	lines := strings.Split(code, "\n")
	fetched := false // a line above downloads something: a later line that runs a file may run it
	for i := 0; i < len(lines); i++ {
		at, t := i+1, strings.TrimSpace(lines[i])
		for i+1 < len(lines) && (strings.HasSuffix(t, `\`) || strings.HasSuffix(t, "|") || strings.HasSuffix(t, "&&") || strings.HasSuffix(t, " `")) {
			i++
			t = strings.TrimSpace(strings.TrimRight(t, "\\`")) + " " + strings.TrimSpace(lines[i])
		}
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		parts := segments(t)
		fetch := false
		for _, p := range parts {
			for _, w := range CheckConfig(p) {
				add(at, w.Kind, w.Text)
			}
			f := strings.Fields(p)
			if len(f) == 0 {
				continue
			}
			runs := runNameRE.MatchString(f[0])
			switch {
			case fetch && runs, fetched && runs && !strings.EqualFold(f[0], "chmod") && !strings.EqualFold(f[0], "node"):
				add(at, riskRemoteScript, askRiskText[riskRemoteScript])
			case (rmRE.MatchString(p) || removeRE.MatchString(p)) && !rmHarmless.MatchString(p):
				add(at, riskDestructive, askRiskText[riskDestructive])
			}
			fetch = fetch || fetchRE.MatchString(f[0]) || decodeRE.MatchString(p)
		}
		fetched = fetched || fetch && regexp.MustCompile(`(?i)\s(-o|-O|--output\S*|-outfile|-destination)\b`).MatchString(t)
		for _, r := range []struct {
			re   *regexp.Regexp
			kind string
			text string
		}{
			{substRE, riskRemoteScript, askRiskText[riskRemoteScript]}, {remoteRunRE, riskRemoteScript, askRiskText[riskRemoteScript]}, {destructiveRE, riskDestructive, askRiskText[riskDestructive]},
			{accessRE, RiskCredential, "Gives an account or a key more access."}, {authLooseRE, RiskAuthOff, riskText[RiskAuthOff]}, {protectRE, RiskProtectOff, riskText[RiskProtectOff]},
		} {
			if r.re.MatchString(t) {
				add(at, r.kind, r.text)
			}
		}
		if keyResetRE.MatchString(t) && !strings.Contains(strings.ToLower(t), "test-path") {
			add(at, riskKeyReset, askRiskText[riskKeyReset])
		}
	}
	slices.SortStableFunc(out, func(a, b ConfigWarning) int { return a.Line - b.Line })
	return out
}

// segments splits a shell line at &&, ||, ; and | outside quotes, and takes sudo with its options, a folder and options before a subcommand off each part, so
// "sudo -n /usr/sbin/ufw --force disable" reads "ufw disable".
func segments(line string) []string {
	var parts []string
	var b strings.Builder
	quote := rune(0)
	for _, r := range line {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
			b.WriteRune(r)
		case r == '"' || r == '\'':
			quote = r
			b.WriteRune(r)
		case r == ';' || r == '|' || r == '&':
			parts = append(parts, b.String())
			b.Reset()
		default:
			b.WriteRune(r)
		}
	}
	parts = append(parts, b.String())
	var out []string
	for _, p := range parts {
		f := strings.Fields(p)
		for len(f) > 0 && (f[0] == "sudo" || f[0] == "doas" || f[0] == "env" || f[0] == "nohup" || f[0] == "exec") {
			f = f[1:]
			for len(f) > 0 && strings.HasPrefix(f[0], "-") {
				if withValue := f[0] == "-u" || f[0] == "-g" || f[0] == "--user"; withValue && len(f) > 1 {
					f = f[1:]
				}
				f = f[1:]
			}
		}
		if len(f) == 0 {
			continue
		}
		if i := strings.LastIndexByte(f[0], '/'); i > 0 && !strings.HasPrefix(f[0], "./") && strings.HasPrefix(f[0], "/") {
			if n := f[0][i+1:]; strings.HasPrefix(f[0], "/bin/") || strings.HasPrefix(f[0], "/sbin/") || strings.HasPrefix(f[0], "/usr/") {
				f[0] = n
			}
		}
		if f[0] == "ufw" {
			f = slices.DeleteFunc(f, func(w string) bool { return strings.HasPrefix(w, "--") })
		}
		out = append(out, strings.Join(f, " "))
	}
	return out
}

// urlHosts lists the hosts of the web addresses in the code, once each: the person checks where a download comes from. Example names and placeholders are left out.
func urlHosts(code string) []string {
	var out []string
	for _, m := range urlHostRE.FindAllStringSubmatch(code, -1) {
		h := strings.ToLower(strings.Trim(m[1], ".-"))
		if a, err := netip.ParseAddr(h); h == "" || h == "localhost" || err == nil && a.IsValid() || slices.Contains(out, h) { // addresses are listed already
			continue
		}
		out = append(out, h)
	}
	return out
}

// commandText is one text field of a block: one line, no web address (a model never supplies a link), cut at a sentence end.
func commandText(s string, n int) string {
	t, _ := clipSentence(plainText(cleanText(s)), n)
	return t
}

// readCommands checks the blocks of one call. The error says what to correct, for the model.
func readCommands(raw string, trusted []netip.Addr, devices []AssetRow) (string, []AskCommand, error) {
	var in commandsIn
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || dec.More() {
		return "", nil, errBadArgs{"answer and blocks do not follow the schema"}
	}
	if _, err := parseAsk(in.Answer); err != nil {
		return "", nil, errBadArgs{"answer is empty"}
	}
	if len(in.Blocks) == 0 || len(in.Blocks) > askMaxBlocks {
		return "", nil, errBadArgs{fmt.Sprintf("give 1 to %d blocks", askMaxBlocks)}
	}
	out := make([]AskCommand, 0, len(in.Blocks))
	for i, b := range in.Blocks {
		bad := func(what string) error { return errBadArgs{fmt.Sprintf("block %d: %s", i+1, what)} }
		code, ok := codeBlock(b.Lines)
		undo, uok := codeBlock(b.Undo)
		if !ok || !uok {
			return "", nil, bad(fmt.Sprintf("one command per string, no line break inside it, at most %d lines of %d characters", briefMaxLines, briefLineRunes))
		}
		c := AskCommand{Title: commandText(b.Title, briefTitleRunes), Where: commandText(b.Where, briefTitleRunes), Code: code, SideEffect: commandText(b.SideEffect, askLongText),
			Undo: undo, Verify: commandText(b.Verify, askLongText), Basis: b.Basis, BasedOn: commandText(b.BasedOn, briefTitleRunes)}
		switch {
		case c.Code == "":
			return "", nil, bad("lines is empty")
		case c.Title == "" || c.Where == "" || c.SideEffect == "" || c.Verify == "":
			return "", nil, bad("title, where, side_effect and verify must each say something")
		case c.Undo == "":
			return "", nil, bad("undo is empty: give the lines that put it back, or a comment line that says why it cannot be undone")
		case c.Basis != basisBox && c.Basis != basisGeneral:
			return "", nil, bad("basis is box or general")
		}
		c.Placeholders = placeholders(b.Placeholders, c.Code+"\n"+c.Undo)
		c.Check = []string{}
		for _, a := range untrustedAddrs(c.Code+"\n"+c.Undo, trusted) {
			host, _, _ := strings.Cut(a, "/")
			if ip, err := netip.ParseAddr(host); err != nil || !ip.IsLoopback() { // the machine itself needs no check
				c.Check = append(c.Check, a)
			}
		}
		for _, h := range urlHosts(c.Code + "\n" + c.Undo) {
			if !slices.Contains(c.Check, h) {
				c.Check = append(c.Check, h)
			}
		}
		c.Warnings, c.UndoWarnings = checkCommands(c.Code), []ConfigWarning{}
		for _, w := range checkCommands(c.Undo) { // an undo loosens a rule by its nature: only what harms whoever runs it is marked
			if slices.Contains([]string{riskRemoteScript, riskDestructive, riskKeyReset}, w.Kind) {
				c.UndoWarnings = append(c.UndoWarnings, w)
			}
		}
		if k := slices.IndexFunc(devices, func(r AssetRow) bool { return r.ID == b.DeviceID && !r.IsBox }); k >= 0 {
			c.Device = &AskDevice{ID: devices[k].ID, Name: clip(devices[k].Name, 80)}
		}
		out = append(out, c)
	}
	return in.Answer, out, nil
}

// placeholders lists the placeholders the text really has, in order, with the model's words for each when it gave them.
func placeholders(given []AskPlaceholder, text string) []AskPlaceholder {
	out := []AskPlaceholder{}
	for _, name := range placeholderRE.FindAllString(text, -1) {
		if len(out) == askMaxHolders || slices.ContainsFunc(out, func(p AskPlaceholder) bool { return p.Name == name }) {
			continue
		}
		words := strings.ToLower(strings.ReplaceAll(strings.Trim(name, "<>"), "_", " "))
		p := AskPlaceholder{Name: name, Label: strings.ToUpper(words[:1]) + words[1:]}
		for _, g := range given {
			if strings.Trim(g.Name, "<> ") == strings.Trim(name, "<>") {
				p.Example = commandText(g.Example, 80)
				if l := commandText(g.Label, 80); l != "" {
					p.Label = l
				}
			}
		}
		out = append(out, p)
	}
	return out
}

// commandsImpl is the tool of one question.
func (ts *toolSession) commandsImpl() toolImpl {
	return toolImpl{Tool: Tool{Name: commandsTool, Description: commandsDesc, Access: AccessRead, Enabled: true, Jobs: []Job{JobAskMyData}, Schema: json.RawMessage(commandsSchema)},
		class: toolBox,
		parse: func(raw json.RawMessage) (map[string]any, error) { return map[string]any{"raw": string(raw)}, nil },
		run: func(ctx context.Context, a map[string]any) (toolOut, error) {
			return ts.takeCommands(ctx, str(a, "raw"))
		}}
}

// takeCommands checks one call and, when it holds up, keeps its blocks and ends the question with its answer.
func (ts *toolSession) takeCommands(ctx context.Context, raw string) (toolOut, error) {
	var devices []AssetRow
	if d := ts.data; d != nil {
		var err error
		if devices, err = d.Assets(ctx); err != nil {
			return toolOut{}, readFailed(err)
		}
	}
	answer, blocks, err := readCommands(raw, trustedAddrs(ts.typed, devices), devices)
	if err != nil {
		return toolOut{}, err
	}
	// what a person will read and paste goes through the after-AI hooks in the form it is shown (INV-12). A masked command would be
	// another command, so any hit refuses the call.
	hctx, cancel := context.WithTimeout(ctx, ts.svc.hookTimeout())
	defer cancel()
	for i, b := range blocks {
		text := strings.Join([]string{b.Title, b.Where, b.Code, b.SideEffect, b.Undo, b.Verify, b.BasedOn}, "\n")
		for _, p := range b.Placeholders {
			text += "\n" + p.Label + "\n" + p.Example
		}
		r, err := ts.hooks.Run(hctx, AfterAI, text)
		if err != nil {
			return toolOut{}, errToolFailed{"the blocks could not be checked in time"}
		}
		if r.Outcome != OutcomePass {
			ts.addHits(r, StepAnswer, "")
			return toolOut{}, errBadArgs{fmt.Sprintf("block %d holds text a rule of the company stops (%s): write it with a placeholder, or without it", i+1, hookNameList(r))}
		}
	}
	if risky := riskyLines(blocks); risky != "" && !ts.repaired && !ts.last {
		ts.repaired = true
		return toolOut{}, errBadArgs{"the box finds these lines risky:\n" + risky + "Write them safer when the change can be made another way, then call again. When a line is needed as it is, keep it and say why in side_effect; the page marks it."}
	}
	ts.commands, ts.answer = blocks, answer
	return toolOut{Text: "accepted", Summary: plural(len(blocks), "command block", "command blocks")}, nil
}

func riskyLines(blocks []AskCommand) string {
	var b strings.Builder
	for i, c := range blocks {
		for _, w := range c.Warnings {
			if w.Kind == RiskCredential { // signing in needs an account: the page marks the line, another try would not avoid it
				continue
			}
			fmt.Fprintf(&b, "block %d, line %d: %s\n", i+1, w.Line, w.Text)
		}
		for _, w := range c.UndoWarnings {
			fmt.Fprintf(&b, "block %d, undo line %d: %s\n", i+1, w.Line, w.Text)
		}
	}
	return b.String()
}

// trustedAddrs are the addresses a block may name without a "check this address" note: the ones the person typed in this conversation and those of
// the inventory. A tool result is not one: a device or a log line writes part of it.
func trustedAddrs(typed string, devices []AssetRow) []netip.Addr {
	var out []netip.Addr
	for _, m := range ipv4Like.FindAllString(typed, -1) {
		host, _, _ := strings.Cut(m, "/")
		if a, err := netip.ParseAddr(host); err == nil {
			out = append(out, a)
		}
	}
	for _, r := range devices {
		if a, err := netip.ParseAddr(r.IP); err == nil && a.Zone() == "" {
			out = append(out, a.Unmap())
		}
	}
	return out
}
