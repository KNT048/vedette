package exposure

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	corerun "github.com/knt048/vedette/core/run"
)

// A minimal client of the Greenbone Management Protocol (GMP, XML over the gvmd unix socket) for the optional deep scan
// (S-EXP-2, CONTRACT INV-25). It speaks only the commands the scan needs: authenticate, get_feeds and get_configs
// (readiness), create/modify_config, create_port_list, create_target, create_task, start_task, get_tasks, get_reports, stop_task and
// the deletes that clean up after a scan (get_port_lists only to find Vedette's leftover port lists). gvmd is a separate program in Greenbone's own containers; nothing of it is linked here.
//
// Every answer is untrusted input: one answer is at most a few MiB (gmpMaxAnswer, gmpMaxReport), it is parsed
// strictly into the fields the scan reads (encoding/xml expands no external entity and reads only UTF-8), a status that is not 2xx
// is an error, and an id that is not a UUID is refused before it is put into the next command.

// Fixed objects of a Greenbone Community Edition install (its feed's data objects).
const (
	gmpFullAndFast = "daba56c8-73ec-11df-a475-002264764cea" // scan config "Full and fast"
	gmpOpenVAS     = "08b69003-5fc2-4037-a479-93b440211c73" // scanner "OpenVAS Default"

	// gbObjectPrefix starts the name of every port list, target and task Vedette creates, so a scan can find and remove its own
	// leftovers.
	gbObjectPrefix = "vedette-scan-"
	// gmpBruteOID is the feed's "Options for Brute Force NVTs" (family Settings): its checkboxes "Disable brute force checks" and
	// "Disable default account checks" set the KB keys that credential tests in other families read, so turning the families off
	// alone does not stop them.
	gmpBruteOID = "1.3.6.1.4.1.25623.1.0.103697"
	// gmpGlobalOID is the feed's "Global variable settings" (family Settings): its checkbox "Enable generic web application scanning"
	// turns on the generic SQL injection, XSS and directory-traversal fuzzing of the web application tests. It is off at every level:
	// the web scanner (ZAP) is Vedette's web attack engine, and on a measured deep scan the generic tests held the scan for 53 of its 88
	// minutes and found nothing (#915 before it).
	gmpGlobalOID = "1.3.6.1.4.1.25623.1.0.12288"
	gmpWebFamily = "Web application abuses"
	// GreenboneMinQoD is the lowest quality of detection a result is read with (Greenbone's own default filter is 70).
	GreenboneMinQoD = 70

	gmpMaxAnswer = 1 << 20 // bytes of an answer other than a report
	gmpMaxReport = 8 << 20 // bytes of a report; a bigger one is refused, never cut
	// gmpMaxPrefs bounds the one answer that lists every preference of a scan config (readBack): a copy of "Full and fast"
	// carries the scanner preferences and every NVT preference of the feed (measured on a test box's gvmd: 394 KB, 1,301
	// preferences; the cap leaves room for ten times that). A bigger answer is refused, never cut.
	gmpMaxPrefs = 4 << 20
	// gmpMaxNVTs bounds a get_nvts answer of one family without details (levelNVTs): the community feed's Web application abuses
	// has some thousands of NVTs, a few hundred bytes each. A bigger answer is refused, never cut.
	gmpMaxNVTs    = 16 << 20
	gmpCmdTimeout = 2 * time.Minute
	gmpMaxResults = 2000 // results a report may hold before it is refused
	gmpMaxCVEs    = 50   // CVE ids kept per result
	gmpMaxName    = 200
	gmpMaxText    = 400
	// gmpMaxDescription bounds the description of an OpenVAS issue (gmpDescription): the summary, the detection result and the
	// insight, affected and impact texts of one result together.
	gmpMaxDescription = 1500
)

// gmpDisruptiveFamilies are the families of "Full and fast" that guess passwords, log in with default accounts or try to crash a
// service: each on only when the run's mode allows its group (gmpLoginFamilies: password guessing and default logins; gmpDoSFamily:
// denial of service).
var (
	gmpLoginFamilies      = []string{"Brute force attacks", "Default Accounts"}
	gmpDoSFamily          = "Denial of Service"
	gmpDisruptiveFamilies = append(slices.Clone(gmpLoginFamilies), gmpDoSFamily)
)

// gmpWebFuzzOff are the generic "Directory Traversal / File Inclusion" active checks (Web Root, Web Dirs, Web URL Parameter) of the
// family Web application abuses. They have a script timeout of 30 minutes each, the first of them is not gated by the checkbox
// "Enable generic web application scanning", and on a measured scan all three ran to their timeout without a result. They are left out
// of the config at every level; the rest of the family stays as "Full and fast" selects it.
var gmpWebFuzzOff = []string{
	"1.3.6.1.4.1.25623.1.0.106756", // Web Root
	"1.3.6.1.4.1.25623.1.0.113002", // Web URL Parameter
	"1.3.6.1.4.1.25623.1.0.117574", // Web Dirs
}

// gmpCheckbox is one checkbox of an NVT's preferences that Vedette's config must hold before a task starts: set on every scan and
// read back (fail closed). Its id is read from gvmd.
type gmpCheckbox struct {
	oid, name, value string
}

// gbLevel is one of Vedette's scan configs, each a copy of "Full and fast" of its own. A level is data: which disruptive families
// are on, safe_checks, the checkboxes and the NVTs left out. Everything else is "Full and fast" as Greenbone ships it. A level never
// changes into another: each has its config, found by name.
type gbLevel struct {
	name       string   // the config's name in Greenbone
	text       string   // what it does, for the check line and the probe log
	families   []string // the disruptive families on (of gmpDisruptiveFamilies); every other one is off
	safeChecks string   // "yes" or "no"
	prefs      []gmpCheckbox
	webOff     []string // NVTs of the family Web application abuses left out of the config
}

// gbDeep is the level of a deep scan without any disruptive group; gbDisruptive the one with every group.
var (
	gbDeep       = levelFor(false, false, false)
	gbDisruptive = levelFor(true, true, true)
)

// levelOf is the config of a scan mode (only a Full mode reaches Greenbone): one level per mask of the disruptive groups it allows.
func levelOf(m ScanMode) gbLevel {
	m = m.norm()
	return levelFor(m.DoS, m.Logins, m.Change)
}

// levelFor is the level of a mask of the disruptive groups: the Brute force and Default Accounts families and the two checkboxes
// of "Options for Brute Force NVTs" follow password guessing, the Denial of Service family follows denial of service, and
// safe_checks is off only when both denial of service and the exploit checks that may change data are allowed: that one scanner
// option gates the denial-of-service and the destructive NVTs of every family together, so either group off keeps it on (narrower).
// Levels with the same content share a name, so at most six configs exist; the two of no group and of every group keep their names.
func levelFor(dos, logins, change bool) gbLevel {
	safe := !dos || !change
	lv := gbLevel{safeChecks: map[bool]string{true: "yes", false: "no"}[safe], webOff: gmpWebFuzzOff,
		prefs: []gmpCheckbox{
			{gmpBruteOID, "Disable brute force checks", map[bool]string{true: "no", false: "yes"}[logins]},
			{gmpBruteOID, "Disable default account checks", map[bool]string{true: "no", false: "yes"}[logins]},
			{gmpGlobalOID, "Enable generic web application scanning", "no"},
		}}
	name, text := "vedette-deep", "Full and fast, every non-disruptive check (active ones included; generic web fuzzing off)"
	if logins {
		lv.families = append(lv.families, gmpLoginFamilies...)
		name, text = name+"-logins", text+"; brute force and default accounts"
	}
	if dos {
		lv.families = append(lv.families, gmpDoSFamily)
		name, text = name+"-dos", text+"; denial of service"
	}
	if !safe {
		name = name + "-safe-off"
	}
	text += "; safe checks " + onOff(safe)
	switch name {
	case "vedette-deep":
		name = "vedette-deep-full-and-fast"
	case "vedette-deep-logins-dos-safe-off":
		name = "vedette-disruptive-full-and-fast"
	default:
		name += "-full-and-fast"
	}
	lv.name, lv.text = name, text
	return lv
}

// gbSafeChecksLine says, when the run allows the disruptive checks and the settings keep denial of service or the data-changing checks
// off, that OpenVAS left out both: safe_checks holds them together. "" otherwise.
func gbSafeChecksLine(set ScanSet, m ScanMode) string {
	m = m.norm()
	if !m.Disruptive || (m.DoS && m.Change) || m.Off&(GroupDoS|GroupChange) == 0 {
		return ""
	}
	return "OpenVAS's denial-of-service checks and its checks that may change data: " + NotBySettings(set) +
		" One OpenVAS option (safe checks) holds both, so both stay off while either group is off."
}

// GMPLogin is the GMP user and password the host created for Vedette when it set Greenbone up (kept in core/secrets, never logged).
type GMPLogin struct {
	User     string
	Password string // handed over by the host, never stored or logged by this package
}

// The errors of the GMP client. ErrGMPBad is an answer this client does not read (too big, not XML of the expected shape, an id that
// is not a UUID): the scan says it could not read Greenbone's answer and never reads it as "nothing found".
var (
	ErrGMPBad      = errors.New("exposure: unreadable GMP answer")
	errGMPNotFound = errors.New("exposure: GMP: not found")
	errGMPAuth     = errors.New("exposure: GMP: authentication failed")
	// errGMPSlow: gvmd did not answer within the command's deadline. It is slow, not unreadable.
	errGMPSlow = errors.New("exposure: GMP: no answer in time")
)

// gmpStatusError is a GMP answer with a status that is not 2xx; Text is gvmd's status_text, clipped and printable.
type gmpStatusError struct {
	Cmd, Status, Text string
}

func (e *gmpStatusError) Error() string {
	return fmt.Sprintf("exposure: GMP %s: %s %s", e.Cmd, e.Status, e.Text)
}

var gmpUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// gmpConn is one GMP session over a connection from GreenboneHost.Dial.
type gmpConn struct {
	conn net.Conn
}

// capReader reads at most n bytes and then fails, so an answer over the cap is an error and not a cut document.
type capReader struct {
	r io.Reader
	n int64
}

var errGMPTooBig = errors.New("exposure: GMP answer over the size cap")

func (c *capReader) Read(p []byte) (int, error) {
	if c.n <= 0 {
		return 0, errGMPTooBig
	}
	if int64(len(p)) > c.n {
		p = p[:c.n]
	}
	n, err := c.r.Read(p)
	c.n -= int64(n)
	return n, err
}

// do sends one command and reads its one answer into v (nil: only the status is read). The answer must be the element
// "<cmd>_response" with a 2xx status; it returns the answer's id attribute (the id of what a create made). A cancelled ctx closes
// the wait at once.
func (g *gmpConn) do(ctx context.Context, cmd, body string, limit int64, v any) (string, error) {
	if err := g.conn.SetDeadline(time.Now().Add(gmpCmdTimeout)); err != nil {
		return "", fmt.Errorf("exposure: GMP %s: %w", cmd, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = g.conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if _, err := io.WriteString(g.conn, body); err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			err = errGMPSlow
		}
		return "", ctxOr(ctx, fmt.Errorf("exposure: GMP %s: sending: %w", cmd, err))
	}
	id, err := decodeGMP(&capReader{r: g.conn, n: limit}, cmd, v)
	if err != nil {
		return "", ctxOr(ctx, err)
	}
	return id, nil
}

func ctxOr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// decodeGMP reads exactly one answer element of command cmd from r into v and checks its status (fail closed): nothing but an
// XML declaration, comments and white space may come before it (a DOCTYPE is refused), and its name must be "<cmd>_response".
func decodeGMP(r io.Reader, cmd string, v any) (string, error) {
	bad := func(err error) (string, error) { return "", gmpReadErr(cmd, err) }
	dec := xml.NewDecoder(r)
	dec.Strict = true
	for {
		tok, err := dec.Token()
		if err != nil {
			return bad(err)
		}
		switch t := tok.(type) {
		case xml.ProcInst, xml.Comment:
			continue
		case xml.CharData:
			if len(strings.TrimSpace(string(t))) == 0 {
				continue
			}
		case xml.StartElement:
			return finishGMP(dec, t, cmd, v)
		}
		return "", fmt.Errorf("%w: %s: unexpected content before the answer", ErrGMPBad, cmd)
	}
}

func finishGMP(dec *xml.Decoder, start xml.StartElement, cmd string, v any) (string, error) {
	if start.Name.Local != cmd+"_response" || start.Name.Space != "" {
		return "", fmt.Errorf("%w: %s answered with <%s>", ErrGMPBad, cmd, clipText(start.Name.Local, 40))
	}
	attr := map[string]string{}
	for _, a := range start.Attr {
		attr[a.Name.Local] = a.Value
	}
	var err error
	if v == nil {
		err = dec.Skip()
	} else {
		err = dec.DecodeElement(v, &start)
	}
	if err != nil {
		return "", gmpReadErr(cmd, err)
	}
	st := attr["status"]
	switch {
	case len(st) == 3 && st[0] == '2':
		return attr["id"], nil
	case st == "400" && cmd == "authenticate", st == "401", st == "403":
		return "", errGMPAuth
	case st == "404":
		return "", errGMPNotFound
	case len(st) == 3 && (st[0] == '4' || st[0] == '5'):
		return "", &gmpStatusError{Cmd: cmd, Status: st, Text: plainText(attr["status_text"], 160)}
	}
	return "", fmt.Errorf("%w: %s status %q", ErrGMPBad, cmd, clipText(st, 10))
}

// gmpReadErr sorts an error met while reading an answer: a deadline is errGMPSlow, anything else ErrGMPBad.
func gmpReadErr(cmd string, err error) error {
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		return fmt.Errorf("%w: %s", errGMPSlow, cmd)
	case errors.Is(err, errGMPTooBig):
		return fmt.Errorf("%w: %s answer over the size cap", ErrGMPBad, cmd)
	}
	return fmt.Errorf("%w: %s: %w", ErrGMPBad, cmd, err)
}

// esc is text put into a command, escaped for XML.
func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// id refuses an id from an answer that is not a UUID before it goes into a command.
func gmpID(s, what string) (string, error) {
	if !gmpUUID.MatchString(s) {
		return "", fmt.Errorf("%w: %s id %q", ErrGMPBad, what, clipText(s, 40))
	}
	return s, nil
}

func (g *gmpConn) authenticate(ctx context.Context, l GMPLogin) error {
	_, err := g.do(ctx, "authenticate", "<authenticate><credentials><username>"+esc(l.User)+"</username><password>"+esc(l.Password)+"</password></credentials></authenticate>", gmpMaxAnswer, nil)
	return err
}

type gmpFeeds struct {
	Feeds []struct {
		Type    string    `xml:"type"`
		Version string    `xml:"version"`
		Syncing *struct{} `xml:"currently_syncing"`
	} `xml:"feed"`
}

// gmpFeedVersion is the shape of a feed version Vedette shows; anything else gvmd sends is not shown (untrusted input, fail closed).
var gmpFeedVersion = regexp.MustCompile(`^[0-9A-Za-z._:-]{1,40}$`)

// nvtFeed is the version of the vulnerability tests (the NVT feed) gvmd reports in get_feeds, and the date it encodes: Greenbone's
// feed versions are the UTC time the feed was built, "YYYYMMDDhhmm" (plugin_feed_info.inc PLUGIN_SET, read by gvmd from the scanner).
// No NVT feed, a version of another shape or a date that is not one: nil, never a guess.
func (f gmpFeeds) nvtFeed() (version *string, date *time.Time) {
	for _, x := range f.Feeds {
		if strings.TrimSpace(x.Type) != "NVT" {
			continue
		}
		v := strings.TrimSpace(x.Version)
		if !gmpFeedVersion.MatchString(v) {
			return nil, nil
		}
		version = &v
		if len(v) == 12 {
			if t, err := time.Parse("200601021504", v); err == nil && t.Year() >= 2000 && t.Year() < 2100 {
				date = &t
			}
		}
		return version, date
	}
	return nil, nil
}

type gmpConfig struct {
	ID       string      `xml:"id,attr"`
	Name     string      `xml:"name"`
	Owner    string      `xml:"owner>name"`
	Families []gmpFamily `xml:"families>family"`
}

// gmpFamily is one family of a config; NVTCount is how many of its tests the config selects ("" when gvmd gave no count).
type gmpFamily struct {
	Name        string `xml:"name"`
	NVTCount    string `xml:"nvt_count"`
	MaxNVTCount string `xml:"max_nvt_count"`
	Growing     string `xml:"growing"`
}

// partial says the config selects only some of the family's NVTs: a count below the family's size (gvmd gives both). A family
// whose size is not given counts as selected whole.
func (f gmpFamily) partial() bool {
	n, err1 := strconv.Atoi(strings.TrimSpace(f.NVTCount))
	m, err2 := strconv.Atoi(strings.TrimSpace(f.MaxNVTCount))
	return err1 == nil && err2 == nil && n < m
}

func (f gmpFamily) growing() bool { return strings.TrimSpace(f.Growing) == "1" }

// on says the config selects tests of the family: listed, with a count that is not 0.
func (f gmpFamily) on() bool { return strings.TrimSpace(f.NVTCount) != "0" }

type gmpConfigs struct {
	Configs []gmpConfig `xml:"config"`
}

// readiness says whether Greenbone can scan: its feeds are not syncing and the "Full and fast" config is there (the feed's data
// objects are loaded). loading is true while the first feed load (about 15 minutes) or a feed update runs. feeds is gvmd's get_feeds
// answer (its NVT feed version is what the setting shows), also when loading.
func (g *gmpConn) readiness(ctx context.Context) (loading bool, feeds gmpFeeds, err error) {
	var f gmpFeeds
	if _, err := g.do(ctx, "get_feeds", "<get_feeds/>", gmpMaxAnswer, &f); err != nil {
		return false, gmpFeeds{}, err
	}
	if len(f.Feeds) == 0 {
		return true, f, nil
	}
	for _, x := range f.Feeds {
		if x.Syncing != nil {
			return true, f, nil
		}
	}
	var c gmpConfigs
	switch _, err := g.do(ctx, "get_configs", `<get_configs config_id="`+gmpFullAndFast+`"/>`, gmpMaxAnswer, &c); {
	case errors.Is(err, errGMPNotFound):
		return true, f, nil
	case err != nil:
		return false, f, err
	}
	return !slices.ContainsFunc(c.Configs, func(x gmpConfig) bool { return x.ID == gmpFullAndFast }), f, nil
}

// levelConfig returns the id of Vedette's config of one level, creating it once as a copy of "Full and fast" (reused by name only
// when the GMP user owns it), and on every scan puts back and reads back what the level needs, so a half-made or edited copy is put
// right (fail closed): the disruptive families on or off, safe_checks, and the checkboxes of "Options for Brute Force NVTs" and
// "Global variable settings". A config used by a task Vedette did not start cannot be changed: that is said, and nothing
// starts.
func (g *gmpConn) levelConfig(ctx context.Context, user string, lv gbLevel) (string, error) {
	var full gmpConfigs
	if _, err := g.do(ctx, "get_configs", `<get_configs config_id="`+gmpFullAndFast+`" families="1"/>`, gmpMaxAnswer, &full); err != nil {
		return "", err
	}
	if len(full.Configs) != 1 || full.Configs[0].ID != gmpFullAndFast || len(full.Configs[0].Families) == 0 {
		return "", fmt.Errorf("%w: the Full and fast config has no families", ErrGMPBad)
	}
	var mine gmpConfigs
	if _, err := g.do(ctx, "get_configs", `<get_configs filter="name=`+lv.name+` rows=-1"/>`, gmpMaxAnswer, &mine); err != nil {
		return "", err
	}
	id, foreign := "", false
	for _, c := range mine.Configs {
		if c.Name != lv.name {
			continue
		}
		if c.Owner != user {
			foreign = true
			continue
		}
		id = c.ID
		break
	}
	if id == "" && foreign {
		return "", &NotRun{Reason: "a scan config named " + lv.name + " belongs to another OpenVAS user, so Vedette did not use it. Rename or delete it in OpenVAS."}
	}
	if id == "" {
		var err error
		if id, err = g.do(ctx, "create_config", "<create_config><copy>"+gmpFullAndFast+"</copy><name>"+lv.name+
			"</name><comment>Vedette: "+esc(lv.text)+".</comment></create_config>", gmpMaxAnswer, nil); err != nil {
			return "", err
		}
	}
	if _, err := gmpID(id, "config"); err != nil {
		return "", err
	}
	fams := levelFamilies(full.Configs[0].Families, lv)
	if len(fams) == 0 {
		return "", fmt.Errorf("%w: no family left to scan with", ErrGMPBad)
	}
	// The selection is what "Full and fast" selects: a family it selects whole is switched on whole and growing as it is; one it
	// selects in part (its port scanners are two of nine) is set NVT by NVT from the base config's own list, growing as the base is.
	// The level takes away only its disruptive families.
	var sel strings.Builder
	sel.WriteString(`<modify_config config_id="` + id + `"><family_selection><growing>1</growing>`)
	for _, f := range fams {
		if !f.partial() || f.growing() {
			sel.WriteString("<family><name>" + esc(strings.TrimSpace(f.Name)) + "</name><all>1</all><growing>1</growing></family>")
		}
	}
	sel.WriteString("</family_selection></modify_config>")
	if err := g.modifyConfig(ctx, lv.name, sel.String()); err != nil {
		return "", err
	}
	if err := g.partialFamilies(ctx, id, lv, fams); err != nil {
		return "", err
	}
	if err := g.modifyConfig(ctx, lv.name, `<modify_config config_id="`+id+`"><preference><name>safe_checks</name><value>`+
		base64.StdEncoding.EncodeToString([]byte(lv.safeChecks))+`</value></preference></modify_config>`); err != nil {
		return "", err
	}
	if err := g.levelPrefs(ctx, id, lv); err != nil {
		return "", err
	}
	if err := g.levelNVTs(ctx, id, lv); err != nil {
		return "", err
	}
	return id, g.readBack(ctx, id, lv, full.Configs[0].Families)
}

// levelFamilies are the families of the base config that the level scans with: those it selects at all (a count of 0 is not selected),
// without the disruptive families when the level has none.
func levelFamilies(base []gmpFamily, lv gbLevel) []gmpFamily {
	var out []gmpFamily
	for _, f := range base {
		name := strings.TrimSpace(f.Name)
		if name == "" || !f.on() || (slices.Contains(gmpDisruptiveFamilies, name) && !slices.Contains(lv.families, name)) {
			continue
		}
		out = append(out, f)
	}
	return out
}

// readBack checks the families and safe_checks of the config after they were set: a disruptive family on in the deep config,
// or off in the disruptive one, a family the base config selects in part with another number of NVTs, or safe_checks not as set,
// starts nothing.
func (g *gmpConn) readBack(ctx context.Context, id string, lv gbLevel, base []gmpFamily) error {
	var got gmpConfigs
	if _, err := g.do(ctx, "get_configs", `<get_configs config_id="`+id+`" families="1"/>`, gmpMaxAnswer, &got); err != nil {
		return err
	}
	if len(got.Configs) != 1 || got.Configs[0].ID != id {
		return fmt.Errorf("%w: get_configs did not answer about Vedette's config", ErrGMPBad)
	}
	for _, f := range gmpDisruptiveFamilies { // each family by itself, as the level's groups set it
		want := slices.Contains(lv.families, f)
		on := slices.ContainsFunc(got.Configs[0].Families, func(x gmpFamily) bool { return strings.TrimSpace(x.Name) == f && x.on() })
		if on != want {
			return &NotRun{Reason: "OpenVAS did not keep the family \"" + f + "\" " + onOff(want) + " in Vedette's scan config " + lv.name + ", so nothing was started."}
		}
	}
	for _, want := range levelFamilies(base, lv) {
		i := slices.IndexFunc(got.Configs[0].Families, func(x gmpFamily) bool { return strings.TrimSpace(x.Name) == strings.TrimSpace(want.Name) })
		if i < 0 || !got.Configs[0].Families[i].on() ||
			(want.partial() && (strings.TrimSpace(want.Name) != gmpWebFamily || len(lv.webOff) == 0) && strings.TrimSpace(got.Configs[0].Families[i].NVTCount) != strings.TrimSpace(want.NVTCount)) {
			return &NotRun{Reason: "OpenVAS did not keep the family \"" + strings.TrimSpace(want.Name) + "\" as \"Full and fast\" selects it in Vedette's scan config " + lv.name + ", so nothing was started."}
		}
	}
	// gvmd matches get_preferences preference="safe_checks" against NVT preferences only (no nvt_oid given), and
	// safe_checks is a scanner preference: a real gvmd answered that filter with an empty 200, so the read-back said "not
	// kept" while the value was stored. The whole list of the config holds it as the preference named safe_checks whose nvt oid
	// is empty (measured on a test box: `<nvt oid=""><name></name></nvt>…<name>safe_checks</name>…<value>yes</value>`).
	var p gmpPrefs
	if _, err := g.do(ctx, "get_preferences", `<get_preferences config_id="`+id+`"/>`, gmpMaxPrefs, &p); err != nil {
		return err
	}
	if x, ok := p.scanner("safe_checks"); !ok || strings.TrimSpace(x.Value) != lv.safeChecks {
		return &NotRun{Reason: "OpenVAS did not keep safe checks " + onOff(lv.safeChecks == "yes") + " in Vedette's scan config " + lv.name + ", so nothing was started."}
	}
	return nil
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// modifyConfig sends one modify_config; gvmd's refusal because a task uses the config is said as such.
func (g *gmpConn) modifyConfig(ctx context.Context, name, body string) error {
	_, err := g.do(ctx, "modify_config", body, gmpMaxAnswer, nil)
	var se *gmpStatusError
	if errors.As(err, &se) && strings.Contains(strings.ToLower(se.Text), "in use") {
		return &NotRun{Reason: "the OpenVAS scan config " + name + " is used by a task Vedette did not start, so its settings could not be set again and nothing was started. Delete that task in OpenVAS."}
	}
	return err
}

type gmpPref struct {
	NVT struct {
		OID string `xml:"oid,attr"`
	} `xml:"nvt"`
	ID     string `xml:"id"`
	Name   string `xml:"name"`
	HRName string `xml:"hr_name"`
	Type   string `xml:"type"`
	Value  string `xml:"value"`
}

type gmpPrefs struct {
	Prefs []gmpPref `xml:"preference"`
}

func (p gmpPrefs) find(name string) (gmpPref, bool) {
	for _, x := range p.Prefs {
		if strings.TrimSpace(x.Name) == name || strings.TrimSpace(x.HRName) == name {
			return x, true
		}
	}
	return gmpPref{}, false
}

// scanner finds a scanner preference (no NVT: an empty or absent nvt oid) by its name; an NVT preference of the same name does not
// count.
func (p gmpPrefs) scanner(name string) (gmpPref, bool) {
	for _, x := range p.Prefs {
		if strings.TrimSpace(x.NVT.OID) == "" && strings.TrimSpace(x.Name) == name {
			return x, true
		}
	}
	return gmpPref{}, false
}

var gmpPrefID = regexp.MustCompile(`^[0-9]{1,4}$`)

// levelPrefs sets each checkbox of the level in the config and reads them back. Its id is read from gvmd and it is sent in the form
// modify_config takes for an NVT preference ("<oid>:<id>:checkbox:<name>"). One missing from the feed, not a checkbox, or not kept:
// fail closed, nothing starts.
func (g *gmpConn) levelPrefs(ctx context.Context, config string, lv gbLevel) error {
	prefs := func(oid string) (gmpPrefs, error) {
		var p gmpPrefs
		_, err := g.do(ctx, "get_preferences", `<get_preferences nvt_oid="`+oid+`" config_id="`+config+`"/>`, gmpMaxAnswer, &p)
		return p, err
	}
	for _, oid := range []string{gmpBruteOID, gmpGlobalOID} {
		before, err := prefs(oid)
		if err != nil {
			return err
		}
		for _, c := range lv.prefs {
			if c.oid != oid {
				continue
			}
			x, ok := before.find(c.name)
			if !ok || strings.TrimSpace(x.Type) != "checkbox" || !gmpPrefID.MatchString(strings.TrimSpace(x.ID)) {
				return &NotRun{Reason: "the OpenVAS feed has no \"" + c.name + "\" option, so Vedette cannot set its scan config as the testing terms say; nothing was started."}
			}
			full := oid + ":" + strings.TrimSpace(x.ID) + ":checkbox:" + c.name
			if err := g.modifyConfig(ctx, lv.name, `<modify_config config_id="`+config+`"><preference><nvt oid="`+oid+`"/><name>`+esc(full)+`</name><value>`+
				base64.StdEncoding.EncodeToString([]byte(c.value))+`</value></preference></modify_config>`); err != nil {
				return err
			}
		}
		after, err := prefs(oid)
		if err != nil {
			return err
		}
		for _, c := range lv.prefs {
			if c.oid != oid {
				continue
			}
			if x, ok := after.find(c.name); !ok || strings.TrimSpace(x.Value) != c.value {
				return &NotRun{Reason: "OpenVAS did not keep \"" + c.name + "\" " + onOff(c.value == "yes") + " in Vedette's scan config " + lv.name + ", so nothing was started."}
			}
		}
	}
	return nil
}

// gmpNVTs is a get_nvts answer without details: the OIDs.
type gmpNVTs struct {
	NVTs []struct {
		OID string `xml:"oid,attr"`
	} `xml:"nvt"`
}

// gmpOIDRe is an NVT id as gvmd answers it: an OID (digits and dots only, so it goes into XML as it is). Any OID form is taken, not
// only Greenbone's own prefix: a feed NVT of another form must stay in the list, never stop every deep scan (#925 r1 L2).
var gmpOIDRe = regexp.MustCompile(`^[0-9]{1,10}(\.[0-9]{1,10}){1,30}$`)

// webNVTs is the OIDs of the family Web application abuses: of the feed, or, when config is set, those the config selects (gvmd's
// select_config_nvts: the family minus the NVTs it excludes). An id that is not an OID fails closed.
func (g *gmpConn) webNVTs(ctx context.Context, config string) ([]string, error) {
	attr := ""
	if config != "" {
		attr = ` config_id="` + config + `"`
	}
	var n gmpNVTs
	if _, err := g.do(ctx, "get_nvts", `<get_nvts family="`+gmpWebFamily+`"`+attr+`/>`, gmpMaxNVTs, &n); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(n.NVTs))
	for _, x := range n.NVTs {
		oid := strings.TrimSpace(x.OID)
		if !gmpOIDRe.MatchString(oid) {
			return nil, fmt.Errorf("%w: get_nvts answered an NVT id that is not Greenbone's", ErrGMPBad)
		}
		out = append(out, oid)
	}
	return out, nil
}

// levelNVTs leaves the level's webOff NVTs out of the family Web application abuses and reads the family back. GMP has no
// "all but": every other NVT of today's feed is listed, and gvmd stores that for a growing family as the family minus the NVTs not
// listed (manage_set_config_nvts: "exclude all no's"), so the family stays growing and an NVT a feed update adds is in it. An NVT
// of webOff still selected, or one listed that is not, fails closed: nothing starts.
func (g *gmpConn) levelNVTs(ctx context.Context, config string, lv gbLevel) error {
	if len(lv.webOff) == 0 {
		return nil
	}
	feed, err := g.webNVTs(ctx, gmpFullAndFast) // what the base config selects of the family, not the whole feed
	if err != nil {
		return err
	}
	var sel strings.Builder
	sel.WriteString(`<modify_config config_id="` + config + `"><nvt_selection><family>` + gmpWebFamily + `</family>`)
	var kept []string
	for _, oid := range feed {
		if !slices.Contains(lv.webOff, oid) {
			kept = append(kept, oid)
			sel.WriteString(`<nvt oid="` + oid + `"/>`)
		}
	}
	if len(kept) == 0 {
		return fmt.Errorf("%w: the feed has no web application test to keep", ErrGMPBad)
	}
	sel.WriteString("</nvt_selection></modify_config>")
	if err := g.modifyConfig(ctx, lv.name, sel.String()); err != nil {
		return err
	}
	got, err := g.webNVTs(ctx, config)
	if err != nil {
		return err
	}
	// r1 M1: every NVT listed must be selected too, or a cut or partial selection would scan with most of the family missing
	if slices.ContainsFunc(got, func(o string) bool { return slices.Contains(lv.webOff, o) }) ||
		slices.ContainsFunc(kept, func(o string) bool { return !slices.Contains(got, o) }) {
		return &NotRun{Reason: "OpenVAS did not keep the generic web traversal tests off in Vedette's scan config " + lv.name + ", so nothing was started."}
	}
	return nil
}

// partialFamilies sets, for each family the base config selects only in part, exactly the NVTs the base selects (get_nvts of the
// family with the base config's id). The family was not switched on whole above (or, when growing, was and is cut back here), so
// the copy is the base config's selection and nothing more: the extra port scanners "Full and fast" leaves out stay out.
func (g *gmpConn) partialFamilies(ctx context.Context, config string, lv gbLevel, fams []gmpFamily) error {
	for _, f := range fams {
		fam := strings.TrimSpace(f.Name)
		if !f.partial() || (fam == gmpWebFamily && len(lv.webOff) > 0) { // the web family is levelNVTs's
			continue
		}
		var n gmpNVTs
		if _, err := g.do(ctx, "get_nvts", `<get_nvts family="`+esc(fam)+`" config_id="`+gmpFullAndFast+`"/>`, gmpMaxNVTs, &n); err != nil {
			return err
		}
		var sel strings.Builder
		sel.WriteString(`<modify_config config_id="` + config + `"><nvt_selection><family>` + esc(fam) + `</family>`)
		for _, x := range n.NVTs {
			oid := strings.TrimSpace(x.OID)
			if !gmpOIDRe.MatchString(oid) {
				return fmt.Errorf("%w: get_nvts answered an NVT id that is not Greenbone's", ErrGMPBad)
			}
			sel.WriteString(`<nvt oid="` + oid + `"/>`)
		}
		sel.WriteString("</nvt_selection></modify_config>")
		if err := g.modifyConfig(ctx, lv.name, sel.String()); err != nil {
			return err
		}
	}
	return nil
}

// gbPortRange is the port_range of a scan's own port list: the TCP ports this run found open, "T:22,80,443". Greenbone's
// port_range is comma-separated entries, each optionally prefixed with T: or U:, an entry without one being TCP (GSM manual 9.7.1).
func gbPortRange(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return "T:" + strings.Join(parts, ",")
}

// createPortList makes the port list of one scan: exactly the open TCP ports the run found, so OpenVAS runs its tests on
// them instead of its own port discovery over the ~5,800 ports of "All IANA assigned TCP" (Greenbone's own advice: tune the port list
// to the ports in use; a firewall that drops the rest makes the port scan wait for each one). It is deleted with the target.
func (g *gmpConn) createPortList(ctx context.Context, name string, ports []int) (string, error) {
	if len(ports) == 0 {
		return "", fmt.Errorf("exposure: GMP create_port_list: no port")
	}
	id, err := g.do(ctx, "create_port_list", "<create_port_list><name>"+esc(name)+"</name><comment>Started by Vedette (external exposure): the open TCP ports of this scan.</comment><port_range>"+
		gbPortRange(ports)+"</port_range></create_port_list>", gmpMaxAnswer, nil)
	if err != nil {
		return "", err
	}
	return gmpID(id, "port list")
}

// createTarget makes the target of one scan: exactly the one address, the scan's own port list, alive test "Consider Alive" (no ping
// or alive sweep first: the run already found the ports open, and the box's own IP may not answer ping from inside).
func (g *gmpConn) createTarget(ctx context.Context, name, ip, portList string) (string, error) {
	id, err := g.do(ctx, "create_target", "<create_target><name>"+esc(name)+"</name><hosts>"+esc(ip)+`</hosts><port_list id="`+portList+
		`"/><alive_tests>Consider Alive</alive_tests></create_target>`, gmpMaxAnswer, nil)
	if err != nil {
		return "", err
	}
	return gmpID(id, "target")
}

// gbGentlePrefs are the task preferences of the gentle speed: one host at a time, and fewer checks at once on it than Greenbone's
// default of 4. The normal speed sets none (Greenbone's defaults).
const gbGentlePrefs = `<preferences><preference><scanner_name>max_checks</scanner_name><value>2</value></preference>` +
	`<preference><scanner_name>max_hosts</scanner_name><value>1</value></preference></preferences>`

func (g *gmpConn) createTask(ctx context.Context, name, target, config string, gentle bool) (string, error) {
	prefs := ""
	if gentle {
		prefs = gbGentlePrefs
	}
	id, err := g.do(ctx, "create_task", "<create_task><name>"+esc(name)+`</name><comment>Started by Vedette (external exposure, optional deep scan).</comment><config id="`+
		config+`"/><target id="`+target+`"/><scanner id="`+gmpOpenVAS+`"/>`+prefs+`</create_task>`, gmpMaxAnswer, nil)
	if err != nil {
		return "", err
	}
	return gmpID(id, "task")
}

type gmpStarted struct {
	ReportID string `xml:"report_id"`
}

func (g *gmpConn) startTask(ctx context.Context, task string) (string, error) {
	var s gmpStarted
	if _, err := g.do(ctx, "start_task", `<start_task task_id="`+task+`"/>`, gmpMaxAnswer, &s); err != nil {
		return "", err
	}
	return gmpID(strings.TrimSpace(s.ReportID), "report")
}

type gmpTasks struct {
	Tasks []struct {
		ID       string `xml:"id,attr"`
		Status   string `xml:"status"`
		Progress string `xml:"progress"`
	} `xml:"task"`
}

// The task states gvmd reports that end a scan.
const (
	gmpDone = "Done"
)

var gmpTaskStates = []string{"New", "Requested", "Queued", "Running", "Stop Requested", "Stopped", "Done", "Interrupted", "Processing", "Delete Requested", "Ultimate Delete Requested"}

// taskStatus is one poll of the task: its state (one of gvmd's words) and progress (-1 when gvmd gives none).
func (g *gmpConn) taskStatus(ctx context.Context, task string) (string, int, error) {
	var t gmpTasks
	if _, err := g.do(ctx, "get_tasks", `<get_tasks task_id="`+task+`"/>`, gmpMaxAnswer, &t); err != nil {
		return "", 0, err
	}
	if len(t.Tasks) != 1 || t.Tasks[0].ID != task {
		return "", 0, fmt.Errorf("%w: get_tasks did not answer about the task", ErrGMPBad)
	}
	st := strings.TrimSpace(t.Tasks[0].Status)
	if !slices.Contains(gmpTaskStates, st) {
		return "", 0, fmt.Errorf("%w: task state %q", ErrGMPBad, clipText(st, 30))
	}
	p, err := strconv.Atoi(strings.TrimSpace(t.Tasks[0].Progress))
	if err != nil || p < -1 || p > 100 {
		p = -1
	}
	return st, p, nil
}

// report reads the results of a finished task (or of one stopped at the cap: gvmd writes what it found when it stops) with QoD at
// least GreenboneMinQoD, levels high, medium and low: the read, and its caps, that every scan has always had. The configuration
// facts (gmpFacts) are read with a second request for their OIDs only, at any level and QoD, so the log notes of a big host never
// count against the main read's size and result caps. The facts are best effort: a failure or cap on that read is told to the scan
// (factsUnread) and never costs the main results.
func (g *gmpConn) report(ctx context.Context, report, ip string) ([]GreenboneRow, error) {
	r := &gmpReport{}
	if _, err := g.do(ctx, "get_reports", `<get_reports report_id="`+report+`" details="1" ignore_pagination="1" filter="min_qod=`+
		strconv.Itoa(GreenboneMinQoD)+` levels=hml apply_overrides=0 rows=-1 first=1 sort-reverse=severity"/>`, gmpMaxReport, r); err != nil {
		return nil, err
	}
	rows, _, err := parseGMPReport(r, report, ip)
	if err != nil {
		return nil, err
	}
	facts, ferr := g.factRows(ctx, report, ip)
	if ferr != nil {
		if ctx.Err() != nil {
			return rows, nil // the run is stopping: the caller sees it
		}
		markFactsUnread(ctx)
		return rows, nil
	}
	for _, f := range facts {
		if !slices.ContainsFunc(rows, func(x GreenboneRow) bool { return x.OID == f.OID && x.Port == f.Port }) {
			rows = append(rows, f)
		}
	}
	return rows, nil
}

// factRows reads the allowlisted results of a report: only those NVTs (gvmd's result filter column nvt is the OID), any QoD, log
// level included, kept only when their text states the fact.
func (g *gmpConn) factRows(ctx context.Context, report, ip string) ([]GreenboneRow, error) {
	terms := make([]string, len(gmpFacts))
	for i, f := range gmpFacts {
		terms[i] = "nvt=" + f.oid
	}
	r := &gmpReport{}
	if _, err := g.do(ctx, "get_reports", `<get_reports report_id="`+report+`" details="1" ignore_pagination="1" filter="`+strings.Join(terms, " or ")+
		` min_qod=0 levels=hmlg apply_overrides=0 rows=-1 first=1"/>`, gmpMaxReport, r); err != nil {
		return nil, err
	}
	return parseGMPFacts(r, report, ip)
}

// factsUnread tells the scan that the second, facts-only read of a report failed. It travels in the context so the five places that
// read a report need not carry it.
type factsUnread struct{ failed atomic.Bool }

type factsUnreadKey struct{}

func markFactsUnread(ctx context.Context) {
	if f, ok := ctx.Value(factsUnreadKey{}).(*factsUnread); ok {
		f.failed.Store(true)
	}
}

// cleanup stops (when running) and deletes the task with its report, the target and the port list (in that order: gvmd refuses to
// delete a port list a target still uses): the scan is over or was stopped, and gvmd must not keep scanning or keep one target and
// task per scan. It returns what failed ("stop_task: …"), for the log, the audit row and the page.
func (g *gmpConn) cleanup(ctx context.Context, task, target, ports string, running bool) []string {
	var failed []string
	try := func(cmd, body string) {
		if _, err := g.do(ctx, cmd, body, gmpMaxAnswer, nil); err != nil {
			failed = append(failed, cmd+": "+clipText(err.Error(), 160))
		}
	}
	if task != "" {
		if running {
			try("stop_task", `<stop_task task_id="`+task+`"/>`)
		}
		try("delete_task", `<delete_task task_id="`+task+`" ultimate="1"/>`)
	}
	if target != "" {
		try("delete_target", `<delete_target target_id="`+target+`" ultimate="1"/>`)
	}
	if ports != "" {
		try("delete_port_list", `<delete_port_list port_list_id="`+ports+`" ultimate="1"/>`)
	}
	return failed
}

type gmpObjects struct {
	Tasks []struct {
		ID     string `xml:"id,attr"`
		Name   string `xml:"name"`
		Owner  string `xml:"owner>name"`
		Status string `xml:"status"`
	} `xml:"task"`
	Targets []struct {
		ID    string `xml:"id,attr"`
		Name  string `xml:"name"`
		Owner string `xml:"owner>name"`
	} `xml:"target"`
	PortLists []struct {
		ID    string `xml:"id,attr"`
		Name  string `xml:"name"`
		Owner string `xml:"owner>name"`
	} `xml:"port_list"`
}

// The task states in which gvmd may still be scanning.
var gmpActive = []string{"Requested", "Queued", "Running", "Stop Requested", "Processing"}

// errGBStillStopping: an earlier task of Vedette's was still being stopped when the wait for it (gbStopBudget) ended, so a new one
// did not start (it would run beside it).
var errGBStillStopping = &NotRun{Reason: "an earlier OpenVAS scan of Vedette was still stopping after 5 minutes, so a new one was not started; it runs in the next scan.",
	Cause: corerun.CauseEngineUnavailable}

// gbStopRetry is the least time between two attempts to delete an earlier task that is still stopping.
const gbStopRetry = time.Second

// leftovers stops and deletes the tasks, targets and port lists an earlier scan of Vedette's left behind (a stop that failed, a restart of the
// box in the middle of a scan), owned by user and named with gbObjectPrefix, before a new task starts: Vedette never leaves a task
// of its own running beside a new one. A task that is still stopping is waited for (waitDeleted, every poll, at most gbStopBudget);
// one that could not be stopped or deleted is an error and nothing new starts; a target or port list that could not be deleted is
// only said.
func (g *gmpConn) leftovers(ctx context.Context, user string, poll time.Duration) (problems []string, err error) {
	var o gmpObjects
	if _, err := g.do(ctx, "get_tasks", `<get_tasks filter="name~`+gbObjectPrefix+` rows=-1"/>`, gmpMaxAnswer, &o); err != nil {
		return nil, err
	}
	for _, t := range o.Tasks {
		id, idErr := gmpID(t.ID, "task")
		if idErr != nil || t.Owner != user || !strings.HasPrefix(t.Name, gbObjectPrefix) {
			continue
		}
		st := strings.TrimSpace(t.Status)
		if slices.Contains(gmpActive, st) && st != "Stop Requested" {
			if _, err := g.do(ctx, "stop_task", `<stop_task task_id="`+id+`"/>`, gmpMaxAnswer, nil); err != nil {
				return problems, fmt.Errorf("stopping the earlier task %s: %w", id, err)
			}
		}
		if _, err := g.do(ctx, "delete_task", `<delete_task task_id="`+id+`" ultimate="1"/>`, gmpMaxAnswer, nil); err != nil {
			if !slices.Contains(gmpActive, st) {
				return problems, fmt.Errorf("deleting the earlier task %s: %w", id, err)
			}
			if err := g.waitDeleted(ctx, id, poll); err != nil { // still stopping: the new scan waits for it, never runs beside it
				return problems, err
			}
		}
		problems = append(problems, "an earlier task of Vedette's ("+st+") was removed before this scan")
	}
	o = gmpObjects{}
	if _, err := g.do(ctx, "get_targets", `<get_targets filter="name~`+gbObjectPrefix+` rows=-1"/>`, gmpMaxAnswer, &o); err != nil {
		return problems, err
	}
	for _, t := range o.Targets {
		id, idErr := gmpID(t.ID, "target")
		if idErr != nil || t.Owner != user || !strings.HasPrefix(t.Name, gbObjectPrefix) {
			continue
		}
		if _, err := g.do(ctx, "delete_target", `<delete_target target_id="`+id+`" ultimate="1"/>`, gmpMaxAnswer, nil); err != nil {
			problems = append(problems, "an earlier target of Vedette's could not be deleted: "+clipText(err.Error(), 160))
		}
	}
	o = gmpObjects{} // After the targets, which use them
	if _, err := g.do(ctx, "get_port_lists", `<get_port_lists filter="name~`+gbObjectPrefix+` rows=-1"/>`, gmpMaxAnswer, &o); err != nil {
		return problems, err
	}
	for _, p := range o.PortLists {
		id, idErr := gmpID(p.ID, "port list")
		if idErr != nil || p.Owner != user || !strings.HasPrefix(p.Name, gbObjectPrefix) {
			continue
		}
		if _, err := g.do(ctx, "delete_port_list", `<delete_port_list port_list_id="`+id+`" ultimate="1"/>`, gmpMaxAnswer, nil); err != nil {
			problems = append(problems, "an earlier port list of Vedette's could not be deleted: "+clipText(err.Error(), 160))
		}
	}
	return problems, nil
}

// waitDeleted waits for gvmd to let an earlier task of Vedette's that is still stopping go: it asks again to delete it every poll
// (at least gbStopRetry), at most gbStopBudget. The scan's step says it waits meanwhile. errGBStillStopping when the task is still
// there at the end; ctx's error when the run was stopped.
func (g *gmpConn) waitDeleted(ctx context.Context, id string, poll time.Duration) error {
	runStepsOf(ctx).say(stepKeyOpenVAS, "Waiting for an earlier OpenVAS scan of Vedette to stop before this one starts (at most 5 minutes).")
	bctx, cancel := context.WithTimeout(ctx, gbStopBudget)
	defer cancel()
	for {
		select {
		case <-bctx.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errGBStillStopping
		case <-time.After(max(poll, gbStopRetry)):
		}
		if _, err := g.do(bctx, "delete_task", `<delete_task task_id="`+id+`" ultimate="1"/>`, gmpMaxAnswer, nil); err == nil {
			return nil
		}
	}
}

// ---- the report (untrusted) ----

type gmpReport struct {
	Report []struct {
		ID    string `xml:"id,attr"`
		Inner struct {
			ID      string      `xml:"id,attr"`
			Results *gmpResults `xml:"results"`
		} `xml:"report"`
	} `xml:"report"`
}

type gmpResults struct {
	Result []gmpResult `xml:"result"`
}

type gmpResult struct {
	Name string `xml:"name"`
	Host struct {
		Text string `xml:",chardata"`
	} `xml:"host"`
	Port string `xml:"port"`
	NVT  struct {
		OID      string   `xml:"oid,attr"`
		Name     string   `xml:"name"`
		Solution string   `xml:"solution"`
		Tags     string   `xml:"tags"`
		Refs     []gmpRef `xml:"refs>ref"`
	} `xml:"nvt"`
	Severity    *string `xml:"severity"`
	QoD         *string `xml:"qod>value"`
	Description string  `xml:"description"` // the detection result on this host (Greenbone's "Detection Result")
}

// gmpTagParts are the tags of a test that say what the result means, in the order the description shows them, with their heading
// ("" for the summary, which comes first and stands alone). The other tags (cvss_base_vector, solution_type, qod_type, vuldetect…)
// are left out: the issue has its own severity and solution.
var gmpTagParts = []struct{ tag, head string }{{"insight", "Insight"}, {"affected", "Affected"}, {"impact", "Impact"}}

// plainLines is plainText line by line: each line of s cleaned, the empty ones dropped, joined with "\n", at most gmpMaxDescription
// runes. A detection result is often a list (ciphers, algorithms, files), which one line would run together.
func plainLines(s string) string {
	n := gmpMaxDescription
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if v := plainText(l, n); v != "" {
			out = append(out, v)
		}
	}
	v := strings.Join(out, "\n")
	if r := []rune(v); len(r) > n {
		v = strings.TrimSpace(string(r[:n-1])) + "…"
	}
	return v
}

// gmpDescription is the description of an OpenVAS issue, plain text (plainLines, each part on a line of its own): the test's summary,
// the detection result on this host, then its insight, affected software and impact, at most gmpMaxDescription runes. gvmd gives the summary and the rest as the test's tags
// ("summary=…|insight=…|…", a "|" never inside a value) and the detection result as the result's own description. A result
// with none of them names the test, so the issue never shows an empty description.
func gmpDescription(name, tags, detection string) string {
	kv := map[string]string{}
	for _, part := range strings.Split(tags, "|") {
		if k, v, ok := strings.Cut(part, "="); ok {
			kv[strings.TrimSpace(k)] = plainLines(v)
		}
	}
	var parts []string
	if v := kv["summary"]; v != "" {
		parts = append(parts, v)
	}
	if v := plainLines(detection); v != "" {
		parts = append(parts, "Detection result: "+v)
	}
	for _, p := range gmpTagParts {
		if v := kv[p.tag]; v != "" {
			parts = append(parts, p.head+": "+v)
		}
	}
	if len(parts) == 0 {
		return plainText(fmt.Sprintf("OpenVAS's test %q reported this result.", name), gmpMaxDescription)
	}
	return plainLines(strings.Join(parts, "\n"))
}

var (
	gmpPort = regexp.MustCompile(`^[A-Za-z0-9-]{1,16}/[A-Za-z0-9-]{1,16}$`)
	gmpOID  = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,15}$`)
)

// parseGMPReport turns a get_reports answer into rows. It is strict and fails closed (ErrGMPBad): not exactly one report with the
// asked id, no results list, more than gmpMaxResults results, or a result without a number as its severity (0 to 10) and QoD
// (0 to 100). A result of another host is dropped (the target held one address), one below GreenboneMinQoD too (whatever the filter
// did) unless it is an allowlisted configuration fact (gmpFacts), which is kept as a Low row with its fix line. Text is plain, printable and clipped; a port that is not "22/tcp" or "general/tcp" is ""; CVE ids are checked, without
// repeats, at most gmpMaxCVEs. It returns the rows and how many results the report held.
func parseGMPReport(r *gmpReport, report, ip string) ([]GreenboneRow, int, error) {
	return parseGMPResults(r, report, ip, false)
}

// parseGMPFacts is the rows of the allowlisted configuration facts of a report, and no other row.
func parseGMPFacts(r *gmpReport, report, ip string) ([]GreenboneRow, error) {
	rows, _, err := parseGMPResults(r, report, ip, true)
	return rows, err
}

func parseGMPResults(r *gmpReport, report, ip string, factsOnly bool) ([]GreenboneRow, int, error) {
	if len(r.Report) != 1 || r.Report[0].ID != report || r.Report[0].Inner.Results == nil {
		return nil, 0, fmt.Errorf("%w: get_reports did not answer with the one report asked for", ErrGMPBad)
	}
	res := r.Report[0].Inner.Results.Result
	if len(res) > gmpMaxResults {
		return nil, 0, fmt.Errorf("%w: more than %d results", ErrGMPBad, gmpMaxResults)
	}
	rows := []GreenboneRow{}
	for _, x := range res {
		if x.Severity == nil || x.QoD == nil {
			return nil, 0, fmt.Errorf("%w: a result without severity or QoD", ErrGMPBad)
		}
		sev, err := strconv.ParseFloat(strings.TrimSpace(*x.Severity), 64)
		if err != nil || sev < -3 || sev > 10 { // gvmd marks log/false-positive/error results with 0, -1, -3
			return nil, 0, fmt.Errorf("%w: severity %q", ErrGMPBad, clipText(*x.Severity, 20))
		}
		qod, err := strconv.Atoi(strings.TrimSpace(*x.QoD))
		if err != nil || qod < 0 || qod > 100 {
			return nil, 0, fmt.Errorf("%w: QoD %q", ErrGMPBad, clipText(*x.QoD, 20))
		}
		if strings.TrimSpace(x.Host.Text) != ip {
			continue
		}
		if f, ok := gmpFactOf(strings.TrimSpace(x.NVT.OID), x.Description); ok {
			row, ok := cleanGreenboneRow(GreenboneRow{IP: ip, Severity: gmpFactSeverity, Name: f.title, Port: strings.TrimSpace(x.Port), QoD: qod, OID: strings.TrimSpace(x.NVT.OID),
				Solution: f.fix, CVEs: []string{}, Description: gmpDescription(f.title, x.NVT.Tags, x.Description)})
			if !ok {
				return nil, 0, fmt.Errorf("%w: a result without a name", ErrGMPBad)
			}
			rows = append(rows, row)
			continue
		}
		if factsOnly || qod < GreenboneMinQoD || sev <= 0 {
			continue
		}
		name := plainText(x.NVT.Name, gmpMaxName)
		if name == "" {
			name = plainText(x.Name, gmpMaxName)
		}
		row, ok := cleanGreenboneRow(GreenboneRow{IP: ip, Severity: sev, Name: name, Port: strings.TrimSpace(x.Port), QoD: qod, OID: strings.TrimSpace(x.NVT.OID),
			Solution: plainText(x.NVT.Solution, gmpMaxText), CVEs: gmpCVEs(x.NVT.Refs), Description: gmpDescription(name, x.NVT.Tags, x.Description)})
		if !ok {
			return nil, 0, fmt.Errorf("%w: a result without a name", ErrGMPBad)
		}
		rows = append(rows, row)
	}
	return rows, len(res), nil
}

type gmpRef struct {
	Type string `xml:"type,attr"`
	ID   string `xml:"id,attr"`
}

func gmpCVEs(refs []gmpRef) []string {
	out := []string{}
	for _, r := range refs {
		id := strings.ToUpper(strings.TrimSpace(r.ID))
		if strings.EqualFold(r.Type, "cve") && cveID.MatchString(id) && !slices.Contains(out, id) && len(out) < gmpMaxCVEs {
			out = append(out, id)
		}
	}
	return out
}
