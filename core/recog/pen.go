package recog

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// The maker of an SNMP device from the enterprise number of its sysObjectID (1.3.6.1.4.1.<number>...): IANA's Private Enterprise
// Numbers registry (CC0), kept as number and organisation name only (scripts/recog builds content/recog/pen.tsv.gz). The registrant of
// an enterprise number made the device's MIB, which in almost every case is the maker.

// agentPENs are enterprise numbers whose object ids name the SNMP agent software, the operating system or the chip vendor's stack that
// answered, not who built the machine: the agents and toolkits that run on every maker's devices (UCD, Net-SNMP, SNMP Research,
// AGENT++, CMU), the operating systems that do (Windows, the BSD agent bsnmpd of pfSense, VMware's hypervisor), the firmware of a
// vendor that licenses it to others (airOS, FASTPATH on Broadcom's reference stack). No maker is read from them.
var agentPENs = map[int]bool{
	2021:  true, // UCD-SNMP
	8072:  true, // Net-SNMP
	99:    true, // SNMP Research (EMANATE)
	3:     true, // Carnegie Mellon (CMU SNMP)
	4976:  true, // AGENT++
	12325: true, // Fraunhofer FOKUS: bsnmpd, the agent of FreeBSD and pfSense
	10002: true, // Frogfoot Networks: Ubiquiti airOS
	4413:  true, // Broadcom: FASTPATH, the stack of many OEM switches
	311:   true, // Microsoft: Windows hosts
	6876:  true, // VMware: ESXi runs on every maker's servers
}

// successor is a row of content/recog/pen-successor.tsv: under an enterprise number (or one of its sub-trees) whose registrant does not
// makes the devices, who makes them today, or no maker at all ("").
type successor struct {
	prefix string // "3224", "161.19": the object id's part after 1.3.6.1.4.1
	maker  string
}

// successorRE is a prefix of the table: an enterprise number and at most 4 more arcs.
var successorRE = regexp.MustCompile(`^[1-9][0-9]{0,9}(?:\.[0-9]{1,10}){0,4}$`)

// loadSuccessors reads the table: "prefix<TAB>maker or -<TAB>why", # comments. It is our own data, so a line that does not parse is
// an error, not a skip.
func loadSuccessors(raw []byte) (map[string]successor, error) {
	out := map[string]successor{}
	for i, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimRight(line, "\r"); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 3 || !successorRE.MatchString(f[0]) || (f[1] != "-" && !vendorRE.MatchString(f[1])) || strings.TrimSpace(f[2]) == "" {
			return nil, fmt.Errorf("line %d: want prefix, maker or -, why", i+1)
		}
		if _, dup := out[f[0]]; dup {
			return nil, fmt.Errorf("line %d: %s twice", i+1, f[0])
		}
		n, _ := strconv.Atoi(strings.SplitN(f[0], ".", 2)[0])
		if agentPENs[n] {
			return nil, fmt.Errorf("line %d: %d is an SNMP agent's number", i+1, n)
		}
		maker := f[1]
		if maker == "-" {
			maker = ""
		}
		out[f[0]] = successor{prefix: f[0], maker: maker}
	}
	return out, nil
}

// successorOf is the table's row for an object id under 1.3.6.1.4.1: the longest prefix that covers it.
func (s *Set) successorOf(oid string) (successor, bool) {
	arcs := strings.Split(strings.TrimPrefix(strings.TrimSpace(oid), ".")[len(oidPrefix):], ".")
	for n := min(len(arcs), 5); n > 0; n-- {
		if r, ok := s.successors[strings.Join(arcs[:n], ".")]; ok {
			return r, true
		}
	}
	return successor{}, false
}

// penCertainty is how sure a maker read from an enterprise number is: below the card's "Likely" (0.9), because the registrant of the
// number made the MIB, which is nearly always but not always the machine's maker.
const penCertainty = 0.6

// loadPEN reads the table: lines "number<TAB>name". A line that does not parse, or a name that is not a maker's name, is skipped.
func loadPEN(gz []byte) (map[int]string, error) {
	raw, err := gunzip(gz)
	if err != nil {
		return nil, err
	}
	out := map[int]string{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 4096), 4096)
	for sc.Scan() {
		num, name, ok := strings.Cut(sc.Text(), "\t")
		n, err := strconv.Atoi(num)
		if !ok || err != nil || n < 0 || agentPENs[n] || !vendorRE.MatchString(name) {
			continue
		}
		out[n] = name
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

const oidPrefix = "1.3.6.1.4.1."

// PENOf is the enterprise number of an object id under 1.3.6.1.4.1 (a leading dot is accepted), ok false for any other text.
func PENOf(oid string) (int, bool) {
	oid = strings.TrimPrefix(strings.TrimSpace(oid), ".")
	if !strings.HasPrefix(oid, oidPrefix) || len(oid) > 200 {
		return 0, false
	}
	rest := oid[len(oidPrefix):]
	num, _, _ := strings.Cut(rest, ".")
	n, err := strconv.Atoi(num)
	if err != nil || n < 1 || len(num) > 10 || num != strconv.Itoa(n) {
		return 0, false
	}
	return n, true
}

// MakerOfOID reads the maker from a sysObjectID: a Result with the registered organisation as Vendor, fingerprint id "pen:<number>"
// (the deny list names it so), certainty penCertainty ("Possibly"). A number or sub-tree of pen-successor.tsv gives the maker that
// table names (id "pen:<prefix>"), or none. ok false when the object id is not under an enterprise number, the number is an SNMP
// agent's, unassigned, names no maker or is denied (denying a number also denies the table's rows under it).
func (s *Set) MakerOfOID(oid string) (Result, bool) {
	if s == nil {
		return Result{}, false
	}
	n, ok := PENOf(oid)
	if !ok {
		return Result{}, false
	}
	id := "pen:" + strconv.Itoa(n)
	if s.deny[id] {
		return Result{}, false
	}
	name, ok := s.pen[n]
	if r, found := s.successorOf(oid); found {
		id, name, ok = "pen:"+r.prefix, r.maker, r.maker != ""
	}
	if !ok || s.deny[id] {
		return Result{}, false
	}
	return Result{ID: id, Vendor: name, Certainty: penCertainty}, true
}

// Makers is how many enterprise numbers have a maker (tests).
func (s *Set) Makers() int { return len(s.pen) }
