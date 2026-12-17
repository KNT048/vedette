package recog

import (
	"bufio"
	"bytes"
	"io"
	"strconv"
	"strings"
)

// The maker of an SNMP device from the enterprise number of its sysObjectID (1.3.6.1.4.1.<number>...): IANA's Private Enterprise
// Numbers registry (CC0), kept as number and organisation name only (scripts/recog builds content/recog/pen.tsv.gz). The registrant of
// an enterprise number made the device's MIB, which in almost every case is the maker.

// agentPENs are enterprise numbers of the makers of SNMP agent software that runs on devices of every other maker: an object id under
// them says which agent answered, never who built the machine, so no maker is read from them.
var agentPENs = map[int]bool{2021: true, 8072: true}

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
	if err := sc.Err(); err != nil && err != io.EOF {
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
// (the deny list names it so), certainty 0.9. ok false when the object id is not under an enterprise number, the number is an SNMP
// agent's, unassigned or denied.
func (s *Set) MakerOfOID(oid string) (Result, bool) {
	if s == nil {
		return Result{}, false
	}
	n, ok := PENOf(oid)
	if !ok {
		return Result{}, false
	}
	name, ok := s.pen[n]
	id := "pen:" + strconv.Itoa(n)
	if !ok || s.deny[id] {
		return Result{}, false
	}
	return Result{ID: id, Vendor: name, Certainty: 0.9}, true
}

// Makers is how many enterprise numbers have a maker (tests).
func (s *Set) Makers() int { return len(s.pen) }
