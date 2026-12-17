package recog

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// sysobjid.tsv is our own table of public facts about SNMP object ids: the product line of a sub-tree of a maker's registration
// (a row with no model covers every object id under its prefix) and the model of one product node (a row with a model covers exactly
// that object id). Columns: id, prefix (a dotted object id under 1.3.6.1.4.1), vendor, family, model, certainty, source; "-" is an
// empty cell. A product line is information only; a model read from a node is at most "Possibly" (certainty below 0.9) because a
// fixture or a reused node can name another model. Every row cites the object of the maker's public MIB it states.

type oidRow struct {
	id, prefix, vendor, family, model string
	certainty                         float64
}

var (
	oidRowID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,63}$`)
	oidShape = regexp.MustCompile(`^1\.3\.6\.1\.4\.1(?:\.[0-9]{1,10}){1,14}$`)
)

func cell(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

// loadOIDRows reads the table. It is our own data, so a line that does not parse is an error, not a skip.
func loadOIDRows(raw []byte) (families, models map[string]oidRow, err error) {
	families, models = map[string]oidRow{}, map[string]oidRow{}
	ids := map[string]bool{}
	for i, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimRight(line, "\r"); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 7 {
			return nil, nil, fmt.Errorf("line %d: want 7 columns", i+1)
		}
		c, cerr := strconv.ParseFloat(f[5], 64)
		r := oidRow{id: f[0], prefix: f[1], vendor: cell(f[2]), family: cell(f[3]), model: cell(f[4]), certainty: c}
		switch {
		case !oidRowID.MatchString(r.id) || ids[r.id]:
			return nil, nil, fmt.Errorf("line %d: bad or repeated id %q", i+1, r.id)
		case !oidShape.MatchString(r.prefix):
			return nil, nil, fmt.Errorf("line %d: bad prefix", i+1)
		case cerr != nil || c <= 0 || c > 1:
			return nil, nil, fmt.Errorf("line %d: bad certainty", i+1)
		case r.vendor != "" && !vendorRE.MatchString(r.vendor), r.family != "" && !nameRE.MatchString(r.family), r.model != "" && !modelRE.MatchString(r.model):
			return nil, nil, fmt.Errorf("line %d: a value has no valid shape", i+1)
		case r.vendor == "" && r.family == "" && r.model == "":
			return nil, nil, fmt.Errorf("line %d: the row says nothing", i+1)
		case strings.TrimSpace(f[6]) == "":
			return nil, nil, fmt.Errorf("line %d: no source", i+1)
		case r.model != "" && r.certainty >= 0.9:
			return nil, nil, fmt.Errorf("line %d: a model read from a node is below 0.9", i+1)
		}
		n, _ := PENOf(r.prefix)
		if agentPENs[n] {
			return nil, nil, fmt.Errorf("line %d: %d is an SNMP agent's number", i+1, n)
		}
		ids[r.id] = true
		dst := families
		if r.model != "" {
			dst = models
		}
		if _, dup := dst[r.prefix]; dup {
			return nil, nil, fmt.Errorf("line %d: %s twice", i+1, r.prefix)
		}
		dst[r.prefix] = r
	}
	return families, models, nil
}

// ReadOID reads a sysObjectID against sysobjid.tsv: the product line of the longest family prefix that covers it and the model of the
// node itself, each with the row that read it (fingerprint id "oid:<id>", which the deny list names) and its certainty. ok false when
// no row covers it or every covering row is denied.
func (s *Set) ReadOID(oid string) (Result, bool) {
	if s == nil {
		return Result{}, false
	}
	oid = strings.TrimPrefix(strings.TrimSpace(oid), ".")
	if len(oid) > 200 || !oidShape.MatchString(oid) {
		return Result{}, false
	}
	var out Result
	set := func(field, value string, r oidRow) {
		if value == "" {
			return
		}
		switch field {
		case "vendor":
			out.Vendor = value
		case "family":
			out.Family = value
		case "model":
			out.Model = value
		}
		if out.ID == "" {
			out.ID, out.Certainty = "oid:"+r.id, r.certainty
		}
		out.With(field, "oid:"+r.id, r.certainty)
	}
	arcs := strings.Split(oid, ".")
	for n := len(arcs); n > 7; n-- {
		if r, ok := s.oidFamily[strings.Join(arcs[:n], ".")]; ok && !s.deny["oid:"+r.id] {
			set("vendor", r.vendor, r)
			set("family", r.family, r)
			break
		}
	}
	if r, ok := s.oidModel[oid]; ok && !s.deny["oid:"+r.id] {
		if out.Vendor == "" {
			set("vendor", r.vendor, r)
		}
		set("model", r.model, r)
		set("family", func() string {
			if out.Family == "" {
				return r.family
			}
			return ""
		}(), r)
	}
	return out, !out.Empty()
}

// OIDRows lists the ids of the table's rows, families then models (tests).
func (s *Set) OIDRows() (families, models []string) {
	for _, r := range s.oidFamily {
		families = append(families, r.id)
	}
	for _, r := range s.oidModel {
		models = append(models, r.id)
	}
	return
}
