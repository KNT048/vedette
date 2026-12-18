package productid

import (
	"regexp"
	"strconv"
	"strings"
)

// A device model against the product name a list gives a row. The device states "DS-2CD2423G0-IW" or "GXP1610"; NVD writes the product
// of a firmware row as "gxp1610_firmware" and a family of models as a grammar: "ds-2cd2021g1-i\(w\)_firmware" (the models I and IW),
// "ds-2cd2026g2-iu\/sl_firmware" (IU and SL), and a CVE record writes "DS-2CD Series" or "DS-2CD2xx1G0". Only a name that is the model
// itself (ModelExact) is a model's own row; a name that is a family or a pattern the model may belong to (ModelSeries) is a question; a
// name that holds the model's characters inside another model's is nothing.

// ModelRel is how a row's product name relates to a device's model.
type ModelRel uint8

// The relations of a row's product name to a model.
const (
	ModelNone   ModelRel = iota // not the model, a family it is in, or a pattern it fits
	ModelExact                  // the model itself, or one of the variants the row's grammar writes
	ModelSeries                 // a family or a pattern the model may belong to: no finding from it, a question
)

const minModel = 4 // a normalised model shorter than this ("ax", "a1") is no model

var (
	firmwareSuffix = regexp.MustCompile(`[ _-]*firmware$`)
	groupRE        = regexp.MustCompile(`^([^()]*)\(([^()]*)\)(.*)$`)
	wildcardRE     = regexp.MustCompile(`[x*?]{2,}|\*|\?`)
)

// ModelToken is a model normalised for comparison ("DS-2CD2423G0-IW" is "ds2cd2423g0iw"); "" when it is too short to be a model.
func ModelToken(model string) string {
	n := Norm(model)
	if len(n) < minModel {
		return ""
	}
	return n
}

// FirmwareBase is the product name of a row without the "_firmware" of NVD's name of a device's firmware ("gxp1610_firmware" is
// "gxp1610", true); the name itself and false when it has no such suffix.
func FirmwareBase(product string) (string, bool) {
	l := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(product, `\`, "")))
	if b := firmwareSuffix.ReplaceAllString(l, ""); b != l && b != "" {
		return b, true
	}
	return l, false
}

// ModelVariants are the model names a row's product name stands for, as grammar: "i(w)" is "i" and "iw"; "iu/sl" after a common
// prefix is "iu" and "sl" ("ds-2cd2026g2-iu/sl" is "ds-2cd2026g2-iu" and "ds-2cd2026g2-sl"). The name is lower case, without the escapes
// NVD adds and without "_firmware".
func ModelVariants(product string) []string {
	base, _ := FirmwareBase(product)
	out := []string{base}
	for range 3 { // a group or a slash may repeat; the bound keeps a hostile name from growing
		var next []string
		changed := false
		for _, v := range out {
			if m := groupRE.FindStringSubmatch(v); m != nil {
				next = append(next, m[1]+m[3], m[1]+m[2]+m[3])
				changed = true
				continue
			}
			if i := strings.LastIndex(v, "/"); i > 0 && i < len(v)-1 {
				head, tail := v[:i], v[i+1:]
				cut := strings.LastIndexAny(head, "-_ ")
				next = append(next, head, head[:cut+1]+tail)
				changed = true
				continue
			}
			next = append(next, v)
		}
		out = next
		if !changed || len(out) > 16 {
			break
		}
	}
	return out
}

// MatchModel says how the product name of a row (a CPE's product, a CVE record's product) relates to the model a device states. The
// device must state a model of at least four characters.
func MatchModel(model, product string) ModelRel {
	dev := ModelToken(model)
	if dev == "" || len(product) > maxName {
		return ModelNone
	}
	for _, v := range ModelVariants(product) {
		if strings.ContainsAny(v, "*?") || strings.Contains(v, "series") || strings.Contains(v, "family") || wildcardRE.MatchString(v) && hasPatternX(v) {
			if seriesFits(dev, v) {
				return ModelSeries
			}
			continue
		}
		if Norm(v) == dev {
			return ModelExact
		}
	}
	return ModelNone
}

// hasPatternX says a name writes an unknown part with x's between digits or letters ("ds-2cd2xx1g0"): a run of two or more x.
func hasPatternX(v string) bool { return strings.Contains(v, "xx") }

// seriesFits says whether a device's model token falls in the family or pattern v names: the part of v before the family word, or v with
// each run of x's or each wildcard as any characters, anchored at the start. A family name is read with the same pattern rule
// ("ds-2cd63xx_series" is every DS-2CD63 model of two more characters), and one x right before the family word stands for the rest of
// the model ("ds-2dfx_series" is every DS-2DF model).
func seriesFits(dev, v string) bool {
	for _, w := range []string{"series", "family"} {
		if i := strings.Index(v, w); i >= 0 {
			p := strings.TrimRight(v[:i], " _-")
			if strings.HasSuffix(p, "x") && !strings.HasSuffix(p, "xx") {
				p = p[:len(p)-1] + "*"
			}
			return patternFits(dev, p)
		}
	}
	return patternFits(dev, v)
}

// patternFits says whether dev starts with what pattern v writes: its letters and digits, each run of two or more x's as that many
// characters, each "*" or "?" as any. The pattern must name at least minModel characters of its own.
func patternFits(dev, v string) bool {
	var re strings.Builder
	re.WriteString("^")
	literal := 0
	for i := 0; i < len(v); {
		c := v[i]
		switch {
		case c == '*' || c == '?':
			re.WriteString("[a-z0-9]*")
			i++
		case c == 'x' && i+1 < len(v) && v[i+1] == 'x':
			j := i
			for j < len(v) && v[j] == 'x' {
				j++
			}
			re.WriteString("[a-z0-9]{" + strconv.Itoa(j-i) + "}")
			i = j
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			re.WriteByte(c)
			literal++
			i++
		default:
			i++
		}
	}
	if literal < minModel {
		return false
	}
	rx, err := regexp.Compile(re.String())
	return err == nil && rx.MatchString(dev)
}
