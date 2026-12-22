package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/content/devicetypes"
	"github.com/knt048/vedette/core/store"
)

// The profile of a device whose type is unknown (CONTRACT INV-68): one line of what the box holds about it, its card's maker or its
// maker, its model, its system and its open ports with the program each runs. It holds no address, card, name, page title or
// certificate, and it goes through the redaction of the kept texts with the device's own names. The AI layer reads it for the type
// only, through the same call, ledger and kept readings as the texts a device says; devices with the same profile share one reading.

// saysProfile is the kind of a profile among the texts the AI reads. It is never kept in inv_says.
const saysProfile = "profile"

// profileEvidence starts the evidence of a type read from a profile; the profile's hash follows.
const profileEvidence = saysProfile + ":"

const (
	profileMax   = 400 // bytes: the cap of a text of a call
	profilePorts = 20
)

// profileText is device d as a profile, "" when the box holds nothing a type could be read from.
func profileText(d AssetCore, services []ServiceRow) string {
	var parts []string
	add := func(label string, o *Observed) {
		if o != nil && strings.TrimSpace(o.Value) != "" {
			parts = append(parts, label+": "+o.Value)
		}
	}
	if d.Vendor != nil && CardVendor(d.Vendor.Source) {
		add("card maker", d.Vendor)
	} else {
		add("maker", d.Vendor)
	}
	add("model", d.Model)
	add("system", d.OS)
	var ports []string
	list := slices.Clone(services)
	slices.SortFunc(list, func(a, b ServiceRow) int {
		return strings.Compare(fmt.Sprintf("%05d/%s", a.Port, a.Proto), fmt.Sprintf("%05d/%s", b.Port, b.Proto))
	})
	for _, s := range list {
		p := strings.TrimSpace(strconv.Itoa(s.Port) + "/" + s.Proto + " " + strings.TrimSpace(s.Name+" "+deref(s.Product)))
		if !slices.Contains(ports, p) && len(ports) < profilePorts {
			ports = append(ports, p)
		}
	}
	if len(ports) > 0 {
		parts = append(parts, "open ports: "+strings.Join(ports, ", "))
	}
	t := strings.Join(parts, "; ")
	for len(t) > profileMax { // whole ports go from the end; a profile of long names alone is cut at a word
		i := strings.LastIndexAny(t, ", ")
		if i <= 0 {
			return ""
		}
		t = strings.TrimRight(t[:i], ", ;:")
	}
	return t
}

// addProfiles gives each device of unknown type its profile among the texts the AI reads for it, in devs or as a device of its own:
// not the box, not ignored, not one whose type any source states.
func (s *Service) addProfiles(ctx context.Context, devs []readDevice) ([]readDevice, error) {
	q := s.db.Reader()
	set := s.recogSet()
	if set == nil {
		return devs, nil
	}
	st, err := loadSettings(ctx, q)
	if err != nil {
		return nil, err
	}
	items, err := s.loadDevices(ctx, q, `WHERE a.kind = 'unknown' AND a.is_box = 0 AND a.ignored_at IS NULL`, 0)
	if err != nil {
		return nil, err
	}
	cores := make([]*AssetCore, len(items))
	for i := range items {
		cores[i] = &items[i].AssetCore
	}
	s.addGuesses(ctx, cores)
	at := map[string]int{}
	for i, d := range devs {
		at[d.id] = i
	}
	day := store.FormatTS(s.clock().UTC().Truncate(24 * time.Hour)) // the profile is what the box holds today; one time a day, so a pass that finds nothing new writes nothing
	for _, d := range items {
		text := profileText(d.AssetCore, d.Services)
		if text == "" {
			continue
		}
		names, err := s.ownNamesOf(ctx, q, d.ID)
		if err != nil {
			return nil, err
		}
		if text = redactAgain(set, saysProfile, text, names); text == "" {
			continue
		}
		sum := sha256.Sum256([]byte(saysProfile + "\x1f" + text))
		t := saysText{kind: saysProfile, hash: hex.EncodeToString(sum[:]), text: text, heard: day, careful: st.carefulTypes(d.Guess)}
		if i, ok := at[d.ID]; ok {
			devs[i].texts = append(devs[i].texts, t)
			continue
		}
		devs = append(devs, readDevice{id: d.ID, texts: []saysText{t}})
	}
	return devs, nil
}

// defaultFragileKinds are the kinds fragile as shipped: a box whose admin shortened the list is still not told a printer is safe to scan.
var defaultFragileKinds = []string{"printer", "camera", "nvr", "nas", "ap", "iot"}

// carefulType says a device of type t may fail when it is scanned: it acts as a kind that is fragile as shipped or as this box is set.
func (st Settings) carefulType(t string) bool {
	k := devicetypes.ActsAs(t)
	return k == devicetypes.Unknown || slices.Contains(defaultFragileKinds, k) || slices.Contains(st.FragileKinds, k)
}

// generalComputers are types that act as a fragile kind though they are computers: as the other thing a device may be they are no
// warning (a small Linux server may be a single-board computer), while a device read as one of them is still never scanned for it.
var generalComputers = []string{"single_board_computer", "smartphone", "tablet"}

// carefulTypes is the check of a type read from a profile: whether the type stands next to the other types it may be and to what the
// box's own rules guess. A type that is careful itself always stands. Any other stands only when neither list holds a careful one.
func (st Settings) carefulTypes(g *devicetypes.Guess) func(typ string, others []string) bool {
	if g != nil {
		guess := append([]string{g.Type}, g.Alternatives...)
		return func(typ string, others []string) bool {
			return st.typeStands(typ, append(slices.Clone(guess), others...))
		}
	}
	return st.typeStands
}

func (st Settings) typeStands(typ string, others []string) bool {
	return st.carefulType(typ) || !slices.ContainsFunc(others, func(t string) bool { return st.carefulType(t) && !slices.Contains(generalComputers, t) })
}

// profileValue is the type reading k gives the device whose profile is t: none when the reading is unsure or the type does not stand.
func profileValue(k KeptReading, t saysText) (AppliedValue, bool) {
	cert := readCertainty(k.Confidence)
	if k.CannotTell || cert == 0 || k.Type == devicetypes.Unknown || !devicetypes.Valid(k.Type) || t.careful == nil || !t.careful(k.Type, k.CouldBe) {
		return AppliedValue{}, false
	}
	return AppliedValue{Field: "kind", Value: k.Type, Evidence: profileEvidence + t.hash, Certainty: cert, HeardAt: t.heard}, true
}
