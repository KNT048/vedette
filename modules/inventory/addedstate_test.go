package inventory_test

import (
	"context"
	"database/sql"
	"io/fs"
	"maps"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/lifecycle"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// The words of each join rule's reason, by which the test below knows a rule joined two rows.
var joinRules = map[string]string{
	"the same name":            "is the same device: the same name ",
	"the MAC block":            "is the base of the MAC block",
	"the stated address":       "it states its management address",
	"the chassis card":         "is the chassis MAC of the device's LLDP frames",
	"the card that claims":     "announces an address of the device",
	"a card at a hand-added":   "a sensor saw its network card",
	"one MAC on two rows":      "a sensor saw both last with the MAC",
	"a private address's name": "and a private Wi-Fi address",
	"the agent's own card":     "the agent",
}

// INV-75 over every join rule and any order of events: random sightings of a small network (a MikroTik and a Juniper seen by several
// cards, phones that change their private address, a machine with an agent, a device added by hand) while a person adds rows at random.
// Whatever joins, a device that was added is there and added, or the device it became is; and nothing is added that nobody added.
func TestContract_INV75_NoOrderOfSightingsDropsAnAddedDevice(t *testing.T) {
	t.Parallel()
	const runs, steps = 60, 30
	covered := map[string]int{} // joins of an added row into one nobody added, per rule
	joins := map[string]int{}
	merged := 0 // merge audit rows seen so far
	var merges []lifecycle.Merge
	hooks := &lifecycle.Hooks{}
	hooks.Register(lifecycle.Participant{Name: "test", DeviceMerged: func(_ context.Context, _ *sql.Tx, m lifecycle.Merge) error {
		merges = append(merges, m)
		return nil
	}})
	e := newEnv(t, func(c *inventory.Config) { c.Lifecycle = hooks })
	ips := []string{rbIP, "192.168.40.176", jnprIP, "10.142.0.60", "10.142.0.61"}
	for run := range runs {
		r := rand.New(rand.NewPCG(75, uint64(run))) //nolint:gosec // G404: a fixed seed, so a failure plays again
		ip := func() string { return ips[r.IntN(len(ips))] }
		pick := func(l ...string) string { return l[r.IntN(len(l))] }
		e.exec(`DELETE FROM inv_asset`)
		e.tick(400 * 24 * time.Hour)
		added := map[string]bool{}
		var log []string
		for range steps {
			e.tick(pick2(r, time.Second, 5*time.Minute, 2*time.Hour, 80*time.Hour))
			merges = nil
			var what string
			switch n := r.IntN(12); n {
			case 0, 1, 2: // a person adds a row that waits
				if id := e.waiting(r); id != "" {
					if err := e.svc.Approve(e.ctx(), "anna", id); err != nil {
						t.Fatal(err)
					}
					added[id] = true
					what = "add " + id
				}
			case 3:
				what = "router LLDP"
				e.record(rbLLDP()...)
			case 4:
				what = "router MNDP"
				e.record(rbMNDP()...)
			case 5:
				what = "router ARP"
				e.record(rbARP()...)
			case 6:
				mac, at := pick(rbChassis, rbBridge, rbPort), pick(rbIP, "192.168.40.176")
				what = "router card " + mac + " at " + at
				e.record(dhcp(mac, at, pick("", "ISP"))...)
			case 7:
				what = "switch LLDP"
				e.record(lldp(jnprBase, pick("", "sw-office"))...)
			case 8:
				mac := pick(jnprMgmt, "3c:8a:b0:9c:00:10", jnprBase)
				what = "switch " + mac
				e.record(seenAt(mac, jnprIP, pick("", "sw-office"))...)
			case 9:
				mac, at := pick(privMac1, privMac2, privMac3), ip()
				what = "phone " + mac + " at " + at
				e.record(dhcp(mac, at, "annas-macbook")...)
			case 10:
				at := pick("10.142.0.60", "10.142.0.61")
				if r.IntN(2) == 0 {
					what = "agent at " + at
					e.record(osq(at)...)
				} else {
					what = "agent's card at " + at
					e.record(dhcp(burnt1, at, "")...)
				}
			case 11:
				at := pick("10.142.0.60", "10.142.0.61")
				if e.count(`SELECT count(*) FROM inv_asset WHERE ip = ?`, at)+e.count(`SELECT count(*) FROM inv_asset_address WHERE ip = ?`, at) == 0 {
					id := e.addDevice(inventory.AddInput{CatalogID: "fortigate", IP: at})
					added[id] = true
					what = "add by hand " + id + " at " + at
				} else {
					what = "sweep " + at
					e.record(observe.Observation{AssetHint: observe.AssetHint{MAC: burnt2, IP: netip.MustParseAddr(at)}, Field: observe.MAC, Value: burnt2, Source: observe.Nmap, Confidence: 0.9})
				}
			}
			log = append(log, what)
			var whys []string
			for _, m := range merges {
				why := e.str(`SELECT detail FROM core_audit WHERE action = 'inventory.merge' ORDER BY seq LIMIT 1 OFFSET ?`, merged)
				merged++
				for name, words := range joinRules {
					if strings.Contains(why, words) {
						joins[name]++
						if added[m.From] && !added[m.Into] {
							covered[name]++
						}
					}
				}
				whys = append(whys, m.From+" into "+m.Into+": "+why)
				if added[m.From] {
					added[m.Into] = true
				}
				delete(added, m.From)
			}
			if got := e.addedIDs(); !maps.Equal(got, added) {
				t.Fatalf("run %d, after %q (joins %v): added rows %v, want %v\n%s", run, what, whys, slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(added)), strings.Join(log, "\n"))
			}
		}
	}
	for _, name := range []string{"the same name", "the MAC block", "the stated address", "the card that claims"} { // the rules whose direction is fixed
		if covered[name] == 0 {
			t.Errorf("no run joined an added row into one nobody added by %s: the test no longer checks that rule (joins %v)", name, joins)
		}
	}
}

func pick2(r *rand.Rand, l ...time.Duration) time.Duration { return l[r.IntN(len(l))] }

// waiting is a random row nobody added ("" when there is none).
func (e *env) waiting(r *rand.Rand) string {
	e.t.Helper()
	ids := e.idsWhere(`approved = 0`)
	if len(ids) == 0 {
		return ""
	}
	return ids[r.IntN(len(ids))]
}

func (e *env) addedIDs() map[string]bool {
	e.t.Helper()
	out := map[string]bool{}
	for _, id := range e.idsWhere(`approved = 1`) {
		out[id] = true
	}
	return out
}

func (e *env) idsWhere(where string) []string {
	e.t.Helper()
	list := e.str(`SELECT coalesce(group_concat(id, ' '), '') FROM (SELECT id FROM inv_asset WHERE is_box = 0 AND ` + where + ` ORDER BY first_seen, rowid)`)
	return strings.Fields(list)
}

// INV-75: a device stops being added, or its row goes, only in the places this test names: a person's Stop ignoring (back to review), a
// person's Delete, and the join, which hands the approval on. New code that does either is a new way to lose what a person decided:
// add it here only with its own test of the approval.
func TestContract_INV75_WhoMayDropTheAddedState(t *testing.T) {
	t.Parallel()
	drop := regexp.MustCompile("(?is)UPDATE\\s+(?:OR\\s+\\w+\\s+)?inv_asset\\s+SET\\s[^`;]*?\\bapproved\\s*=\\s*(?:0|\\?|NULL|excluded)|DELETE\\s+FROM\\s+inv_asset\\b(?:[^_]|$)|REPLACE\\s+INTO\\s+inv_asset\\b")
	want := map[string]int{"modules/inventory/manual.go": 2, "modules/inventory/join.go": 1}
	got := map[string]int{}
	root := filepath.Join("..", "..")
	for _, dir := range []string{"modules", "core", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, ".sql") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p) //nolint:gosec // G304: files of this repository
			if err != nil {
				return err
			}
			if !strings.Contains(string(b), "inv_asset") {
				return nil
			}
			n := 0
			for _, m := range drop.FindAllString(string(b), -1) {
				if !strings.Contains(strings.ToUpper(m), "WHERE") { // "approved = 0" as a condition, not a value it sets
					n++
				}
			}
			if n > 0 {
				rel, err := filepath.Rel(root, p)
				if err != nil {
					return err
				}
				got[filepath.ToSlash(rel)] = n
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("places that drop a device's added state or its row: %v, want %v", got, want)
	}
}
