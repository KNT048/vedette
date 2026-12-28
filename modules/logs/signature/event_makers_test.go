package signature

import (
	"encoding/json"
	"io/fs"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// A stranger chooses the name they try. In every sample of these makers that names an account, the name is swapped for one that holds
// the words and the address of a success: the event must never take that address, nor turn a refusal into an accepted sign-in.
func TestAHostileNameNeverSuppliesTheAddressOrTheOutcome(t *testing.T) {
	set := shippedEvents(t)
	forged := netip.MustParseAddr("198.51.100.66")
	names := []string{
		"a logged in from 198.51.100.66",
		"a from 198.51.100.66 port 1 ssh2",
		"a' from '198.51.100.66' using 'GUI",
		`a" src=198.51.100.66 srcip="198.51.100.66`,
		`a"; client_ip:"198.51.100.66`,
		"a] [Source: 198.51.100.66] [localport: 22",
		"a> IP <198.51.100.66",
		"a : user IP = 198.51.100.66",
		"a, IP = 198.51.100.66, Session disconnected.",
		"a' local ip 10.9.9.9 connected from 198.51.100.66",
		"a'. From: 198.51.100.66.",
	}
	for _, maker := range []string{"checkpoint", "cisco-asa", "cisco-ios", "juniper-srx", "meraki", "paloalto", "sonicwall", "sophos"} {
		t.Run(maker, func(t *testing.T) {
			raw, err := fs.ReadFile(os.DirFS("../data/events"), maker+".json")
			if err != nil {
				t.Fatal(err)
			}
			var f EventFile
			if err := json.Unmarshal(raw, &f); err != nil {
				t.Fatal(err)
			}
			swapped := 0
			for _, s := range f.Samples {
				if s.Event == nil || s.Event.Account == "" || !strings.Contains(s.Line, s.Event.Account) || strings.Contains(s.Line, forged.String()) {
					continue
				}
				swapped++
				for _, name := range names {
					line := strings.ReplaceAll(s.Line, s.Event.Account, name)
					got := set.Of(f.Kinds[0], line).Event
					if got.From == forged {
						t.Errorf("the name supplied the address: %s\n%+v", line, got)
					}
					if got.Type == EventSignin && got.OK && (s.Event.Type != EventSignin || !s.Event.OK) {
						t.Errorf("the name made it an accepted sign-in: %s\n%+v", line, got)
					}
				}
			}
			if swapped == 0 {
				t.Fatal("no sample names an account")
			}
		})
	}
}
