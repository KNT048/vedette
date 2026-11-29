package feeds

import "testing"

// The index's stamp moves with what IdentityCandidates may answer: the CNA list's domains, a new product row, a product's record
// count; a rebuild that changes nothing keeps it.
func TestIdentityStamp_MovesWithTheIndex(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	stamp := func() string {
		t.Helper()
		v, err := s.IdentityStamp(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	empty := stamp()
	storeCNAList(t, db, cnaListWith(t, cnaEntry{"acme", "Acme Corp", "Vendor", []string{"psirt@acme.example"}, nil}))
	listed := stamp()
	if listed == empty {
		t.Fatal("the CNA list's domains did not move the stamp")
	}
	storeIdentityRecords(t, db, map[string][]byte{"CVE-2026-6101": acmeRecord("CVE-2026-6101", "acme", "Acme", "Widget Server")})
	rebuilt(t, db)
	one := stamp()
	if one == listed {
		t.Fatal("a new product did not move the stamp")
	}
	rebuilt(t, db)
	if again := stamp(); again != one {
		t.Errorf("a rebuild that changed nothing moved the stamp: %s, then %s", one, again)
	}
	storeIdentityRecords(t, db, map[string][]byte{"CVE-2026-6102": acmeRecord("CVE-2026-6102", "acme", "Acme", "Widget Server")})
	rebuilt(t, db)
	if two := stamp(); two == one {
		t.Error("a second record of the product did not move the stamp")
	}
}
