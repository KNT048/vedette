package productid

import "testing"

// The short names of model-aliases.json name exactly the product they abbreviate, under its vendor: "iLO 4" is hp's integrated_lights-out_4
// with or without _firmware; not iLO 5's, not another vendor's, and a model the file does not list is matched by its grammar only.
func TestMatchModel_AnAliasTheDictionaryTitleStates(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		vendor, model, product string
		want                   ModelRel
	}{
		{"hp", "iLO 4", "integrated_lights-out_4", ModelExact},
		{"hp", "iLO 4", "integrated_lights-out_4_firmware", ModelExact},
		{"hp", "ILO4", "integrated_lights-out_4", ModelExact},
		{"hp", "iLO 4", "integrated_lights-out_5", ModelNone},
		{"hpe", "iLO 4", "integrated_lights-out_4", ModelNone},
		{"hp", "iLO 7", "integrated_lights-out_7", ModelNone},
		{"grandstream", "GXP1610", "gxp1610_firmware", ModelExact},
	} {
		if got := MatchModelOf(c.vendor, c.model, c.product); got != c.want {
			t.Errorf("MatchModelOf(%s, %s, %s) = %v, want %v", c.vendor, c.model, c.product, got, c.want)
		}
	}
	if len(modelAliases) == 0 {
		t.Fatal("model-aliases.json has no alias")
	}
	for k, stem := range modelAliases {
		if stem == "" || Norm(stem) != stem || WithoutKind(stem) != stem {
			t.Errorf("%s: stem %q is not a normalised stem", k, stem)
		}
	}
}
