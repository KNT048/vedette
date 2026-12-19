package productid

import (
	"encoding/json"
	"fmt"
	"strings"

	catalogdata "github.com/knt048/vedette/content/catalog"
)

// A device states its model as its maker's short name ("iLO 4"), while NVD writes the product in full ("integrated_lights-out_4"): only
// NVD's CPE dictionary title says they are one ("HP Integrated Lights-Out 4 (iLO 4) Firmware"). content/catalog/model-aliases.json holds
// those short names, as data made from the dictionary by scripts/modelaliases (a title's parenthesised token that is the initials of the
// product's words, unique to one product of the vendor), and MatchModelOf reads them beside the model's own grammar.

// modelAliases is vendor|token -> the product's stem (Norm, without a trailing kind word: WithoutKind).
var modelAliases = func() map[string]string {
	var f struct {
		Aliases map[string]string `json:"aliases"`
	}
	if err := json.Unmarshal(catalogdata.ModelAliases, &f); err != nil {
		panic(fmt.Sprintf("productid: model-aliases.json: %v", err)) // embedded data, checked by TestMatchModel_AnAliasTheDictionaryTitleStates
	}
	return f.Aliases
}()

// MatchModelOf is MatchModel for a row of vendor (as the row names it): the model's own grammar first, then the short name NVD's CPE
// dictionary gives the product (model-aliases.json): a device that states "iLO 4" names hp's integrated_lights-out_4 and its _firmware.
// An alias names the model exactly or not at all.
func MatchModelOf(vendor, model, product string) ModelRel {
	if r := MatchModel(model, product); r != ModelNone {
		return r
	}
	tok := ModelToken(model)
	if tok == "" || len(product) > maxName {
		return ModelNone
	}
	stem, ok := modelAliases[Norm(strings.ReplaceAll(vendor, `\`, ""))+"|"+tok]
	if ok && WithoutKind(Norm(strings.ReplaceAll(product, `\`, ""))) == stem {
		return ModelExact
	}
	return ModelNone
}
