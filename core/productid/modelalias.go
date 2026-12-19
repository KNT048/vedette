package productid

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	catalogdata "github.com/knt048/vedette/content/catalog"
)

// A device states its model as its maker's short name ("iLO 4"), while NVD writes the product in full ("integrated_lights-out_4"): only
// NVD's CPE dictionary title says they are one ("HP Integrated Lights-Out 4 (iLO 4) Firmware"). content/catalog/model-aliases.json holds
// those short names, as data made from the dictionary by scripts/modelaliases (a title's parenthesised token that is the initials of the
// product's words, unique to one product of the vendor), and MatchModelOf reads them beside the model's own grammar.

// modelAliases is maker|token -> the product's stem (Norm, without a trailing kind word: WithoutKind); the maker is ModelAliasMaker's.
var modelAliases = func() map[string]string {
	var f struct {
		Aliases map[string]string `json:"aliases"`
	}
	if err := json.Unmarshal(catalogdata.ModelAliases, &f); err != nil {
		panic(fmt.Sprintf("productid: model-aliases.json: %v", err)) // embedded data, checked by TestMatchModel_AnAliasTheDictionaryTitleStates
	}
	return f.Aliases
}()

// ModelAliasMaker is the maker an alias of model-aliases.json is filed under: the maker's brand, one for every spelling of one maker
// (MakerBrand: hp and hpe are one), else the vendor normalised. The file's generator and MatchModelOf both read it.
func ModelAliasMaker(vendor string) string {
	vendor = strings.ReplaceAll(vendor, `\`, "")
	if b := MakerBrand(vendor); b != "" {
		return b
	}
	return Norm(vendor)
}

// MatchModelOf is MatchModel for a row of vendor (as the row names it, any spelling of its maker): the model's own grammar first, then the short name NVD's CPE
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
	stem, ok := modelAliases[ModelAliasMaker(vendor)+"|"+tok]
	if ok && WithoutKind(Norm(strings.ReplaceAll(product, `\`, ""))) == stem {
		return ModelExact
	}
	return ModelNone
}

// ModelAliasesStamp names the alias data (the first 8 hex digits of a hash of its rows in order): the match scope's rule carries it
// (findings scopeRule), so a regenerated model-aliases.json asks every box to fill its older CVEs once more for the rows it now reaches.
func ModelAliasesStamp() string { return aliasesStamp(modelAliases) }

func aliasesStamp(aliases map[string]string) string {
	keys := make([]string, 0, len(aliases))
	for k := range aliases {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	h := sha256.New()
	for _, k := range keys {
		_, _ = fmt.Fprintf(h, "%s=%s\n", k, aliases[k])
	}
	return hex.EncodeToString(h.Sum(nil))[:8]
}
