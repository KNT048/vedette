package ai

import (
	"fmt"
	"strings"
	"testing"
)

// webLayerTokens estimates the input tokens of one research layer with the provider's web tools, offline: the provider reads the
// whole conversation again at every step of its own tool loop, so a request with u tool uses is u+1 passes over a conversation that
// grows by each result, and its cost grows with the square of the uses. A search's results have no cap the box can set: 15,000 tokens
// is what the largest measured calls imply (3 searches and 4 pages of 6,000 tokens over a 14,000-token prompt came to 451,000); a page
// is the layer's page cap; each step adds the model's own text.
func webLayerTokens(prompt int, c researchCaps) int {
	const search, step = 15_000, 500
	uses := make([]int, 0, c.searches+c.fetches)
	for range c.searches {
		uses = append(uses, search)
	}
	for range c.fetches {
		uses = append(uses, c.pageTokens)
	}
	total, conv := prompt, prompt
	for _, r := range uses {
		conv += r + step
		total += conv
	}
	return total
}

// One research layer with web tools stays within a set number of input tokens even at the largest prompt the box sends (the whole
// digest, the facts and every excerpt it may carry, each block with its fence): the caps of searches, pages and page size decide it.
// Before these caps a quick layer could reach about 457,000 tokens and a strong one about 1,000,000.
func TestResearch_AWebLayerStaysWithinItsTokenEnvelope(t *testing.T) {
	req := ResearchRequest{CVE: "CVE-2099-81001", Vendor: "acme", Product: "Widget", Line: "4", Versions: "4.1.3",
		Digest: strings.Repeat("d", researchDigestMax), Facts: strings.Repeat("f", researchFactsMax),
		Excerpts: []RefExcerpt{{Source: 1, URL: "https://acme.example/sa", Text: strings.Repeat("e", researchExcerptMax)}}}
	data, _ := researchData(req)
	chars := len(researchTaskWeb) + len(researchTraps) + len(researchClaimsTask) + len(researchSchemaClaims) // a sharing box's task is the largest
	// every block is fenced as the prompt fences it (prompt.go)
	fence := strings.Repeat("f", 32)
	for _, d := range data {
		chars += len(fmt.Sprintf("\n\n<<<DATA-%s kind=%s source=%q>>>\n%s\n<<<END-DATA-%s>>>", fence, d.Kind, sourceLabel(d.Source), d.Text, fence))
	}
	prompt := chars / researchPageBytes
	for _, c := range []struct {
		mode, layer string
		most        int
	}{
		{ResearchEconomy, LayerQuick, 80_000},
		{ResearchBalanced, LayerQuick, 120_000},
		{ResearchThorough, LayerQuick, 120_000},
		{ResearchBalanced, LayerStrong, 270_000},
	} {
		got := webLayerTokens(prompt, capsFor(c.mode, c.layer))
		t.Logf("%s %s layer: prompt %d tokens, about %d input tokens with web tools", c.mode, c.layer, prompt, got)
		if got > c.most {
			t.Errorf("%s %s layer: about %d input tokens, want at most %d", c.mode, c.layer, got, c.most)
		}
	}
}
