package findings

import (
	"testing"

	"github.com/knt048/vedette/core/productid"
)

func TestNameCatalogue(t *testing.T) {
	t.Parallel()
	rng := func(vendor, product string) OutsideName {
		return OutsideName{CatalogueName: CatalogueName{Vendor: vendor, Product: product, CVEs: 3}, MatchVendor: vendor, MatchProduct: product}
	}
	c := NewNameCatalogue([]OutsideName{rng("rarlab", "winrar"), rng("videolan", "vlc_media_player"),
		{CatalogueName: CatalogueName{Vendor: "Acme Corp", Product: "Tunnel", Kev: true, CVEs: 1, Exploited: 1}}})
	sw := func(vendor, product string) Software {
		return Software{Display: product, Vendor: vendor, Product: product, Version: "1.2", Source: "agent", KevKeys: []string{productid.Key(vendor, product)}}
	}
	for _, s := range []Software{sw("RARLAB", "WinRAR"), sw("Acme Corp", "Tunnel")} {
		if !c.Reached(s) {
			t.Errorf("%s: the box's own names reach it", s.Product)
		}
	}
	for _, s := range []Software{sw("Nobody", "VLC helper for offices"), sw("Acme Corp", "Weather")} {
		if c.Reached(s) {
			t.Errorf("%s: nothing reaches it", s.Product)
		}
	}
	got := c.Candidates("videolan", "vlc player")
	if len(got) != 1 || got[0].Key.Product != "vlc_media_player" || got[0].Key.Kind != "cpe" {
		t.Fatalf("candidates %+v", got)
	}
	if !NameShares("vlc_media_player", "vlc player") || NameShares("vlc_media_player", "weather") {
		t.Error("the box's check of a choice")
	}
}

// A product named by a number or by edition words alone is not offered for another maker's program that has those words.
func TestIdentityCandidates_GenericProductNames(t *testing.T) {
	t.Parallel()
	ix := newProductIndex([]CatalogueProduct{{Vendor: "owncloud", Product: "10"}, {Vendor: "neo4j", Product: "enterpriseedition"},
		{Vendor: "microsoft", Product: "windows_11"}, {Vendor: "acme", Product: "3dviewer"}})
	of := func(pub, name string) (out []string) {
		for _, c := range ix.identityCandidates([]string{pub}, nameWords(name), nil) {
			out = append(out, c.Product.Product)
		}
		return out
	}
	if got := of("softland", "dopdf 10"); len(got) != 0 {
		t.Errorf("another maker's number: %v", got)
	}
	if got := of("altova", "stylevision enterprise edition"); len(got) != 0 {
		t.Errorf("edition words: %v", got)
	}
	if got := of("microsoft", "windows 11 installation assistant"); len(got) != 1 {
		t.Errorf("the maker's own: %v", got)
	}
	if got := of("other", "3dviewer"); len(got) != 1 {
		t.Errorf("a word with letters and digits: %v", got)
	}
}

func TestMakerLinked(t *testing.T) {
	t.Parallel()
	for _, c := range [][3]string{{"gnu", "ChawyeHsu", "GNU nano for Windows"}, {"kakaocorp", "Kakao", "PotPlayer"},
		{"apache", "ApacheLounge", "Apache Lounge httpd"}, {"zulip", "Zulip", "Zulip"}} {
		if !MakerLinked(c[0], c[1], c[2]) {
			t.Errorf("%v: the maker shows", c)
		}
	}
	// a name of one word is not the maker's word for it
	for _, c := range [][3]string{{"monicahq", "ButterflyEffect", "Monica"}, {"luxcore", "JackDevey", "Lux"}, {"aide", "Accreation", "Aide"},
		{"waveterm", "CommandLine", "Wave"}, {"sox", "ChrisBagwell", "SoX"}, {"linuxserver", "BenjaminDobell", "Heimdall"},
		{"snowflake", "ConfluentInc", "Confluent CLI"}, {"adobe", "COAS", "Semanta Modeler"}} {
		if MakerLinked(c[0], c[1], c[2]) {
			t.Errorf("%v: nothing shows the maker", c)
		}
	}
}

func TestSamePart(t *testing.T) {
	t.Parallel()
	for _, c := range [][3]string{{"SoX", "sox", "sox"}, {"GeoGebra Classic", "geogebra", "classic"}, {"BRAdmin Professional", "brother", "bradmin_professional"}} {
		if !SamePart(c[0], c[1], c[2]) {
			t.Errorf("%v: the same part", c)
		}
	}
	for _, c := range [][3]string{{"Neo4j Desktop", "neo4j", "neo4j"}, {"RStudio", "posit", "rstudio_server"}, {"Debian", "debian", "debian_linux"},
		{"Tor Browser", "torproject", "tor"}} {
		if SamePart(c[0], c[1], c[2]) {
			t.Errorf("%v: another part", c)
		}
	}
}
