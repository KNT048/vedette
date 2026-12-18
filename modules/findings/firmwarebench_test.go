package findings

import (
	"fmt"
	"testing"
)

// BenchmarkScopeKeepFirmwareSite is the scope of a site of many cameras of a few models (the hourly pass matches every device in one
// scope) asked once of every product of a catalogue of many vendors, as MatchScope.Keep is: its cost must follow the distinct makers
// and models, not the devices.
func BenchmarkScopeKeepFirmwareSite(b *testing.B) {
	const devices, models, vendors = 60, 3, 12000
	var assets []Asset
	for i := range devices {
		model := fmt.Sprintf("DS-2CD2%03dG0-IW", i%models)
		a := fwDevice("Hikvision", "hikvision", model, "bc:ba:c2:0d:d3:40", "Hikvision firmware V5.5.83 build 190221", "V5.5.83 build 190221")
		a.ID = fmt.Sprintf("d-%d", i)
		assets = append(assets, a)
	}
	products := make([][2]string, 0, vendors+3)
	for i := range vendors {
		products = append(products, [2]string{fmt.Sprintf("acme%05d networks", i), fmt.Sprintf("widget_%d_firmware", i)})
	}
	products = append(products, [2]string{"hikvision", "ds-2cd2001g0-iw_firmware"}, [2]string{"hikvision", "ds-2cd2999g0-iw_firmware"})
	for b.Loop() {
		sc := NewMatchScope(assets, nil)
		kept := 0
		for _, p := range products {
			if sc.Keep(p[0], p[1], false) {
				kept++
			}
		}
		if kept != 1 {
			b.Fatalf("kept %d products, want the one model's row", kept)
		}
	}
}
