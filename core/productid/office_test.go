package productid

import "testing"

// Click-to-Run installs of Office are the catalogue's Office with that build, under every name Windows shows them by and in every
// language; an MSI edition is Office with no build, so what speaks for Click-to-Run says nothing about it.
func TestResolve_OfficeNames(t *testing.T) {
	t.Parallel()
	for name, build := range map[string]string{
		"Microsoft 365 - en-us":                                "Click-to-Run",
		"Microsoft 365 Apps for enterprise - en-us":            "Click-to-Run",
		"Microsoft 365 Apps for business - vi-vn":              "Click-to-Run",
		"Microsoft Office LTSC Professional Plus 2021 - en-us": "Click-to-Run",
		"Microsoft Office Home and Business 2024 - sr-latn-rs": "Click-to-Run",
		"Microsoft Office Professional Plus 2019 - zh-cn":      "Click-to-Run",
		"Microsoft Visio Professional 2021 - en-us":            "Click-to-Run",
		"Microsoft Project Professional 2024 - de-de":          "Click-to-Run",
		"Microsoft Office Professional Plus 2016":              "",
		"Microsoft Office Proofing Tools 2016 - English":       "",
	} {
		p, ok := Resolve(Windows, name, "Microsoft Corporation", "")
		if !ok || p.Key != "microsoft|office" || p.Distribution != build {
			t.Errorf("%q: %v %q %q", name, ok, p.Key, p.Distribution)
		}
	}
	if p, ok := Resolve(Windows, "Microsoft Teams Meeting Add-in for Microsoft Office", "Microsoft", ""); ok && p.Key == "microsoft|office" {
		t.Error("an add-in read as Office")
	}
}
