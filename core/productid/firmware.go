package productid

import (
	"regexp"
	"strings"
	"unicode"
)

// The firmware a device announces about itself, in the words every producer of Vedette's own writes it: "Grandstream GXP1610 firmware
// 1.0.4.152", "Hikvision firmware V5.5.83 build 190221", "Ubiquiti UniFi AP firmware 6.7.57.15670", "HPE iLO 4 firmware 2.77",
// "TP-Link firmware 3.0.6 Build 20200805 Rel.55968". One reader for all of them; no product has a row.

var firmwareRE = regexp.MustCompile(`(?i)\bfirmware(?:\s+(?:version|ver\.?|rev\.?))?\s*[:=]?\s+(v?\d.*)$`)

const maxFirmware = 64

// ReadFirmware reads the version a text states after the word "firmware" ("Hikvision firmware V5.5.83 build 190221" gives
// "V5.5.83 build 190221"). ok is false when the text has no such version, or one that is not printable or too long to be a version.
func ReadFirmware(text string) (version string, ok bool) {
	if len(text) > maxName {
		return "", false
	}
	m := firmwareRE.FindStringSubmatch(text)
	if m == nil {
		return "", false
	}
	v := strings.TrimSpace(m[1])
	if v == "" || len(v) > maxFirmware {
		return "", false
	}
	for _, r := range v {
		if !unicode.IsPrint(r) {
			return "", false
		}
	}
	return v, true
}
