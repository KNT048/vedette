package inventory

import (
	"regexp"
	"strings"
)

// Host names that say which machine a row is (or that do not): the lists and the two readings of them. machineName is the strict
// one, the only one an automatic join may use (sameMachine); machineNameLoose also accepts the names Windows makes at install, and is
// for suggestions a person decides on. sameLabel (samedevice.go) reads the default names too.

// defaultNames are host names a device has out of the box (Junos "Amnesiac", MikroTik's own name): two devices sharing one are
// not the same device (review M1 of #722).
var defaultNames = []string{"switch", "router", "ap", "gateway", "localhost", "mikrotik", "amnesiac"}

// genericNames are host names many machines carry out of the box, with or without a number a name service added
// ("MacBook-Pro-2", Bonjour's answer to a clash): two devices that share one are not the same device.
var genericNames = regexp.MustCompile(`^(iphone|ipad|ipod|imac|mac|macbook|macbook-air|macbook-pro|mac-mini|mac-studio|mac-pro|android|galaxy|pixel|` +
	`pc|desktop|laptop|notebook|windows|ubuntu|debian|fedora|raspberrypi|host|client|device|unknown|none|localhost|esp32|esp8266|espressif|tasmota|` +
	`switch|router|ap|gateway|mikrotik|amnesiac|k8s-worker|k8s-master|node|worker|vm)(-\d+)?$`)

// defaultPrefixes are names a system makes from its model or a random suffix (Samsung "Galaxy-A52", Google "Pixel-7", Windows
// "DESKTOP-4D5E6F7", "LAPTOP-…", "WIN-…", Android "android-<hex>"): the model is shared by many devices, the suffix is not chosen
// by a person, so such a name says nothing about one machine.
var defaultPrefixes = regexp.MustCompile(`^(galaxy|pixel|redmi|oneplus|xiaomi|huawei|oppo|vivo|desktop|laptop|win|android)-`)

// ipLikeName is a name made from an address ("dhcp-192-168-1-20"): it names the lease, not the machine.
var ipLikeName = regexp.MustCompile(`\d{1,3}[-._]\d{1,3}[-._]\d{1,3}[-._]\d{1,3}`)

// machineName is the part of a host name that identifies a machine: its first label, lower case ("Annas-MacBook-Air.local" ->
// "annas-macbook-air"); "" for a name too short, generic or made by the system (genericNames, defaultPrefixes), made of an address,
// or only an identifier (uuidName).
func machineName(h string) string {
	l, _, _ := strings.Cut(strings.TrimSpace(h), ".")
	l = strings.ToLower(l)
	if len(l) < 3 || genericNames.MatchString(l) || defaultPrefixes.MatchString(l) || uuidName.MatchString(l) || ipLikeName.MatchString(l) {
		return ""
	}
	return l
}

// windowsMade is the name Windows gives a machine at install: DESKTOP-, LAPTOP- or WIN- and 7 to 11 random characters. The suffix is
// made once per install, so it names the install, though no person chose it.
var windowsMade = regexp.MustCompile(`^(desktop|laptop|win)-[a-z0-9]{7,11}$`)

// machineNameLoose is machineName that also accepts a Windows-made name: for the suggestions a person confirms, never for a join the
// rules make alone (a name anyone on the network can announce is no proof of one machine).
func machineNameLoose(h string) string {
	if n := machineName(h); n != "" {
		return n
	}
	l, _, _ := strings.Cut(strings.TrimSpace(h), ".")
	if l = strings.ToLower(l); windowsMade.MatchString(l) && !ipLikeName.MatchString(l) {
		return l
	}
	return ""
}
