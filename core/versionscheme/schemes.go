package versionscheme

import (
	"regexp"
	"strconv"
	"strings"
)

// NetScaler (Citrix ADC and Gateway). A release is "<line>-<build>" ("14.1-73.37", also written "14.1.73.37" or "NS14.1: Build
// 73.37.nc"); the FIPS and NDcPP builds share a line of their own ("13.1-37.247 FIPS", "13.1.37.279 FIPS and NDcPP"). Citrix's
// bulletins and CVE records state the fixed build of each line ("0 lessThan 14.1-73.37", "0 lessThan 13.1-64.23", or the line as the
// start and the build alone as the end: "14.1" lessThan "72.61"): a build is compared only with builds of its line. A range's lower
// bound "14.1" is the start of that line.
var (
	netscalerRelease = regexp.MustCompile(`^(?i:ns)?([0-9]{1,2})\.([0-9]{1,2})(?:[-.]|\s*:?\s*(?i:build)\s*)([0-9]{1,3})\.([0-9]{1,4})(?i:\.nc)?` + netscalerVariantRE + `$`)
	netscalerLine    = regexp.MustCompile(`^([0-9]{1,2})\.([0-9]{1,2})(?:\.[xX])*` + netscalerVariantRE + `$`)
	netscalerBuild   = regexp.MustCompile(`^([0-9]{1,3})\.([0-9]{1,4})$`)
)

// netscalerVariantRE is the FIPS and NDcPP line's words after a release: "FIPS", "NDcPP", "FIPS and NDcPP", "(FIPS)".
const netscalerVariantRE = `(?:\s*\(?\s*((?i:fips)(?:\s+(?i:and)\s+(?i:ndcpp))?|(?i:ndcpp))\s*\)?)?`

// NetScaler is the NetScaler scheme.
var NetScaler = register(&Scheme{
	Name:  "citrix-netscaler",
	About: "NetScaler ADC and Gateway: line = train (14.1; 13.1 FIPS and NDcPP apart), place = the build (73.37)",
	endInLine: func(start Version, s string) (Version, bool) {
		m := netscalerBuild.FindStringSubmatch(s)
		if m == nil {
			return Version{}, false
		}
		label := lineName(start.Line) + "-" + m[1] + "." + m[2]
		if start.Variant != "" {
			label += " " + start.Variant
		}
		return Version{Line: start.Line, Variant: start.Variant, Build: []int{atoi(m[1]), atoi(m[2])}, Train: start.Train, Label: label, Display: label}, true
	},
	parse: func(s string) (Version, bool) {
		if m := netscalerLine.FindStringSubmatch(s); m != nil {
			line, variant := []int{atoi(m[1]), atoi(m[2])}, netscalerVariant(m[3])
			return Version{Line: line, Variant: variant, LineStart: true, Train: trainOf(line, variant), Label: s, Display: s}, true
		}
		m := netscalerRelease.FindStringSubmatch(s)
		if m == nil {
			return Version{}, false
		}
		line, variant := []int{atoi(m[1]), atoi(m[2])}, netscalerVariant(m[5])
		label := lineName(line) + "-" + m[3] + "." + m[4]
		if variant != "" {
			label += " " + variant
		}
		return Version{Line: line, Variant: variant, Build: []int{atoi(m[3]), atoi(m[4])}, Train: trainOf(line, variant), Label: label, Display: label}, true
	},
})

// netscalerVariant names the FIPS and NDcPP line, one line for both (their builds share numbers: 13.1-37.x).
func netscalerVariant(s string) string {
	if s == "" {
		return ""
	}
	return "FIPS and NDcPP"
}

func trainOf(line []int, variant string) string {
	if variant != "" {
		return lineName(line) + " " + variant
	}
	return lineName(line)
}

// Linux kernel. The kernel's CVE records state the first release of each stable branch that has the fix ("6.1.149", "6.6.30") and
// the mainline release ("6.17"); a branch is a train (6.1), its stable releases the places inside it. A distribution's kernel
// ("6.8.0-45-generic") carries the distribution's own fixes and is never read here: only an upstream release of numbers and dots.
// Lines before 3.0 have three numbers (2.6.32, its stable releases 2.6.32.71).
var linuxRelease = regexp.MustCompile(`^[0-9]{1,2}(?:\.[0-9]{1,4}){1,3}$`)

// linuxRC is a pre-release written as a range bound: "7.4-rc2" (before 3.0 "2.6.12-rc2"), nothing after it. The records of kernel.org
// state the mainline release a bug was introduced or fixed in this way ("5.19 lessThan 7.4-rc2"). A "v" before it, a "+" or a "-g<id>" or
// distribution suffix after it, a wildcard, and a three-number release from 3.0 on are other notations and stay unread.
var linuxRC = regexp.MustCompile(`^([0-9]{1,2}(?:\.[0-9]{1,4}){1,2})-rc([1-9][0-9]?)$`)

// linuxPreRelease reads a pre-release bound. It is placed in the release line it leads up to, before every release of that line:
// Rank -1 against the line's 0, so "7.4-rc2" is before "7.4" (never equal to it) and before "7.4.1", and "7.3.9" is before it; the place
// is the candidate's number, so rc2 is before rc10. Rank also makes it a train of its own ("7.4-rc"): sameTrain with a release of 7.4
// is false, so a range ending at a pre-release never decides a release of the line by its own train (Judge orders it by release,
// as it does a range ending in another train), and a fix is never named as a pre-release (FinalRelease: the line's final release, which holds the pre-release's fix). trainFirst is false for it (its place is the
// candidate's number, never 0).
func linuxPreRelease(s string) (Version, bool) {
	m := linuxRC.FindStringSubmatch(s)
	if m == nil {
		return Version{}, false
	}
	n, ok := nums(m[1])
	if !ok {
		return Version{}, false
	}
	width := 2
	if n[0] < 3 {
		width = 3
	}
	if len(n) != width {
		return Version{}, false
	}
	line := lineName(n)
	return Version{Line: n, Rank: -1, Build: []int{atoi(m[2])}, Train: line + "-rc", Label: s, Display: s}, true
}

// LinuxKernel is the Linux kernel scheme.
var LinuxKernel = register(&Scheme{
	Name:  "linux-kernel",
	About: "Linux kernel: train = the stable branch (6.1), place = the stable release (6.1.149); upstream releases only",
	bound: linuxPreRelease,
	parse: func(s string) (Version, bool) {
		if !linuxRelease.MatchString(s) {
			return Version{}, false
		}
		n, ok := nums(s)
		if !ok {
			return Version{}, false
		}
		width := 2
		if n[0] < 3 {
			width = 3
		}
		if len(n) < width {
			return Version{}, false
		}
		line, build := n[:width], n[width:]
		if len(build) == 0 {
			build = []int{0}
		}
		return Version{Line: line, Build: build, Train: lineName(line), Label: s, Display: s}, true
	},
})

// Java SE. Java 8 and earlier write "1.8.0_491" (or "8u491"), Java 9 on "17.0.10" (with "+7" for the build); a feature release is a
// train (8, 17), its updates the places inside it. From Java 9 a release has up to five numbers (JEP 322: feature, interim, update,
// patch, and one a vendor numbers its own patch releases with): OpenJDK's out-of-band "17.0.21.0.3", Temurin's "17.0.21.1.0".
var (
	javaOld = regexp.MustCompile(`^1\.([1-8])\.0(?:_([0-9]{1,4}))?(?:-b([0-9]{1,3}))?$`)
	javaU   = regexp.MustCompile(`^([1-8])u([0-9]{1,4})(?:-?b([0-9]{1,3}))?$`)
	javaNew = regexp.MustCompile(`^([0-9]{1,3})((?:\.[0-9]{1,4}){0,4})(?:\+[0-9]{1,4})?$`)
)

// Java is the Java SE scheme.
var Java = register(&Scheme{
	Name:  "java",
	About: "Java SE: train = the feature release (8, 17), place = the update (1.8.0_491, 8u491, 17.0.10)",
	parse: javaParse,
	cpe:   javaCPE,
})

// javaParse reads a Java SE release as Oracle and the OpenJDK builds write it: "1.8.0_491" (with "-b10" for the build), "8u491",
// "17.0.10" (with "+7"), or "8" for the start of a train.
func javaParse(s string) (Version, bool) {
	mk := func(feature int, place []int) (Version, bool) {
		line := []int{feature}
		return Version{Line: line, Build: place, Train: strconv.Itoa(feature), Label: s, Display: s}, true
	}
	if len(s) == 1 && s[0] >= '1' && s[0] <= '8' { // "8": the line, as a range's lower bound
		line := []int{atoi(s)}
		return Version{Line: line, LineStart: true, Train: s, Label: s, Display: s}, true
	}
	withPatch := func(v Version, ok bool, b string) (Version, bool) { // the build after the update ("-b33"): a patch build
		if b != "" {
			v.Patch = atoi(b)
		}
		return v, ok
	}
	if m := javaOld.FindStringSubmatch(s); m != nil {
		v, ok := mk(atoi(m[1]), []int{0, atoi(m[2])})
		return withPatch(v, ok, m[3])
	}
	if m := javaU.FindStringSubmatch(s); m != nil {
		v, ok := mk(atoi(m[1]), []int{0, atoi(m[2])})
		return withPatch(v, ok, m[3])
	}
	if m := javaNew.FindStringSubmatch(s); m != nil && atoi(m[1]) >= 9 {
		place := []int{0, 0}
		if m[2] != "" {
			n, ok := nums(strings.TrimPrefix(m[2], "."))
			if !ok {
				return Version{}, false
			}
			place = n
		}
		return mk(atoi(m[1]), place)
	}
	return Version{}, false
}

// NVD names a Java SE 8-or-earlier release by the train in the CPE's version ("1.8.0", sometimes "1.8") and the update in its update
// field ("update45", "update_45"; "update471_b50" is Oracle's patch build 8u471b50; "-" is the train's first release, update 0), or by
// the whole release in the version ("1.8.0_202"); from Java 9 on the version is the release ("11.0.31"). Oracle's own notation is
// "1.8.0_<update>-b<build>" (java -version; ordered by update, https://www.oracle.com/java/technologies/javase/versioning-naming.html).
var (
	javaCPETrain  = regexp.MustCompile(`^1\.([1-8])(?:\.0)?$`)
	javaCPEUpdate = regexp.MustCompile(`^update_?([0-9]{1,4})(?:_b([0-9]{1,3}))?$`)
)

// javaCPE is the Java scheme's CPERelease: the train and update fields as one release, or the release the version alone names.
func javaCPE(version, update string) (Version, bool) {
	if m := javaCPETrain.FindStringSubmatch(version); m != nil {
		rel := "1." + m[1] + ".0"
		switch u := javaCPEUpdate.FindStringSubmatch(update); {
		case update == "-":
			rel += "_0" // the train's first release
		case u != nil:
			rel += "_" + u[1]
			if u[2] != "" {
				rel += "-b" + u[2]
			}
		default:
			return Version{}, false // "*": every update of the train; another word: not read
		}
		return javaParse(rel)
	}
	if update != "*" && update != "" && update != "-" {
		return Version{}, false // a release in the version and an update beside it: not a form NVD gives Java
	}
	if !strings.HasPrefix(version, "1.") && strings.Count(version, ".") < 2 {
		return Version{}, false // "8", "11.0": a train, not a release
	}
	return javaParse(version)
}

// Junos OS. A release is "<line>R<n>" with an optional service release "-S<m>" and respin ".<k>" ("21.4R3-S5.4", "15.1R7.9"), or a
// special release of a line "<line>X<n>-D<m>" ("15.1X49-D200"); Junos OS Evolved writes "-EVO" after it. Juniper's advisories and CVE
// records state the fixed release of each line ("21.4 lessThan 21.4R3-S7", "0 lessThan 21.2R3-S8"): a line (21.4) is a train, its
// releases the places inside it (R1 < R1-S1 < R2 < R3 < R3-S7, a respin after its release); the X releases of a line and Junos OS
// Evolved (and the F releases of 15.1) are lines of their own. A range's lower bound "21.4" is the start of that line.
var (
	junosRelease = regexp.MustCompile(`^([0-9]{1,2})\.([0-9]{1,2})(?:([RrFf])([0-9]{1,3})(?:\.([0-9]{1,3}))?(?:-[Ss]([0-9]{1,3})(?:\.([0-9]{1,3}))?)?|[Xx]([0-9]{1,3})-[Dd]([0-9]{1,4})(?:\.([0-9]{1,3}))?)(-(?i:evo))?$`)
	junosLine    = regexp.MustCompile(`^([0-9]{1,2})\.([0-9]{1,2})(?:[Xx]([0-9]{1,3}))?(-(?i:evo))?$`)
)

// Junos is the Junos OS scheme.
var Junos = register(&Scheme{
	Name:  "juniper-junos",
	About: "Juniper Junos OS: train = the release line (21.4; its X releases and Junos OS Evolved apart), place = R3-S5.4",
	words: junosWords,
	parse: junosParse,
})

// junosParse reads a Junos OS release or the start of a line. Its label is Juniper's own spelling, letters in capitals ("20.4R3-S10",
// "15.1X49-D200", "-EVO"), whoever wrote it in lower case (CISA's container, a device), so one release reads one way and makes one
// fix step on a device.
func junosParse(s string) (Version, bool) {
	s = strings.ToUpper(s) // only digits, dots, hyphens and the letters R, F, S, X, D, EVO read below
	if m := junosLine.FindStringSubmatch(s); m != nil {
		x := ""
		if m[3] != "" {
			x = "X" + m[3]
		}
		line, variant := []int{atoi(m[1]), atoi(m[2])}, junosVariant(x, m[4])
		return Version{Line: line, Variant: variant, LineStart: true, Train: trainOf(line, variant), Label: s, Display: s}, true
	}
	m := junosRelease.FindStringSubmatch(s)
	if m == nil {
		return Version{}, false
	}
	line := []int{atoi(m[1]), atoi(m[2])}
	var build []int
	variant := junosVariant("", m[11])
	if m[8] != "" { // X<n>-D<m>.<k>
		variant = junosVariant("X"+m[8], m[11])
		build = []int{atoi(m[9]), atoi(m[10])}
	} else { // R<n>[.<k>][-S<m>[.<k>]]: the respin of the release or of its service release; F releases are a line of their own
		if strings.EqualFold(m[3], "F") {
			variant = junosVariant("F", m[11])
		}
		respin := atoi(m[5])
		if m[6] != "" {
			respin = atoi(m[7])
		}
		build = []int{atoi(m[4]), atoi(m[6]), respin}
	}
	return Version{Line: line, Variant: variant, Build: build, Train: trainOf(line, variant), Label: s, Display: s}, true
}

// junosVariant names a Junos line apart from the plain one: an X release line ("X49"), Junos OS Evolved ("EVO"), or both.
func junosVariant(x, evo string) string {
	switch {
	case x != "" && evo != "":
		return x + " EVO"
	case evo != "":
		return "EVO"
	}
	return x
}
