package main

import (
	"net/netip"
	"testing"

	agentintake "github.com/knt048/vedette/modules/agent-intake"

	"github.com/knt048/vedette/core/observe"
)

// The distribution's Java and a vendor repository's on one Ubuntu machine, as dpkg lists them (openjdk-17-jre-headless from the
// openjdk-17 source, temurin-17-jre from Adoptium's repository), through the agent's real mapper and the real product catalogue.
var javaDebs = []agentintake.DebPackage{
	{Name: "openjdk-17-jre-headless", Version: "17.0.21.1+2-1~24.04.1", Source: "openjdk-17", Maintainer: "openjdk-17@packages.debian.org", Distro: "ubuntu"},
	{Name: "temurin-17-jre", Version: "17.0.21.1.0+2-0", Maintainer: "temurin-dev@eclipse.org", Distro: "ubuntu"},
}

// The box's own list reads the apt archive each version comes from, osquery's deb_packages does not.
func withArchives(debs []agentintake.DebPackage) []agentintake.DebPackage {
	out := append([]agentintake.DebPackage(nil), debs...)
	out[0].Archive = "Ubuntu"
	out[1].Archive, out[1].Repo = "Adoptium", "packages.adoptium.net"
	return out
}

// osquery does not say who built a deb: the two Java builds are still two lines, each with its own finding.
func TestWiringTwoJavaPackagesOfNoStatedBuilderAreTwoLines(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	s.kev("CVE-2026-3101", "oracle", "java se")
	hint := observe.AssetHint{IP: netip.MustParseAddr("100.66.254.30"), Agent: "osquery:node-30"}
	items, _ := agentintake.MapDebPackages(javaDebs)
	if err := s.d.Inventory.ReplaceSoftware(ctx, hint, observe.Osquery, nil, items); err != nil {
		t.Fatal(err)
	}
	if n := s.count(`SELECT count(*) FROM inv_software WHERE product_key = 'oracle|java se' AND state = 'present'`); n != 2 {
		t.Fatalf("%d Java lines, want one per package", n)
	}
	if n := s.count(`SELECT count(DISTINCT software_id) FROM fnd_finding WHERE cve = 'CVE-2026-3101' AND state = 'open'`); n != 2 {
		t.Errorf("the CVE is open on %d lines, want each build's own", n)
	}
}

// osquery on the box itself, beside the box's own list: one package is one line whichever list comes first, even while the two read
// different releases (the box updated it, osquery has not reported since), so no CVE is counted twice.
func TestWiringTheBoxListAndOsqueryOnTheBoxAreOneLinePerPackage(t *testing.T) {
	t.Parallel()
	for _, order := range []string{"box first", "osquery first"} {
		t.Run(order, func(t *testing.T) {
			t.Parallel()
			s := newStack(t)
			ctx := t.Context()
			s.kev("CVE-2026-3102", "oracle", "java se")
			hint := observe.AssetHint{IP: netip.MustParseAddr("100.66.254.31"), Agent: "osquery:node-31"}
			box, _ := agentintake.MapDebPackages(withArchives(javaDebs))
			osq, _ := agentintake.MapDebPackages(javaDebs)
			lists := []struct {
				src   observe.Source
				items []observe.Software
			}{{observe.Box, box}, {observe.Osquery, osq}}
			if order == "osquery first" {
				lists[0], lists[1] = lists[1], lists[0]
			}
			for _, l := range lists {
				if err := s.d.Inventory.ReplaceSoftware(ctx, hint, l.src, nil, l.items); err != nil {
					t.Fatal(err)
				}
			}
			check := func(when string) {
				t.Helper()
				if n := s.count(`SELECT count(*) FROM inv_software WHERE product_key = 'oracle|java se' AND state = 'present'`); n != 2 {
					t.Errorf("%s: %d Java lines, want one per package", when, n)
				}
				if n := s.count(`SELECT count(*) FROM inv_software s WHERE product_key = 'oracle|java se' AND
					(SELECT count(*) FROM inv_software_reading r WHERE r.software_id = s.id) <> 2`); n != 0 {
					t.Errorf("%s: %d Java lines without both lists' reading", when, n)
				}
				if n := s.count(`SELECT count(*) FROM fnd_finding WHERE cve = 'CVE-2026-3102' AND state = 'open'`); n != 2 {
					t.Errorf("%s: %d open findings of the CVE, want one per package", when, n)
				}
			}
			check("after both lists")

			if err := s.d.Inventory.ReidentifyLines(ctx); err != nil { // the start pass splits nothing
				t.Fatal(err)
			}
			check("after the start")

			updated := withArchives(javaDebs)
			updated[0].Version = "17.0.22+7-1~24.04.1"
			box, _ = agentintake.MapDebPackages(updated)
			if err := s.d.Inventory.ReplaceSoftware(ctx, hint, observe.Box, nil, box); err != nil {
				t.Fatal(err)
			}
			if err := s.d.Inventory.ReidentifyLines(ctx); err != nil {
				t.Fatal(err)
			}
			check("after the box read an update osquery has not")
		})
	}
}
