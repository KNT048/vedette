package versionscheme

import "testing"

func TestNamedStage(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, version, want string }{
		{"Quillstack Runtime - 11.0.0 Preview 7 (arm64)", "11.0.0.36331", "11.0.0-preview.7"},
		{"Quillstack Runtime 11.0.0 Preview 7 Build preview.7.26381.103 - Server Hosting", "11.0.0.26381", "11.0.0-preview.7"},
		{"Quillstack Runtime 11.0.0 Release Candidate 1", "11.0.0.36400", "11.0.0-rc.1"},
		{"Quillstack Studio 5.2 Beta", "5.2.0", "5.2-beta"},
		{"Quillstack Studio v4.0 RC2", "4.0.1200", "4.0-rc.2"},
		{"Quillstack Notes 1.7.0-beta", "1.7.0-beta", ""},             // the version says it itself
		{"Quillstack Runtime - 11.0.0 (arm64)", "11.0.0.36629", ""},   // the release
		{"Quillstack Runtime - 11.0.0 Preview 7", "11.0.1.36719", ""}, // a name an update left behind
		{"Quillstack Management Studio 22 Preview", "22.13.2", ""},    // the line's channel, no release
		{"Quillstack SDK 11.0.100-preview.7.26381.103", "11.1.26.38203", ""},
		{"Quillstack 5.2 Betatest", "5.2.0", ""},
	} {
		if got := NamedStage(c.name, c.version); got != c.want {
			t.Errorf("NamedStage(%q, %q) = %q, want %q", c.name, c.version, got, c.want)
		}
	}
}

func TestNamed(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, version, want string }{
		// another writing of the release the name states
		{"Quillstack Studio 2024.3.1", "243.21565.193", "2024.3.1"},
		{"Quillstack Orion Services 2019.4", "119.4.20161.5220", "2019.4"},
		{"Quillstack Tracker 2022.2", "22.2.60273", "2022.2.60273"},
		{"Quillstack Compute 2026.3.1", "26.3.1.0", "2026.3.1.0"},
		{"Quillstack VPN 2.6.14-I001 amd64", "2.6.1401", "2.6.14"},
		{"Quillstack SVN 1.15.0.29830 (64 bit)", "1.15.29830", "1.15.0.29830"},
		{"QuillOffice 4.1.10", "4.110.9807", "4.1.10"},
		{"Quillstack Scanner 2.5.1", "2.5.4594.1", "2.5.1"},
		{"Quillstack Script 3.13.7 Core Interpreter (64-bit)", "3.13.7150.0", "3.13.7"},
		{"Quillstack GIS 3.10.0 (MSVC 2022 Win64)", "1.0.0.0", "3.10.0"},
		{"Quillstack Notes 6.8", "", "6.8"},
		{"Quillstack Reader XI (11.0.10)", "", "11.0.10"},
		{"Quillstack Notes v6.8.1", " ", "6.8.1"},
		// the reported version is the release
		{"Quillstack Term 5.5.2 x64", "5.6.2", "5.6.2"},                                 // a name an update left behind
		{"Quillstack Stream 1.0 (MSVC x86_64)", "1.26.10", "1.26.10"},                   // the name's number is a line, not the release
		{"Quillstack Studio 2.0 version 2.24.1", "2.24.1", "2.24.1"},                    // two releases in the name
		{"Quillstack Master (CUDA 11.8)", "2.11.1", "2.11.1"},                           // another program's release
		{"Quillstack Filter Pack 2.0", "14.0.4763.1000", "14.0.4763.1000"},              // the numbers say nothing of each other
		{"Quillstack Server 2019", "15.0.2000.5", "15.0.2000.5"},                        // a year is no release
		{"Quillstack Desktop 7.00.50817.0", "7.1.51215.0", "7.1.51215.0"},               // a later release
		{"Quillstack Runtime - 8.0.19 (x64)", "8.0.19.25372", "8.0.19.25372"},           // the same release, and more of it
		{"Quillstack Tools - 4.0.5390 (x86)", "4.0.5413", "4.0.5413"},                   // a build later
		{"Quillstack Reader", "", ""},                                                   // nothing in the name
		{"Quillstack Reader 3.1", "unknown", "unknown"},                                 // a word is no version, and not empty
		{"Quillstack Connect 1.0.0.0", "1.0.0.0", "1.0.0.0"},                            // a placeholder in both
		{"Quillstack JDK 1.8.0_332-1", "1.8.3321.9", "1.8.3321.9"},                      // an underscore's number is part of the release
		{"Quillstack IDE 1.9.0", "1.0.0", "1.0.0"},                                      // three parts may be a release
		{"Quillstack Reader 2.3.4", "2.99999999999999999999", "2.99999999999999999999"}, // a number too large is not read
	} {
		if got := Named(c.name, c.version); got != c.want {
			t.Errorf("Named(%q, %q) = %q, want %q", c.name, c.version, got, c.want)
		}
	}
}
