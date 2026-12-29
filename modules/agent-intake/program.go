package agentintake

import "github.com/knt048/vedette/core/productid"

// programNames are the maker, product, release and exploited-list keys a Windows program row is read as: the catalogue product p its
// name is (ok), else its publisher (its own name when it states none) and its name.
func programNames(p productid.Product, ok bool, name, publisher, version string) (vendor, product, release string, kev []string) {
	switch {
	case ok:
		release = p.OwnVersion(version) // without a vendor's word before the release ("ad 9.7.6": 9.7.6)
		if p.Version != "" || p.VersionNotOwn {
			release = p.Version // the release the name states ("Eclipse Temurin JDK with Hotspot 21.0.7+6": 21.0.7, not 21.0.7.6)
		}
		return p.Vendor, p.Product, release, p.KEV
	case publisher != "":
		return publisher, name, version, nil
	}
	return name, name, version, nil
}

// ProgramNames is programNames of a program of this name and publisher, for a reader outside a box (the feed run, which asks whether
// the box's own names already reach a program of a public package index).
func ProgramNames(name, publisher, version string) (vendor, product, release string, kev []string) {
	p, ok := productid.Resolve(productid.Windows, name, publisher, "")
	return programNames(p, ok, name, publisher, version)
}
