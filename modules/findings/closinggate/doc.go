// Package closinggate holds the census of closers of package findings (CONTRACT M-3b): a test that reads the module's source and
// the source of every package that imports it, and fails when anything but the closing gate (gate.go) decides "not affected" or
// closes a finding on data. It is a package of its own so that every pull request can run it (scripts/ci guardPackages) without
// running the whole findings test suite.
package closinggate
