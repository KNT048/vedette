package linkclass

import "sync/atomic"

// Hooks for the external tests: they count the sysfs reads and fail one file, which the public surface has no reason to allow.

// CountReads makes the classifier count its sysfs reads in n.
func CountReads(c *Classifier, n *atomic.Int64) {
	c.cfg.fs = func(root string) (sysFS, error) {
		s, err := openRootFS(root)
		return countFS{s, n}, err
	}
}

// FailTypeOf makes reading the type file of the named link fail with *err while fail is set.
func FailTypeOf(c *Classifier, link string, fail *atomic.Bool, err *error) {
	c.cfg.fs = func(root string) (sysFS, error) {
		s, e := openRootFS(root)
		return failFS{s, link, fail, err}, e
	}
}

type countFS struct {
	sysFS
	n *atomic.Int64
}

func (c countFS) names(r string, m int) ([]string, error) { c.n.Add(1); return c.sysFS.names(r, m) }
func (c countFS) readSmall(r string, m int) (string, error) {
	c.n.Add(1)
	return c.sysFS.readSmall(r, m)
}
func (c countFS) readlink(r string) (string, error) { c.n.Add(1); return c.sysFS.readlink(r) }

type failFS struct {
	sysFS
	link string
	fail *atomic.Bool
	err  *error
}

func (f failFS) readSmall(r string, m int) (string, error) {
	if f.fail.Load() && r == "class/net/"+f.link+"/type" {
		return "", *f.err
	}
	return f.sysFS.readSmall(r, m)
}

// Limits the tests probe.
const (
	MaxLower = maxLower
	MaxBrif  = maxBrif
	MaxDepth = maxDepth
)
