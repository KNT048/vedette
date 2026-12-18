package ops

// STUBS of builder A's appliers (netnm.go, netudev.go, netcompanion.go, netscan.go): the lead deletes this file at merge. Names and
// signatures are A's (commit 18616f0a); the bodies only keep this tree compiling.

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
)

var (
	errStub             = errors.New("ops: applier not built in this tree")
	errNoHWAddress      = errors.New("ops: no hardware address")
	errNMForeignProfile = errors.New("ops: foreign profile")
	errRuleIneffective  = errors.New("ops: the udev rule did not take effect on the card")
)

const (
	udevDir     = "etc/udev/rules.d"
	udevName    = "60-vedette-span.rules"
	maxUdevFile = 8 << 10
)

type nmDevice struct{ Name, Type, State, Connection string }
type nmState struct{ Devices []nmDevice }

func (s nmState) managed(string) bool       { return false }
func (s nmState) onSpanProfile(string) bool { return false }

type nmTick int

const (
	nmTickNothing nmTick = iota
	nmTickReapply
	nmTickUp
	nmTickCompanion
)

type nmOwnership int

const (
	nmProfileAbsent nmOwnership = iota
	nmProfileOurs
	nmProfileForeign
)

type ifupListing struct {
	Listed      bool
	Unscannable bool
	Reason      string
}

func (o *Ops) readNM(context.Context) (nmState, error)             { return nmState{}, errStub }
func (o *Ops) applyNM(context.Context, string, string) error       { return errStub }
func (o *Ops) upNM(context.Context, string) error                  { return errStub }
func (o *Ops) removeNM(context.Context, string) error              { return errStub }
func (o *Ops) ownsNMProfile(context.Context, string) (bool, error) { return false, errStub }
func (o *Ops) nmOwnership(context.Context, string) (nmOwnership, error) {
	return nmProfileAbsent, errStub
}
func (o *Ops) tickNM(context.Context, nmState, string, string) (nmTick, error) {
	return nmTickNothing, errStub
}
func (o *Ops) applyUdev(context.Context, []string) error    { return errStub }
func (o *Ops) removeUdev(context.Context) error             { return errStub }
func (o *Ops) checkUdevEffect(string) error                 { return errRuleIneffective }
func renderUdevRules([]string) []byte                       { return nil }
func (o *Ops) applyCompanion(context.Context, string) error { return errStub }
func (o *Ops) removeCompanion(context.Context) error        { return errStub }
func (o *Ops) scanIfupdown(string) (ifupListing, error)     { return ifupListing{}, nil }

func (o *Ops) processRuns(comm string) bool {
	entries, err := os.ReadDir(o.path("proc"))
	if err != nil {
		return false
	}
	for i, e := range entries {
		if i >= maxProcScan {
			break
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		if b, err := os.ReadFile(o.path("proc/" + e.Name() + "/comm")); err == nil && strings.TrimSpace(string(b)) == comm {
			return true
		}
	}
	return false
}

func (o *Ops) networkdRuns() bool { return o.processRuns("systemd-network") }
