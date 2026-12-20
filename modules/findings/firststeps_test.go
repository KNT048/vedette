package findings

import (
	"slices"
	"testing"
)

// FirstSteps is Home's "Fix first" for another reader (the report's "Do these first"): with no device left out it names the steps
// Home names, in Home's order; a device left out drops its steps and the next ones move up, in the same order; n bounds the list.
func TestFirstSteps_HomesFixFirstForTheDevicesKept(t *testing.T) {
	e, _ := publicEnv(t)
	o := overviewJSON(t, e)
	key := func(it FirstItem) string { return it.Device.ID + " " + it.Block.Fix.Key + " " + it.Block.Cause }
	keys := func(its []FirstItem) []string {
		out := make([]string, 0, len(its))
		for _, it := range its {
			out = append(out, key(it))
		}
		return out
	}
	home := keys(o.First)
	if len(home) < 2 {
		t.Fatalf("Home's Fix first %v: the fixture needs two steps", home)
	}
	ctx := e.svc.WithPublic(t.Context())
	all, err := e.svc.FirstSteps(ctx, FirstTop, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := keys(all); !slices.Equal(got, home) {
		t.Errorf("FirstSteps %v, Home %v", got, home)
	}

	left := o.First[0].Device.ID
	kept, err := e.svc.FirstSteps(ctx, FirstTop, func(asset string) bool { return asset != left })
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range kept {
		if it.Device.ID == left {
			t.Errorf("a step of the device left out: %s", key(it))
		}
	}
	var want []string
	for _, it := range o.First {
		if it.Device.ID != left {
			want = append(want, key(it))
		}
	}
	if got := keys(kept); len(got) < len(want) || !slices.Equal(got[:len(want)], want) {
		t.Errorf("without %s: %v, want Home's order %v first", left, got, want)
	}

	one, err := e.svc.FirstSteps(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := keys(one); !slices.Equal(got, home[:1]) {
		t.Errorf("n=1: %v, want %v", got, home[:1])
	}
}
