package ai

import (
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/content/devicetypes"
)

// The task names every type of the inventory but the unknown one and the ones that are no device on the network, so a type added there
// is offered here.
func TestDeviceTask_NamesEveryType(t *testing.T) {
	_, list, ok := strings.Cut(string(deviceTask), "Types:\n")
	if !ok {
		t.Fatal("the task lists no types")
	}
	got := strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' || r == '.' })
	want := slices.DeleteFunc(slices.Clone(devicetypes.IDs()), func(x string) bool {
		return x == devicetypes.Unknown || devicetypes.ActsAs(x) == "web"
	})
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("types of the task:\n%v\nwant\n%v", got, want)
	}
}

func TestDeviceReading_TypeGoesWhenItsWarningCannotBeRead(t *testing.T) {
	for _, c := range []struct {
		r    DeviceReading
		want string
		warn []string
	}{
		{DeviceReading{Type: "firewall", CouldBe: []string{"ap"}}, "firewall", []string{"ap"}},
		{DeviceReading{Type: "firewall", CouldBe: []string{"wifi thing", "pc"}}, "", []string{"pc", "iot"}},
		{DeviceReading{Type: "toaster"}, "", []string{"iot"}},
		{DeviceReading{Type: "unknown"}, "", nil},
		{DeviceReading{CouldBe: []string{"camera"}}, "", []string{"camera"}},
		{DeviceReading{Type: "server", CannotTell: true}, "", nil},
	} {
		r := c.r
		if r.checkType(); r.Type != c.want || !slices.Equal(r.CouldBe, c.warn) {
			t.Errorf("%+v: type %q, could be %v, want %q and %v", c.r, r.Type, r.CouldBe, c.want, c.warn)
		}
	}
}
