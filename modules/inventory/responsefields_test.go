package inventory

import (
	"reflect"
	"strings"
	"testing"

	"github.com/knt048/vedette/internal/apischema"
)

// declaredNeverSent are the properties an answer below declares and its Go type has no field for on purpose, "METHOD path: property
// path" with the reason. Empty today: every declared property is one the server can send.
var declaredNeverSent = map[string]string{}

// Every property the web contract declares for an answer of the inventory (contract.ts, through api/openapi.json) is one the
// handler's Go answer can carry. The handlers convert their own structs into the generated types through JSON, and an optional
// property the struct lacks is dropped without a word; the web tests read mocks that fill every property, so nothing failed when the
// Devices list never sent the identity its rows show (applied). Each answer is named by the function the handler converts, so the
// check follows the handler when that function's result changes. Add an answer here when a handler of the module answers with its
// own struct.
func TestAnswersCarryEveryDeclaredProperty(t *testing.T) {
	t.Parallel()
	for _, a := range []struct {
		method, path string
		goType       reflect.Type
	}{
		{"get", "/inventory/devices", reflect.TypeOf(listPage(DeviceList{}, nil))},       // InventoryGetInventoryDevices
		{"get", "/inventory/devices/{id}", reflect.TypeOf((*Service).DetailPage).Out(0)}, // InventoryGetInventoryDevicesID
		{"get", "/inventory/catalog", reflect.TypeOf((*Service).SearchCatalog).Out(0)},
		{"get", "/inventory/devices/{id}/sources", reflect.TypeOf((*Service).DeviceSources).Out(0)},
		{"get", "/inventory/possible-same", reflect.TypeOf((*Service).PossibleSamePairs).Out(0)},
		{"get", "/inventory/devices/{id}/merge-preview", reflect.TypeOf((*Service).MergePreview).Out(0)},
		{"get", "/inventory/settings", reflect.TypeOf((*Service).Settings).Out(0)},
		{"put", "/inventory/settings", reflect.TypeOf((*Service).SaveSettings).Out(0)},
		{"post", "/inventory/import", reflect.TypeOf((*Service).Import).Out(0)},
		{"patch", "/inventory/devices/{id}", reflect.TypeFor[okOutcome]()},
		{"post", "/inventory/devices/{id}/ignore", reflect.TypeFor[okOutcome]()},
		{"post", "/inventory/devices/{id}/differs/{field}/use", reflect.TypeFor[okOutcome]()},
		{"post", "/inventory/devices/{id}/suggestions/{kind}/dismiss", reflect.TypeFor[okOutcome]()},
		{"post", "/inventory/devices/{id}/identity/{field}/not-this", reflect.TypeFor[okOutcome]()},
		{"post", "/inventory/devices/{id}/identity/{field}/not-this/undo", reflect.TypeFor[okOutcome]()},
		{"post", "/inventory/devices/{id}/merge", reflect.TypeFor[idOutcome]()},
		{"post", "/inventory/devices/{id}/split", reflect.TypeFor[idOutcome]()},
	} {
		schema, err := apischema.Response(a.method, a.path, "200")
		if err != nil {
			t.Fatal(err)
		}
		op := strings.ToUpper(a.method) + " " + a.path
		for _, p := range apischema.Missing(schema, a.goType) {
			if _, ok := declaredNeverSent[op+": "+p]; ok {
				continue
			}
			t.Errorf("%s: the contract declares %s and %s has no field for it: the server never sends it", op, p, a.goType)
		}
	}
	for k, why := range declaredNeverSent {
		if why == "" {
			t.Errorf("declaredNeverSent %s has no reason", k)
		}
	}
}
