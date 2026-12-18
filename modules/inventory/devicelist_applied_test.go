package inventory

import (
	"encoding/json"
	"testing"

	"github.com/go-faster/jx"

	"github.com/knt048/vedette/core/api/oas"
)

// encoded is the JSON the server writes for a generated answer, read back as a plain tree.
func encoded(t *testing.T, res interface{ Encode(*jx.Encoder) }) map[string]any {
	t.Helper()
	var e jx.Encoder
	res.Encode(&e)
	var out map[string]any
	if err := json.Unmarshal(e.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// appliedVendorOf is applied.vendor.value of one encoded device object, "" when absent.
func appliedVendorOf(obj map[string]any) string {
	applied, _ := obj["applied"].(map[string]any)
	vendor, _ := applied["vendor"].(map[string]any)
	v, _ := vendor["value"].(string)
	return v
}

// The Devices list and the device page answer with what they show from an applying source (INV-67): a maker Recog read from the
// device's own SNMP description reaches the wire on both, not only the device page. The list once built its rows without the field,
// and the conversion to the generated type dropped it without a word: the list named the device by its host name while its page
// named the maker.
func TestDevicesListSendsTheAppliedIdentity(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	e.device("a1", "", "", "")
	e.snmp("a1", aristaText)
	h := NewHandlers(e.svc)
	list, err := h.InventoryGetInventoryDevices(t.Context(), oas.InventoryGetInventoryDevicesParams{})
	if err != nil {
		t.Fatal(err)
	}
	items, _ := encoded(t, list)["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("listed %d devices, want 1", len(items))
	}
	if got := appliedVendorOf(items[0].(map[string]any)); got != "Arista" {
		t.Errorf("GET /inventory/devices: applied.vendor = %q, want Arista", got)
	}
	detail, err := h.InventoryGetInventoryDevicesID(t.Context(), oas.InventoryGetInventoryDevicesIDParams{ID: "a1"})
	if err != nil {
		t.Fatal(err)
	}
	if got := appliedVendorOf(encoded(t, detail)); got != "Arista" {
		t.Errorf("GET /inventory/devices/{id}: applied.vendor = %q, want Arista", got)
	}
}
