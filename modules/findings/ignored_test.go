package findings

import "testing"

// Ignoring a device changes none of its findings; Home's open count and the By device list leave them out.
func TestIgnoredDevice_LeftOutOfHomeAndByDevice(t *testing.T) {
	t.Parallel()
	e := newHTTPEnv(t)
	id := e.seed()
	count := func() (int, int) {
		t.Helper()
		_, b := e.call("GET", "/findings/overview", "viewer", "")
		open, _ := b["open"].(map[string]any)
		cards, err := e.svc.ByDevice(t.Context(), ListFilter{}, Page{Limit: PageMax})
		if err != nil {
			t.Fatal(err)
		}
		total, _ := open["findings"].(float64)
		return int(total), len(cards.Items)
	}
	if o, d := count(); o != 1 || d != 1 {
		t.Fatalf("watched: open %d, by device %d", o, d)
	}
	e.inv.mu.Lock()
	e.inv.ignored = map[string]bool{"a-1": true}
	e.inv.mu.Unlock()
	e.svc.gen.Add(1) // a new answer, not the kept one (computed here: the background's is TestOverview_*)
	if _, err := e.fh.refreshOverview(t.Context(), HomeSources{}); err != nil {
		t.Fatal(err)
	}
	if o, d := count(); o != 0 || d != 0 {
		t.Fatalf("ignored: open %d, by device %d", o, d)
	}
	if f, err := e.svc.Finding(t.Context(), id); err != nil || f.State != StateOpen {
		t.Fatalf("the finding changed: %+v %v", f, err)
	}
	// the readers that talk about findings (assistant, MCP, response) read Views: the device is left out; its own page still reads it
	if vs, err := e.svc.Views(t.Context(), ViewFilter{}); err != nil || len(vs) != 0 {
		t.Fatalf("Views of an ignored device: %d, %v", len(vs), err)
	}
	if v, err := e.svc.View(t.Context(), id); err != nil || !v.Device.Ignored {
		t.Fatalf("View of an ignored device's finding: %+v, %v", v.Device, err)
	}
}
