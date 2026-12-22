package core_test

import (
	"slices"
	"testing"
)

func TestSkipPromptsAndBringThemBack(t *testing.T) {
	t.Parallel()
	e := newNetEnv(t, netOpts{})
	keys := func() []string {
		r := e.viewer.get("/core/skips")
		wantOK(t, r, 200)
		var out []string
		for _, v := range r.JSON["keys"].([]any) {
			out = append(out, v.(string))
		}
		return out
	}
	if got := keys(); len(got) != 0 {
		t.Fatalf("keys on a new box = %v", got)
	}
	skip := func(key string, on bool) reply {
		return e.admin.post("/core/skips", map[string]any{"key": key, "skip": on})
	}
	wantStatus(t, e.viewer.post("/core/skips", map[string]any{"key": "alert_channel", "skip": true}), 403, "forbidden")
	wantStatus(t, skip("audit_chain_broken", true), 400, "invalid_key")
	wantOK(t, skip("alert_channel", true), 200)
	wantOK(t, skip("os_upgrade:Ubuntu 26.04 LTS", true), 200)
	wantOK(t, skip("alert_channel", true), 200) // again: no change
	if got := keys(); !slices.Equal(got, []string{"alert_channel", "os_upgrade:Ubuntu 26.04 LTS"}) {
		t.Fatalf("keys = %v", got)
	}
	wantOK(t, skip("alert_channel", false), 200)
	if got := keys(); !slices.Equal(got, []string{"os_upgrade:Ubuntu 26.04 LTS"}) {
		t.Fatalf("keys after undo = %v", got)
	}
}
