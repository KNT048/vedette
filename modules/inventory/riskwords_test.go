package inventory

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The badge words of the CSV are the ones the device list shows: the page's locale (common deviceStatus) is the reference.
func TestRiskWordsMatchTheWeb(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../web/src/locales/en/common.json")
	if err != nil {
		t.Fatal(err)
	}
	var loc struct {
		DeviceStatus map[string]json.RawMessage `json:"deviceStatus"` // the badge words, and the detail words in a nested object
	}
	if err := json.Unmarshal(raw, &loc); err != nil {
		t.Fatal(err)
	}
	for _, code := range RiskLevels {
		if code == RiskNone {
			continue
		}
		for _, n := range []struct {
			count int
			form  string
		}{{1, "one"}, {3, "other"}} {
			var want string
			raw, ok := loc.DeviceStatus[code+"_"+n.form]
			if !ok || json.Unmarshal(raw, &want) != nil {
				t.Fatalf("the page has no deviceStatus.%s_%s text", code, n.form)
			}
			want = strings.ReplaceAll(want, "{{count}}", map[int]string{1: "1", 3: "3"}[n.count])
			if got := riskWords(&Risk{Code: code, Count: n.count}); got != want {
				t.Errorf("%s ×%d: %q, the page says %q", code, n.count, got, want)
			}
		}
	}
	if got := riskWords(nil); got != "" {
		t.Errorf("no badge: %q", got)
	}
}
