package agentintake

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/go-faster/jx"
)

// Every node's config sets osquery's TLS logger (INV-33): a log line long enough for a package list of more than the inventory keeps,
// and few enough lines in one request that the longest request still fits the log body limit. Both are osquery flags the config's
// options set at run time, as integers.
func TestConfigSetsTheLoggerSoAFullPackageListFits(t *testing.T) {
	t.Parallel()
	var e jx.Encoder
	configResponse(map[string]int{}).Encode(&e)
	var got struct {
		Options map[string]any `json:"options"`
	}
	if err := json.Unmarshal(e.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Options) != 2 || got.Options["logger_tls_max_linesize"] != float64(2064384) || got.Options["logger_tls_max_lines"] != float64(2) {
		t.Fatalf("options %v", got.Options)
	}

	// The longest request osquery can send: logLinesPerPost lines of maxLogLine bytes in its envelope (tls_logger.cpp send: node_key,
	// log_type, and the lines as one data array).
	envelope := len(`{"node_key":"`+strings.Repeat("k", 43)+`","log_type":"result","data":[]}`) + logLinesPerPost - 1
	if longest := logLinesPerPost*maxLogLine + envelope; longest > maxLogBody || maxLogBody-longest < 32<<10 {
		t.Fatalf("the longest request is %d bytes for a body limit of %d", longest, maxLogBody)
	}

	// A package list longer than the inventory keeps, as osquery writes the snapshot: 10,000 rpm packages of 200 bytes each (Rocky
	// Linux 9's repositories average 162 bytes a package with the source rpm, 95% of them 184 or less) is one line under maxLogLine.
	// The box reads it and keeps maxRows packages.
	const packages = 10000
	rows := make([]string, packages)
	for i := range rows {
		r := fmt.Sprintf(`{"arch":"x86_64","epoch":"","name":"acme-package-%05d","release":"43.el9_9","source":"acme-source-%05d","vendor":"Rocky Enterprise Software Foundation","version":"4.16.1.3"}`, i, i)
		rows[i] = r + strings.Repeat(" ", 199-len(r)) // 200 bytes with its comma
	}
	line := `{"name":"rpm_packages","hostIdentifier":"rocky-web","calendarTime":"Mon Dec 14 08:00:00 2026 UTC","unixTime":1797235200,"epoch":0,` +
		`"counter":0,"numerics":false,"decorations":{"host_uuid":"4c4c4544-0042-3510-8058-b4c04f4a3732","username":"root"},` +
		`"snapshot":[` + strings.Join(rows, ",") + `],"action":"snapshot"}`
	if len(line) > maxLogLine {
		t.Fatalf("a snapshot of %d packages is %d bytes, over the line size %d", packages, len(line), maxLogLine)
	}
	in := parse(t, `{"node_key":"`+strings.Repeat("k", 43)+`","log_type":"result","data":[`+line+`]}`)
	if n := len(in.snaps["rpm_packages"]); n != maxRows || !in.truncated["rpm_packages"] {
		t.Fatalf("%d rows kept of %d (truncated %v), want %d", n, packages, in.truncated, maxRows)
	}
}
