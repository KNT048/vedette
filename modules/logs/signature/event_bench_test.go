package signature

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// benchKinds are the kinds of line the gate is measured on; a kind that is not in the folder is left out.
var benchKinds = []string{"fortigate", "paloalto", "sophos", "sonicwall", "pfsense", "mikrotik", "cisco-asa", "windows", "linux-rsyslog", "syslog-generic", "apache", "span"}

// benchLines reads at most 2,000 distinct lines of each kind from the files dir/*/lines.tsv (columns: number, time, source, kind,
// sender, raw line), split into the lines that are traffic (a connection or a flow) and the rest.
func benchLines(b *testing.B) map[string][]string {
	b.Helper()
	files, _ := filepath.Glob(filepath.Join(os.Getenv("VEDETTE_BENCH_LINES"), "*", "lines.tsv"))
	if os.Getenv("VEDETTE_BENCH_LINES") == "" || len(files) == 0 {
		b.Skip("VEDETTE_BENCH_LINES names no folder with */lines.tsv")
	}
	out, seen := map[string][]string{}, map[string]bool{}
	for _, name := range files {
		f, err := os.Open(name)
		if err != nil {
			b.Fatal(err)
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<16), 1<<20)
		for sc.Scan() {
			c := strings.SplitN(sc.Text(), "\t", 6)
			if len(c) != 6 || seen[c[5]] {
				continue
			}
			kind := c[3]
			if t := c[5]; strings.Contains(t, `type="traffic"`) || strings.Contains(t, ",TRAFFIC,") || strings.Contains(t, `log_type="Firewall"`) || strings.Contains(t, `msg="Connection `) {
				kind += "/traffic"
			}
			if len(out[kind]) >= 2000 {
				continue
			}
			seen[c[5]] = true
			out[kind] = append(out[kind], c[5])
		}
		_ = f.Close()
	}
	return out
}

// BenchmarkOf measures Set.Of over distinct lines of each kind, without event files (signature) and with the shipped ones (events),
// back to back so that the two can be compared on a busy machine.
func BenchmarkOf(b *testing.B) {
	lines := benchLines(b)
	sets := []struct {
		name string
		set  *Set
	}{{"signature", shipped(b)}, {"events", shippedEvents(b)}}
	for _, k := range benchKinds {
		for _, key := range []string{k, k + "/traffic"} {
			l := lines[key]
			if len(l) == 0 {
				continue
			}
			for _, s := range sets {
				b.Run(key+"/"+s.name, func(b *testing.B) {
					for i := 0; b.Loop(); i++ {
						s.set.Of(k, l[i%len(l)])
					}
				})
			}
		}
	}
}
