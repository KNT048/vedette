package ops

import (
	"bufio"
	"bytes"
	"os"
	"strconv"
)

// Core's memory cap follows the RAM of the host. The unit template has two sizes (unitFill.BigCore):
//
//	small: --memory=2g, GOMEMLIMIT=1800MiB   (the minimum supported machine has 4 GB)
//	big:   --memory=4g, GOMEMLIMIT=3600MiB   (a host with at least bigCoreMinKiB of RAM)
//
// GOMEMLIMIT is about 10% below the container limit, so the Go GC reacts before the cgroup kills core.
// A machine sold as 8 GB reports 7 to 7.8 GiB in MemTotal (firmware, an integrated GPU and the kernel take the rest; one N100 box
// reports 7.0 GiB), one sold as 6 GB about 5.6 GiB, so the threshold is 6.5 GiB.
// The host reads /proc/meminfo once when it starts; a unit written for the other size stays ours and is rewritten
// to this host's size by the next start (migrateUnits) or the next command that writes the unit.
const bigCoreMinKiB = 13 << 19 // 6.5 GiB, in the kiB unit of /proc/meminfo

// bigCoreFor says whether the /proc/meminfo text shows enough RAM for the larger cap. Unreadable text means no.
func bigCoreFor(meminfo []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(meminfo))
	for sc.Scan() {
		f := bytes.Fields(sc.Bytes())
		if len(f) >= 3 && string(f[0]) == "MemTotal:" && string(f[2]) == "kB" {
			kib, err := strconv.ParseInt(string(f[1]), 10, 64)
			return err == nil && kib >= bigCoreMinKiB
		}
	}
	return false
}

// bigCoreHost reads the meminfo file at path (a plain file read, no process).
func bigCoreHost(path string) bool {
	b, err := os.ReadFile(path) //nolint:gosec // a fixed system file under the host's root
	return err == nil && bigCoreFor(b)
}
