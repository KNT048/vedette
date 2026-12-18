// Command routemodulesgen writes api/route-modules.json from core/server.ModuleOf over the generated
// route table. Run by `make generate` after the route table is regenerated.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/knt048/vedette/core/server"
)

func main() {
	out := flag.String("out", "api/route-modules.json", "file to write")
	flag.Parse()
	if err := os.WriteFile(*out, server.RouteModulesJSON(), 0o644); err != nil { //nolint:gosec // a committed, world-readable fixture
		fmt.Fprintln(os.Stderr, "routemodulesgen:", err)
		os.Exit(1)
	}
}
