package server_test

import (
	"os"
	"testing"

	"github.com/knt048/vedette/core/server"
)

// api/route-modules.json lists "METHOD /path/{id}" -> module for every operation. The SPA test
// web/src/lib/apiModules.test.ts checks its own moduleOf against the same file, so the frontend (which
// modules go to the real backend in `make dev-api`) cannot drift from ModuleOf. The file is generated:
// `make generate` (core/server/routemodulesgen) rewrites it, nobody edits it by hand.
func TestRouteModulesFixture(t *testing.T) {
	want, err := os.ReadFile("../../api/route-modules.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != string(server.RouteModulesJSON()) {
		t.Error("api/route-modules.json is stale: run `make generate` (or go run ./core/server/routemodulesgen) and commit it")
	}
}
