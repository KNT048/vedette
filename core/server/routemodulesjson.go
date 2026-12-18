package server

import (
	"encoding/json"
	"sort"

	"github.com/knt048/vedette/core/api/routes"
)

// RouteModulesJSON renders "METHOD /path/{id}" -> owning module for every operation of the route
// table, sorted, one entry per line. It is the content of api/route-modules.json, which the web app's
// moduleOf test reads: `make generate` writes it from ModuleOf, so nobody edits that file by hand.
func RouteModulesJSON() []byte {
	got := map[string]string{}
	for _, op := range routes.Operations {
		got[op.Method+" "+op.Path] = ModuleOf(op)
	}
	keys := make([]string, 0, len(got))
	for k := range got {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []byte("{\n")
	for i, k := range keys {
		kb, _ := json.Marshal(k)
		vb, _ := json.Marshal(got[k])
		out = append(out, "  "...)
		out = append(out, kb...)
		out = append(out, ": "...)
		out = append(out, vb...)
		if i < len(keys)-1 {
			out = append(out, ',')
		}
		out = append(out, '\n')
	}
	return append(out, "}\n"...)
}
