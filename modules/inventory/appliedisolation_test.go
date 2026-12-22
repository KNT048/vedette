package inventory_test

import (
	"go/ast"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/knt048/vedette/internal/reporoot"
)

// The keystone of the identity applier (INV-67): an applied identity reaches the pages that read the effective identity, and no
// code that matches findings, decides scan policy, a device's kind for behaviour, a response or an AI context reads it, with one reviewed exception:
// the applied type lets a device of unknown type have the versions of its services read (likelyKindSQL, INV-8). The applied
// values live in their own tables, so every reader of inv_asset and inv_observation reads what the sources observed. The test walks
// every non-test Go file and holds these lists apart:
//
//   - a file that names inv_identity_applied, inv_identity_rejected or inv_identity_tally in a string literal must be on
//     appliedReaders;
//   - a name of the applier (appliedNames) may be used only by the functions on appliedUsers: inside modules/inventory by any
//     identifier, anywhere else as a selector of an exported name (a method or a package member), so a findings, scan or response
//     reader that asks the service for an applied value is caught whatever its receiver is called;
//   - the readers of the folded identity named by the contract (appliedNeverReaders) exist and use none of it.
var appliedTables = []string{"inv_identity_applied", "inv_identity_rejected", "inv_identity_tally"}

var appliedReaders = []string{
	"modules/inventory/applied.go",       // the applier
	"modules/inventory/applied_recog.go", // the Recog source: what its readings make the device's applied identity
	"modules/inventory/recog.go",         // the suggestions read and write the shared rejection, and copy their older answers into it
	"modules/core/export_policy.go",      // the export lists every table
}

var appliedNames = []string{"SetApplied", "setApplied", "ApplyIdentity", "EffectiveIdentity", "effectiveIdentity", "appliedRowsOf", "RejectedApplied",
	"rejectedOf", "RejectApplied", "UndoRejectApplied", "IdentityGates", "ResetIdentityGate", "IdentityLapse", "WithdrawSource", "moveApplied",
	"recheckApplied", "admit", "atOrBelow", "SourceRecog", "SourceAI", "appliedSources", "fieldDemoted", "gates", "appliedGates",
	"applyRecog", "reapplyRecog", "recogApplied", "appliedShown", "appliedShownAll", "AppliedIdentity", "AppliedShown", "AIIdentityPass", "OnReapply", "reapplied", "likelyKindSQL",
	// the readers that return what a page shows from an applying source, and the field that carries it (Device.ShownApplied,
	// Detail.ShownApplied, ListRow.ShownApplied); listPage builds the Devices list's answer from DevicesPage
	"DevicesPage", "DetailPage", "ExportCSV", "ShownApplied", "listPage", "ListPage", "ListRow"}

// appliedUsers: "path" is every function of the file, "path:Func" one function ("(decl)": the declarations outside functions).
var appliedUsers = []string{
	"modules/inventory/applied.go", "modules/inventory/appliedgate.go", "modules/inventory/applied_recog.go",
	"modules/inventory/appliedai.go",             // the AI layer: reads a device's effective identity and rejections, applies its readings
	"modules/inventory/recog.go:SetRecogEnabled", // the Recog switch: off withdraws what Recog applied, on applies it again
	"modules/inventory/recog.go:passRevision",    // a pass of the texts follows the gate table
	"modules/inventory/recog.go:demotedKey",      // the state of a demoted field
	"modules/inventory/recog.go:demotedAt",
	"modules/inventory/recog.go:putDemoted",
	"modules/inventory/recog.go:suggestionsOf",     // a person's Not this hides a suggestion of the same value
	"modules/inventory/recog.go:suggestionsShown",  // the same, and the readings a card shows
	"modules/inventory/recog.go:textHeard",         // when the text an applied value rests on was last heard
	"modules/inventory/recog.go:DismissSuggestion", // Not this of a suggestion is the shared rejection, and runs the rules again
	"modules/inventory/recog.go:rejectReadings",
	"modules/inventory/recog.go:copyDismissed",
	"modules/inventory/recog.go:evidenceKind",                                           // is an applied value's text still the device's
	"modules/inventory/says.go:joinSays",                                                // a merge moves the applied values
	"modules/inventory/service.go:(decl)",                                               // Service.gates
	"modules/inventory/service.go:New",                                                  // the box's gate table
	"modules/inventory/recog.go:rederive",                                               // what Recog applies follows the readings
	"modules/inventory/reads.go:filtered",                                               // the list, its search and the export show the effective identity
	"modules/inventory/reads.go:DetailPage",                                             // the device page shows it
	"modules/inventory/reads.go:Name",                                                   // the page's name reads the effective identity (a row of DevicesPage only)
	"modules/inventory/types.go:(decl)",                                                 // Device.ShownApplied, Detail.ShownApplied (set by the page and the export only)
	"modules/inventory/devicelist.go:(decl)",                                            // ListRow.ShownApplied, the Devices list's answer
	"modules/inventory/devicelist.go:listPage",                                          // copies a row's applied identity into the list's answer
	"modules/inventory/csv.go:ExportCSV",                                                // the export's maker, model and not_confirmed
	"modules/inventory/handlers.go:InventoryPostInventoryDevicesIDIdentityFieldNotThis", // a person's Not this of an applied value
	"modules/inventory/handlers.go:InventoryPostInventoryDevicesIDIdentityFieldNotThisUndo",
	"modules/inventory/handlers.go:InventoryGetInventoryDevices",   // the list (DevicesPage)
	"modules/inventory/handlers.go:InventoryGetInventoryDevicesID", // the device page (DetailPage)
	"modules/inventory/handlers.go:InventoryGetInventoryExportCsv", // the export (ExportCSV)
	"modules/inventory/reads.go:DevicesPage",
	"modules/inventory/scanpolicy.go:(decl)",                                            // scanCols: the likely type, for the versions scan of a device of unknown type only
	"modules/inventory/devicesquery.go:shows",                                           // the search's text matches an applied value the row shows
	"modules/inventory/handlers.go:InventoryGetInventoryIdentityGates",                  // the window of each source's field
	"modules/inventory/handlers.go:InventoryPostInventoryIdentityGatesSourceFieldReset", // an admin lifts a demotion
	"cmd/vedette/inventory.go:inventoryJobs",                                            // the job identity-lapse
}

// appliedNeverReaders are the readers of a device's folded identity that decide matching, scanning or a response (CONTRACT INV-67,
// "who reads what"): each must exist and read nothing of the applier.
var appliedNeverReaders = []string{
	"modules/inventory/statedlowest.go:makerModel", "modules/inventory/statedlowest.go:readAnnounced", "modules/inventory/statedlowest.go:announcedOS",
	"modules/inventory/statedos.go:syncStatedOS", "modules/inventory/wiring.go:MatchInput", "modules/inventory/wiring.go:matchView",
	"modules/inventory/wiring.go:personsModel", "modules/inventory/corrections.go:detectedOS", "modules/inventory/entries.go:packageLine",
	"modules/inventory/scanpolicy.go:ScanPolicy", "modules/inventory/upnppolicy.go:UPnPPolicy", "modules/response/events.go:assetEvent",
}

func TestNoMatchingReaderSeesApplied(t *testing.T) {
	t.Parallel()
	found := map[string]bool{}
	checked := scanGo(t, func(rel string, _ *ast.File, fn string, n ast.Node) {
		found[rel+":"+fn] = true
		inInventory := strings.HasPrefix(rel, "modules/inventory/")
		used := func(name string) {
			if slices.Contains(appliedNeverReaders, rel+":"+fn) {
				t.Errorf("%s: %s decides matching, scanning or a response and uses %s of the applier", rel, fn, name)
			}
			if !slices.Contains(appliedUsers, rel) && !slices.Contains(appliedUsers, rel+":"+fn) {
				t.Errorf("%s: %s uses %s, a name of the identity applier: it must be a reviewed user of it (appliedUsers)", rel, fn, name)
			}
		}
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind != token.STRING {
				return
			}
			v, _ := strconv.Unquote(x.Value)
			for _, tbl := range appliedTables {
				if strings.Contains(v, tbl) && !onList(rel, appliedReaders) {
					t.Errorf("%s (%s) names the table %s: only the applier's own files may (appliedReaders)", rel, fn, tbl)
				}
			}
		case *ast.Ident:
			if inInventory && slices.Contains(appliedNames, x.Name) {
				used(x.Name)
			}
		case *ast.SelectorExpr:
			if !inInventory && ast.IsExported(x.Sel.Name) && slices.Contains(appliedNames, x.Sel.Name) { // only exported names reach another package
				used(x.Sel.Name)
			}
		}
	})
	if checked < 500 {
		t.Fatalf("only %d files walked", checked)
	}
	for _, r := range appliedNeverReaders {
		if !found[r] {
			t.Errorf("%s is on appliedNeverReaders and is no function: keep the list to the readers that exist", r)
		}
	}
	root := reporoot.Dir()
	for _, p := range append(slices.Clone(appliedReaders), appliedUsers...) {
		p, _, _ = strings.Cut(p, ":")
		if _, err := os.Stat(filepath.Join(root, p)); err != nil {
			t.Errorf("%s is on a list and is not a file: %v", p, err)
		}
	}
}
