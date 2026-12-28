// Package logsdata embeds the data of the logs module that the web interface reads too: the 48 log source kinds,
// the protocols each can send with (first is the default), whether Vedette reads its connection lines ("parsed") or not
// ("stored"), and which events it reads in its lines ("changes" = sign-ins and changes, "signins" = sign-ins only, "none").
// ONE data source for both sides: web/src/features/logs/catalog.ts must agree with this file (kinds.parity.test.ts), so a kind
// cannot be added to one side only.
package logsdata

import _ "embed"

// Kinds is kinds.json: [{"id", "protos", "reads", "events"}].
//
//go:embed kinds.json
var Kinds []byte
