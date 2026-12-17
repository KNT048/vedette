// Package recogdata embeds the fingerprint data core/recog reads: files of Rapid7's Recog project (BSD-2-Clause), built by
// `make recog` from one pinned commit and committed gzipped, with their licence text and the source record beside them; the
// overlay (our own fingerprints, same format) and the deny list (fingerprint ids that are never read). The product never
// downloads any of it.
package recogdata

import "embed"

// Files holds *.xml.gz (upstream files, gzipped), overlay.xml, deny.txt, LICENSE.recog and recog.source.
//
//go:embed *.xml.gz overlay.xml deny.txt LICENSE.recog recog.source
var Files embed.FS
