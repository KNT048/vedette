// Package recogdata embeds the fingerprint data core/recog reads: files of Rapid7's Recog project (BSD-2-Clause), built by
// `make recog` from one pinned commit and committed gzipped, with their licence text and the source record beside them; the
// overlay (our own fingerprints, same format) and the deny list (fingerprint ids that are never read). The product never
// downloads any of it.
package recogdata

import "embed"

// Files holds *.xml.gz (upstream files, gzipped), pen.tsv.gz (the maker of each SNMP enterprise number), sysobjid.tsv (our own: product lines and models of object ids), pen-successor.tsv (our own:
// who makes the devices of a number whose registrant no longer does), overlay.xml, deny.txt, the licence texts and recog.source.
//
//go:embed *.xml.gz pen.tsv.gz pen-successor.tsv sysobjid.tsv overlay.xml deny.txt LICENSE.recog LICENSE.iana-pen recog.source
var Files embed.FS
