package findings

import "fmt"

// Source precedence (CONTRACT "Source precedence"). For an upstream installation (a distribution's own build is decided by the
// distribution's data alone, INV-14), the sources that state whether a (product, CVE, version) is affected rank, highest first:
//
//	rank 1  the vendor's own statements: a vendor's line source (line-sources.json rank vendor), the CVE record of the product's own CNA, the vendor's release data
//	rank 2  a reviewed ecosystem database: GitHub's reviewed advisories, the Go vulnerability database's REVIEWED entries (line-sources.json rank reviewed_database)
//	rank 3  NVD's configurations
//	rank 4  a third party's CVE record (another CNA, an ADP)
//	rank 5  research and community feeds: never close a pair (FormatCommunity)
//
// A source decides a version only when it states something about that version (affected, fixed at or below it, not affected, before
// the flaw came in); a source silent about it (no row, another major version of the module, a line it did not assess) leaves the
// version to the next rank. One exception: when a higher source states the version not affected and a lower authoritative source (rank
// 1 to 4) states the same version affected, nothing closes: the pair stays open, held for a person, and its evidence names both.
//
// The line sources read the table now (lineJudge: the line sources against each other, then against NVD's and the record's ranges).
// The other steps keep their own order for now, which the table states too: a distribution's data before NVD (INV-14), the product's
// own CNA above a third party's record (trustRow), a vendor's rows in its notation before NVD (schemeJudge); they move onto it later.
type sourceRank uint8

// The ranks, highest first.
const (
	rankVendor           sourceRank = iota + 1 // the vendor's own statements
	rankReviewedDatabase                       // a reviewed ecosystem database
	rankNVD                                    // NVD's configurations
	rankThirdParty                             // a third party's CVE record
	rankResearch                               // research and community feeds: never a closer
)

// Line source ranks as line-sources.json names them (LineCover.Rank).
const (
	LineRankVendor           = "vendor"
	LineRankReviewedDatabase = "reviewed_database"
)

// rank is a line source's place in the table: a source line-sources.json gives no rank is the vendor's.
func (c LineCover) rank() sourceRank {
	if c.Rank == LineRankReviewedDatabase {
		return rankReviewedDatabase
	}
	return rankVendor
}

// rankWho names a rank in a sentence.
func rankWho(r sourceRank) string {
	switch r {
	case rankVendor:
		return "the vendor's own statement"
	case rankReviewedDatabase:
		return "a reviewed advisory database"
	case rankNVD:
		return "NVD"
	case rankThirdParty:
		return "a third party's CVE record"
	}
	return "research"
}

// clashNote is the sentence of a pair the exception holds: higher states version ver not affected, lower (a source of a lower rank:
// its name, or the CVE's ranges) states it affected. Nothing closes; a person decides.
func clashNote(higher, lower, ver, cve string) string {
	return fmt.Sprintf("According to %s, version %s is not affected by %s; according to %s, it is. Vedette does not close a finding on its "+
		"own data when a lower-ranked source disagrees, so this stays open until someone checks it.", lowerWho(higher), clean(ver), cve, lowerWho(lower))
}
