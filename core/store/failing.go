package store

import (
	"errors"
	"sync"
	"time"

	"modernc.org/sqlite"
)

// writeHealth is what the last writes found: whether the database refuses them for a reason of its own.
type writeHealth struct {
	mu    sync.Mutex
	since time.Time
	why   string
}

// The primary result codes of SQLite that say the database or its disk is at fault, not the statement or a busy writer.
var faultCodes = map[int]string{
	8:  "the database is read only",
	10: "reading or writing the disk failed",
	11: "the database is damaged",
	13: "the disk is full",
	14: "the database cannot be opened",
	26: "the file is not a database",
}

// noteWrite records how a write transaction ended. A committed one ends the failure; an error that is not the database's own
// (a refused statement, a busy writer, a caller that gave up) says nothing either way.
func (db *DB) noteWrite(err error) {
	var se *sqlite.Error
	db.health.mu.Lock()
	defer db.health.mu.Unlock()
	switch {
	case err == nil:
		db.health.since, db.health.why = time.Time{}, ""
	case errors.As(err, &se):
		if why, ok := faultCodes[se.Code()&0xff]; ok {
			if db.health.since.IsZero() {
				db.health.since = time.Now()
			}
			db.health.why = why
		}
	}
}

// Failing says since when writes fail because of the database or its disk, and why; since is zero while they work.
func (db *DB) Failing() (since time.Time, why string) {
	db.health.mu.Lock()
	defer db.health.mu.Unlock()
	return db.health.since, db.health.why
}
