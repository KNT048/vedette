package linesql

import (
	"bytes"
	"encoding/gob"
	"time"
)

// The internals the external tests need.
var (
	ValidArgs = validArgs
	KV        = kv
	Kind      = kind
	OneSelect = oneSelect
	Allowed   = allowed
	Refused   = refused
)

const MaxKind = maxKind

// SetWallLimit shortens the wall-clock kill and returns the function that restores it.
func SetWallLimit(d time.Duration) (restore func()) {
	old := wallLimit
	wallLimit = d
	return func() { wallLimit = old }
}

// Stdin is what Run writes to the child, for the tests that start the child themselves.
func Stdin(statement string, rows []Row) []byte {
	var b bytes.Buffer
	if err := gob.NewEncoder(&b).Encode(input{statement, rows}); err != nil {
		panic(err)
	}
	return b.Bytes()
}
