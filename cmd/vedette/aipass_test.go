package main

import (
	"context"
	"testing"
)

// Wakes coalesce: any number of wakes before a pass begins are one run, and one that comes while the pass runs runs it once more.
func TestAIPassWakesCoalesce(t *testing.T) {
	t.Parallel()
	wake := make(chan struct{}, 1)
	runs := 0
	pass := func(context.Context) error {
		runs++
		if runs == 1 {
			select {
			case wake <- struct{}{}: // a person's undo while the pass runs
			default:
			}
		}
		return nil
	}
	wake <- struct{}{}
	if err := passCoalesced(t.Context(), wake, pass); err != nil || runs != 2 {
		t.Errorf("runs %d, %v: a wake during the pass runs it once more", runs, err)
	}
	runs = 5 // no wake during this one
	if err := passCoalesced(t.Context(), wake, pass); err != nil || runs != 6 || len(wake) != 0 {
		t.Errorf("runs %d, pending %d, %v: one run, nothing left", runs, len(wake), err)
	}
}
