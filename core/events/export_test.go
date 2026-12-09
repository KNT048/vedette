package events

// HoldReads takes every read turn of b, as reads of the log running at once do, until the returned function gives them back.
func HoldReads(b *Bus) (release func()) {
	for range cap(b.reads) {
		b.reads <- struct{}{}
	}
	return func() {
		for range cap(b.reads) {
			<-b.reads
		}
	}
}
