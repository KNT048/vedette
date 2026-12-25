package logs

// secCounters is what Ingest remembers between batches about refused sign-ins: how many came from an address and for an account, so that
// an accepted one says what came before it, whatever was stored.
type secCounters struct{}
