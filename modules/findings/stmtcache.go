package findings

import (
	"context"
	"database/sql"
	"sync"
)

// kept holds, per write transaction of the service (Service.write), the statements its writes prepared: a match pass writes the
// same few statements for every finding, event and question of every device in the transaction, and SQLite compiles a statement
// again on every call that is not prepared (most of a pass's write time). A statement of a transaction closes with it.
var kept sync.Map // *sql.Tx -> *txStatements

type txStatements struct {
	mu sync.Mutex
	m  map[string]*sql.Stmt
}

// keepStatements makes tx keep the statements execKept prepares in it; the caller defers the returned func, which forgets them
// (they close with the transaction).
func keepStatements(tx *sql.Tx) func() {
	kept.Store(tx, &txStatements{m: map[string]*sql.Stmt{}})
	return func() { kept.Delete(tx) }
}

// execKept runs query in tx, with the statement tx keeps (prepared on its first use) inside a service write, else as a plain exec.
func execKept(ctx context.Context, tx *sql.Tx, query string, args ...any) (sql.Result, error) {
	v, ok := kept.Load(tx)
	if !ok {
		return tx.ExecContext(ctx, query, args...)
	}
	ts := v.(*txStatements)
	ts.mu.Lock()
	st, ok := ts.m[query]
	if !ok {
		var err error
		if st, err = tx.PrepareContext(ctx, query); err != nil {
			ts.mu.Unlock()
			return nil, err
		}
		ts.m[query] = st
	}
	ts.mu.Unlock()
	return st.ExecContext(ctx, args...)
}
