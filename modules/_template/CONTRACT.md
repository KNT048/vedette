# <Module> Contract

> Tier: · Story: · Last verified: YYYY-MM-DD

## Invariants (always true)
- **INV-1**: ... (measurable; test `TestContract_INV1_...`)
## Preconditions (before the call)
- **PRE-1**: …
## Postconditions (after the call)
- **POST-1**: …
## Forbidden (never)
- **FORBID-1**: …

## Endpoints owned (from `contract.ts`)
| Method | Path | Minimum role | Story |
|---|---|---|---|
| GET | `/<module>/...` | viewer | S-XXX-1 |

## Tables owned (`<prefix>_`)
`<prefix>_...` (main database; migrations in `modules/<module>/migrations/sqlite`).

## Events
- **Emits**: `<module>.<object>.<verb>` `{fields}` (after commit, through `core/events`).
- **Receives**: … (which reader in `cmd/vedette/wiring.go`, durable or hint).

## When the module is off (SYS-5)
No routes (404), no jobs, no ports; what is kept and what still runs (retention, housekeeping).

## Dependencies
- **DEPENDS ON**: core/…
- **DEPENDED ON BY**: …
