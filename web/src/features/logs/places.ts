// Deep-link targets of the logs pages (docs/UI.md §0): the exact field a missing dependency is set in.
// The LAN range the box address comes from (Scans › Scan policy).
export const LAN_RANGE = '/scans?tab=policy#range-input'
/** The log source `id` with what Vedette reads from it open. */
export const readsPlace = (id: string) => `/logs?tab=sources&reads=${encodeURIComponent(id)}`
