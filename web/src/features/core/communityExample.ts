// The example submission of the shared research (the backend's core.CommunityExample): one researched item and one question the box
// could not settle, no data of this box.
export const COMMUNITY_EXAMPLE: Record<string, unknown> = {
  schema: 'vedette.research.v1', contributor: 'c-abcdefghijklmnopqrstuv', box_version: '0.1.12',
  items: [{
    cve: 'CVE-2014-6278', product: { cpe: 'cpe:2.3:a:gnu:bash' }, line: '4.3', verdict: 'fixed',
    scope: { fixed_in: '4.3.30', introduced: '', last_affected: '', note: 'the quoted page states these versions' }, basis: 'stated',
    url: 'https://bugzilla.redhat.com/show_bug.cgi?id=1147414', quote: 'This parser bug was corrected upstream in bash 4.3p30.', quote_check: 'tool',
    model: 'claude-haiku', researched_at: '2026-11-28', ranges: [{ introduced: '0', fixed: '4.3.30' }], applies_to: 'ranges', reason: 'stated_range',
    record_modified: '2026-11-20T08:59:00Z', page_fetched: '2026-11-28', line_rule: 1, scheme: 'dotted/1',
  }],
  questions: [{
    cve: 'CVE-2023-4966', product: { cpe: 'cpe:2.3:a:citrix:netscaler_application_delivery_controller' }, line: '13.1', line_rule: 1,
    cause: 'page_unreadable', record_modified: '2026-11-21T14:02:00Z', asked_at: '2026-11-28',
  }],
}
