// The example submission of the shared research (the backend's core.CommunityExample): one claim of a researched CVE, no data of this box.
export const COMMUNITY_EXAMPLE: Record<string, unknown> = {
  schema: 'vedette.research.v2', contributor: 'c-abcdefghijklmnopqrstuv', box_version: '0.1.12',
  claims: [{
    cve: 'CVE-2014-6278', product: { cpe: 'cpe:2.3:a:gnu:bash' }, scheme: 'dotted/1', status: 'affected', scope: 'range',
    introduced: '0', fixed: '4.3p30', last_affected: '',
    url: 'https://bugzilla.redhat.com/show_bug.cgi?id=1147414', quote: 'This parser bug was corrected upstream in bash 4.3p30.', quote_check: 'tool',
    model: 'claude-haiku', researched_at: '2026-11-28', record_modified: '2026-11-20T08:59:00Z',
  }],
}
