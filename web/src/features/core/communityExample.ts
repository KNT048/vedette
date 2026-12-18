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

// The example submission of software identifications (the backend's core.CommunityIdentityExample): one program's cleaned publisher and
// name with the product it is, as the public CVE data names it, and one public CVE of that product; no data of this box.
export const COMMUNITY_IDENTITY_EXAMPLE: Record<string, unknown> = {
  schema: 'vedette.identity.v1', contributor: 'c-abcdefghijklmnopqrstuv', box_version: '0.1.12',
  items: [{
    kind: 'software', key_version: 1, publisher: 'rarlab', name: 'winrar', maps_to: { kind: 'cpe', vendor: 'rarlab', product: 'winrar' },
    cve: 'CVE-2023-38831', model: 'claude-haiku', made: '2026-11-28',
  }],
}
