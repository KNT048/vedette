type Words = (k: string, o?: Record<string, unknown>) => string

/** How many ports a sentence names before "N more", as the box's own words do. */
const NAMED_PORTS = 5

/** Ports in a sentence: "22", "22 or 443" ("22 and 443" as a conjunction), "21, 22, 23, 25, 80, or 3 more" (common:mitigation.more). */
export function portWords(t: Words, ports: readonly number[], type: 'conjunction' | 'disjunction' = 'disjunction'): string {
  const shown = ports.length > NAMED_PORTS + 1 ? [...ports.slice(0, NAMED_PORTS).map(String), t('common:mitigation.more', { count: ports.length - NAMED_PORTS })] : ports.map(String)
  return new Intl.ListFormat('en', { type }).format(shown)
}
