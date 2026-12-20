import { useTranslation } from 'react-i18next'
import type { Fix, FixBlock } from './types'

/** What the words read of a fix: a findings fix, or the same fix in a report (reports' Fix, its channel absent in older documents). */
export type FixWords = Pick<Fix, 'kind' | 'version'> & { channel?: Fix['channel'] }

/** How a part of a step's rest reads (StepRest): another release, an upstream release of a distribution's package, a fixed release not
 *  named, no fix yet, no fix ever (the product is at its end of life), no fixed package yet. */
type RestKind = 'release' | 'upstream' | 'unknown' | 'noneYet' | 'endOfLife' | 'noPackage'

const PACKAGE = new Set(['distro_update', 'restart'])

function restKind(step: FixWords, fix: FixWords): RestKind {
  if (fix.kind === 'none_yet') return 'noneYet'
  if (fix.kind === 'end_of_life') return 'endOfLife'
  if (!fix.version) return fix.kind === 'distro_update' ? 'noPackage' : 'unknown'
  return PACKAGE.has(step.kind) && !PACKAGE.has(fix.kind) ? 'upstream' : 'release'
}

/** The words for a step's rest: the line under its row ("Not known to be fixed by this update: 1 CVE is fixed in 15.1R7-S7 · 9 CVEs
 *  name no fixed release"), the tag on each of its CVE rows ("Fixed in 15.1R7-S7"), what one of its CVEs needs, in a sentence ("it is
 *  fixed in 15.1R7-S7"), and the notice when the step's release is on another release line. The rest is what the vendor's data names
 *  another fix for (often the fix on the release line the device runs) and says nothing of the step's release about: never "not fixed
 *  by it", which a device moved to a newer line would read as a contradiction. */
export function useStepWords() {
  const { t } = useTranslation('findings')
  const version = (fix: FixWords) => (fix.channel === 'ubuntu_pro' ? t('byFix.rest.pro', { version: fix.version }) : fix.channel === 'esu' ? t('byFix.rest.esu', { version: fix.version }) : fix.version ?? '')
  const need = (step: FixWords, fix: FixWords) => t(`byFix.need.${restKind(step, fix)}`, { version: version(fix) })
  return {
    line: (step: FixWords, rest: { fix: FixWords; findings: number }[], total?: number) => {
      if (!rest.length) return ''
      const parts = rest.map((r) => t(`byFix.rest.${restKind(step, r.fix)}`, { count: r.findings, version: version(r.fix) }))
      const c = total === undefined ? null : clearsOf(total, rest)
      if (step.version && c && c.cleared > 0) return t('byFix.rest.leadOf', { cleared: c.cleared, total: c.total, parts: parts.join(' · ') })
      return t(step.version ? 'byFix.rest.lead' : 'byFix.rest.leadAlso', { parts: parts.join(' · ') })
    },
    tag: (step: FixWords, fix: FixWords) => t(`byFix.restTag.${restKind(step, fix)}`, { version: version(fix) }),
    need,
    /** The sentence when a step comes first because of a CVE it is not known to fix (its cause, in its rest), with what that CVE needs
     *  when the vendor names its fix: Home's headline, Home's After that rows and the report's notes say it in these words. */
    notFixed: (step: FixWords, cve: string, fix: FixWords | null | undefined) =>
      fix ? t('byFix.causeNotFixed', { cve, need: need(step, fix) }) : t('byFix.causeNotFixedBare', { cve }),
    lineChange: (step: FixWords, from: string | null | undefined) => t('byFix.lineChange', { to: step.version ?? '', from: from ?? '' }),
  }
}

/** The CVE a step comes first for when the step is not known to fix it (FixBlock.cause_rest), with that CVE's own fix (null when the
 *  vendor names none); null when the step fixes its cause. */
export function causeRestOf(block: Pick<FixBlock, 'cause' | 'cause_rest' | 'findings'>): { cve: string; fix: Fix | null } | null {
  if (!block.cause_rest || !block.cause) return null
  return { cve: block.cause, fix: block.findings.find((f) => f.cve === block.cause && f.rest_fix)?.rest_fix ?? null }
}

/** How many of a fix step's `total` findings its release clears: those not in its rest (left to another fix). The one count of "clears N
 *  of M", wherever a step is named (the By-fix and By-device cards, the device page's header). */
export function clearsOf(total: number, rest: readonly { findings: number }[]): { cleared: number; total: number } {
  return { cleared: Math.max(0, total - rest.reduce((n, r) => n + r.findings, 0)), total }
}
