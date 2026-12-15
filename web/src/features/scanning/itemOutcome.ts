import type { TFunction } from 'i18next'

/** The words of a run item's outcome on the run page: never the code the box stores (docs/UI.md: no raw codes).
 *  A vulnerability check's device rows carry the check's result (matched, not_matched, …) and its identification rows the reason
 *  nothing was identified (os_unconfirmed, …), in the words of the scan pages. A device check's rows (sensor-active found.go
 *  foundItems) carry how far the check looked (top1000, top100_no_answer, …), what each port did and the OS this check read. */
export function itemOutcome(t: TFunction, ts: TFunction, module: string, kind: string, o: string): string {
  if (module === 'scan') {
    const said = kind === 'identification' ? ts(o === 'recorded' ? 'ident.identified' : `ident.${o}`, { defaultValue: '' }) : ts(`result.${o}`, { defaultValue: '' })
    if (said) return said
  }
  if (module === 'sensor-active') {
    const said = kind === 'check' ? checkReach(t, o) : t(`runs.deviceCheck.${kind}.${o}`, { defaultValue: '' })
    if (said) return said
  }
  return t(`runs.outcome.${o}`, { defaultValue: o })
}

/** A device check's reach code (found.go checkCode: reach, then _part, _timeout, _no_answer) in words; '' for one it does not know. */
function checkReach(t: TFunction, code: string): string {
  const m = /^(top100|top1000|extra|all)((?:_part)?)((?:_timeout)?)((?:_no_answer)?)$/.exec(code)
  if (!m) return ''
  const parts = [t(`runs.deviceCheck.reach.${m[1]}`)]
  if (m[2]) parts.push(t('runs.deviceCheck.reach.part'))
  if (m[3]) parts.push(t('runs.deviceCheck.reach.timeout'))
  if (m[4]) parts.push(t('runs.deviceCheck.reach.noAnswer'))
  return parts.join('; ')
}
