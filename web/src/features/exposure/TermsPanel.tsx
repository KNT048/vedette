import { useTranslation } from 'react-i18next'
import { Notice, Panel } from '@/components/common/PageHeader'
import { Button } from '@/components/ui/button'
import { useCan } from '@/lib/session'
import { InfoLine } from '@/components/common/InfoLine'
import type { TargetNode } from './types'

/** One paragraph per line: the opening sentence, what the tools may send (the disruptive checks among them), then the risk. */
function TermsText({ text, label }: { text: string; label: string }) {
  const lines = text.split('\n')
  return (
    <div className="grid gap-2 rounded-md border border-line p-3" aria-label={label} role="group">
      <p>{lines[0]}</p>
      {lines.length > 2 ? <ul className="grid list-disc gap-1.5 pl-5">{lines.slice(1, -1).map((l) => <li key={l}>{l}</li>)}</ul> : null}
      {lines.length > 1 ? <p>{lines[lines.length - 1]}</p> : null}
    </div>
  )
}

/**
 * S-EXP-2: the testing terms of a target. They are accepted by default: adding a target is the confirmation, so every scan of a proven
 * target is a deep scan and a scan a person starts also runs the disruptive checks (automatic scans only when turned on and confirmed
 * for them). The text is the
 * backend's (terms_notice). Withdrawing them removes the target: there is no basic-scope target any more.
 */
export function TermsPanel({ node: target, onWithdraw }: { node: TargetNode; onWithdraw: () => void }) {
  const { t } = useTranslation('exposure')
  const can = useCan('admin')
  const need = can ? undefined : t('common:needRole', { role: t('common:role.admin') })
  return (
    <Panel className="grid max-w-3xl gap-3 p-4 text-sm">
      <p role="status" className="font-medium">{t('terms.byDefault')}</p>
      <details><summary className="cursor-pointer text-meta font-medium text-accent">{t('terms.read')}</summary><div className="mt-2"><TermsText text={target.terms_notice.text} label={t('terms.textLabel')} /></div></details>
      {target.terms_warning ? <Notice tone="warn" role="alert" className="mb-0" title={target.terms_warning} />
        : target.kind === 'ip' ? <InfoLine className="text-meta text-muted" topic={t('terms.cgnatTopic')} info={t('terms.cgnatLimitInfo')}>{t('terms.cgnatLimit')}</InfoLine> : null}
      <div className="flex flex-wrap items-center gap-3">
        <Button disabled={!can} title={need} onClick={onWithdraw}>{t('terms.withdraw')}</Button>
        <span className="text-meta text-muted">{t('terms.withdrawHint')}</span>
      </div>
    </Panel>
  )
}
