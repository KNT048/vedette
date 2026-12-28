// What a person said is theirs: the box does not ask about it again until it runs out. Removing one makes it ask again.
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { DataTable } from '@/components/common/DataTable'
import { ListRow } from '@/components/common/ListParts'
import { QueryState } from '@/components/common/States'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { fmtDate } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useForgetKnown, useKnown } from './api'
import type { KnownItem } from './types'

export function KnownDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  return <Dialog open={open} onOpenChange={(o) => { if (!o) onClose() }}>{open ? <Known onClose={onClose} /> : null}</Dialog>
}

function Known({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation('logs')
  const q = useKnown(true)
  const forget = useForgetKnown()
  const operator = useCan('operator')
  const what = (k: KnownItem) => {
    const from = k.device && k.address ? `${k.device.name} (${k.address})` : k.device?.name ?? k.address
    // what the AI noticed is expected of the account, else of the computer, else of the whole source
    if (k.kind.startsWith('ai_')) return t('known.noticed', { who: k.account ?? from ?? k.source_name, what: t(`known.what.${k.kind}`) })
    if (k.kind === 'scan') return from ? t('known.scan', { address: from }) : t('known.scanAny')
    const account = k.account ?? t('known.someone')
    return from ? t('known.signin', { account, address: from }) : t('known.signinAny', { account })
  }
  return (
    <DialogContent title={t('known.title')} description={t('known.description')}>
      <QueryState query={q}>
        {(d) => (
          <DataTable caption={t('known.title')} urlKey="known" pageSize={25} data={d.items} columns={[{ id: 'what', accessorFn: (k: KnownItem) => `${what(k)} ${k.source_name}`, header: t('known.title') }]}
            empty={<p className="text-sm text-muted">{t('known.empty')}</p>} list={(k) => (
              <ListRow title={what(k)} meta={[t('known.detail', { source: k.source_name, until: fmtDate(k.until), by: k.created_by })]}
                actions={<Button size="sm" variant="ghost" disabled={!operator} title={operator ? undefined : t('common:needRole', { role: t('common:role.operator') })}
                  busy={forget.isPending && forget.variables === k.id} busyLabel={t('common:busy.removing')} aria-label={t('known.removeFor', { what: what(k) })}
                  onClick={() => forget.mutate(k.id, { onSuccess: () => toast.success(t('known.removed')) })}>{t('known.remove')}</Button>} />
            )} />
        )}
      </QueryState>
      <DialogFooter error={forget}><Button onClick={onClose}>{t('common:close')}</Button></DialogFooter>
    </DialogContent>
  )
}
