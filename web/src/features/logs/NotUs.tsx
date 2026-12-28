// "This was not us": a person says that a row of the diary is somebody else. Also offered on the incident page, next to each address of a
// source that was learned.
import { useEffect, useEffectEvent, useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { api } from '@/lib/api'
import { activityUrl, useNotUs, type ActivityQuery } from './api'
import type { ActivityItem, ActivityResponse } from './types'

/** What is known of the row a person means. */
export type Meant = Pick<ActivityItem, 'id' | 'source_id' | 'account' | 'address' | 'text' | 'story'>

/** After "this was not us" the box makes the incident by itself: the dialog waits for the row to name it, then opens it. */
export function NotUs({ row, onClose }: { row: Meant; onClose: () => void }) {
  const { t } = useTranslation('logs')
  const navigate = useNavigate()
  const report = useNotUs()
  const [since, setSince] = useState(0)
  const [late, setLate] = useState(false)
  const find: ActivityQuery = { window: '30d', source: row.source_id, q: (row.account ?? row.address ?? '').slice(0, 200), offset: 0, limit: 200 }
  const story = useQuery({
    queryKey: ['logs', 'activity', 'reported', row.id, since],
    queryFn: async () => (await api.get<ActivityResponse>(activityUrl(find))).items.find((x) => x.id === row.id)?.story ?? null,
    enabled: since > 0 && !late && !row.story,
    refetchInterval: (q) => (q.state.data ? false : 2_000),
    gcTime: 0,
  })
  const found = since > 0 ? row.story ?? story.data : null
  const show = useEffectEvent((id: string) => { toast.success(t('activity.notUs.done')); void navigate(`/incidents/${id}`) })
  useEffect(() => { if (found) show(found) }, [found])
  useEffect(() => {
    if (!since) return
    const id = setTimeout(() => setLate(true), 30_000)
    return () => clearTimeout(id)
  }, [since])
  // a row of an incident names it already; for another the box makes one in a moment
  const send = () => report.mutate(row.id, { onSuccess: () => setSince(Date.now()) })
  return (
    <Dialog open onOpenChange={(o) => { if (!o) onClose() }}>
      <DialogContent title={t('activity.notUs.title')} description={t('activity.notUs.body')}>
        <p className="text-sm font-medium [overflow-wrap:anywhere]">{row.text}</p>
        {since ? <p role="status" className="text-sm text-muted">{late ? t('activity.notUs.later') : t('activity.notUs.making')}</p>
          : <p className="text-sm text-muted">{t('activity.notUs.then')}</p>}
        <DialogFooter error={report}>
          <Button onClick={onClose}>{since ? t('common:close') : t('common:cancel')}</Button>
          {late ? <Button asChild variant="primary"><Link to="/incidents">{t('activity.notUs.open')}</Link></Button> : null}
          {since ? null : <Button variant="danger" busy={report.isPending} busyLabel={t('common:busy.saving')} onClick={send}>{t('activity.notUs.confirm')}</Button>}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
