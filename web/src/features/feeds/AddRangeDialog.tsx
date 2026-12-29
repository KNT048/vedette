import { useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Field, Input } from '@/components/ui/input'
import { Loading, ErrorState } from '@/components/common/States'
import { api } from '@/lib/api'
import { SCANNING_KEY, useScanning } from './homeSummary'
import type { z } from 'zod'
import type { SafetySaved } from '@/features/scanning/contract'
import { errorText } from '@/lib/errorText'

/** The one editor of the scan scope. */
const SCOPE_EDITOR = '/scans?tab=policy#scope'

type Saved = z.infer<typeof SafetySaved>

/**
 * Home's first-run "Set the network range", done where the customer is (docs/UI.md §0.1, #825, #860): one range, stored at once with
 * `POST /scanning/safety/ranges`. The dialog shows the ranges already in the scope; read only when opened (or by the step, for an
 * administrator), under the step's key. The toast says when the range is scanned: the step then offers "Scan the LAN now". The whole
 * scope (every range, the window, the exclusions) has one editor, Scans › Scan policy: the dialog links to it.
 */
export function AddRangeDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const { t } = useTranslation('feeds')
  const qc = useQueryClient()
  const read = useScanning(open)
  const [range, setRange] = useState('')
  const [error, setError] = useState<string | null>(null)
  const add = useMutation({
    mutationFn: () => api.post<Saved>('/scanning/safety/ranges', { range: range.trim() }),
    onSuccess: (saved) => {
      const added = saved.adjusted.find((a) => a.from === range.trim())?.to ?? range.trim()
      toast.success(t('range.added', { range: added }))
      // The step on Home reads the same key: it then says the range is set and offers "Scan the LAN now".
      void qc.invalidateQueries({ queryKey: SCANNING_KEY })
      void qc.invalidateQueries({ queryKey: ['inventory'] })
      void qc.invalidateQueries({ queryKey: ['findings', 'model', 'overview'] })
      onOpenChange(false)
    },
    onError: (e) => setError(errorText(e)),
  })
  function submit(e: FormEvent) {
    e.preventDefault()
    if (!range.trim()) { setError(t('range.blank')); return }
    setError(null)
    add.mutate()
  }
  const others = read.data?.safety.scope.lan_ranges ?? []
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title={t('range.title')} description={t('range.description')} info={t('range.info')}>
        {read.isPending ? <Loading /> : read.isError ? <ErrorState error={read.error} onRetry={() => void read.refetch()} /> : (
          <form noValidate onSubmit={submit} className="grid gap-4">
            <Field label={t('range.label')} hint={t('range.hint')} htmlFor="home-range" error={error ?? undefined}>
              <Input id="home-range" value={range} maxLength={64} placeholder="192.168.1.0/24" autoComplete="off" inputMode="decimal"
                onChange={(e) => { setRange(e.target.value); setError(null) }} />
            </Field>
            {others.length ? <p className="text-meta text-muted">{t('range.current', { count: others.length, ranges: others.join(', ') })}</p> : null}
            <Link to={SCOPE_EDITOR} className="w-fit text-meta font-medium text-accent underline underline-offset-4" onClick={() => onOpenChange(false)}>{t('range.editAll')}</Link>
            <DialogFooter>
              <Button onClick={() => onOpenChange(false)}>{t('common:cancel')}</Button>
              <Button type="submit" variant="primary" busy={add.isPending} busyLabel={t('common:busy.adding')}>{t('range.submit')}</Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}
