import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { api } from '@/lib/api'
import { errorText } from '@/lib/errorText'

type Skips = { keys: string[] }
const KEY = ['core', 'skips']

/** The optional prompts an administrator skipped (kept on the box). Until the list is read, `pending` keeps a prompt from
 *  flashing; a failed read shows the prompt. */
export function useSkips(enabled = true) {
  const q = useQuery({ queryKey: KEY, queryFn: () => api.get<Skips>('/core/skips'), retry: false, enabled })
  return { pending: enabled && q.isPending, has: (key: string) => q.data?.keys.includes(key) ?? false }
}

export function useSkipped(key: string, enabled = true) {
  const { pending, has } = useSkips(enabled)
  // a query that is not enabled still returns the cached list (Home reads it too): a prompt that cannot be skipped now never is
  return { pending, skipped: enabled && has(key) }
}

export function useSetSkip() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (v: { key: string; skip: boolean }) => api.post<Skips>('/core/skips', v),
    onSuccess: (d) => qc.setQueryData(KEY, d),
    onError: (e) => toast.error(errorText(e)),
  })
}

/** Skip a prompt. The toast offers the way back, for a prompt that leaves nothing on the page to undo it with. */
export function SkipButton({ noticeKey }: { noticeKey: string }) {
  const { t } = useTranslation('core')
  const set = useSetSkip()
  return (
    <Button size="sm" variant="ghost" busy={set.isPending} busyLabel={t('common:busy.saving')} title={t('skip.hint')}
      onClick={() => set.mutate({ key: noticeKey, skip: true }, {
        onSuccess: () => toast.success(t('skip.done'), { action: { label: t('skip.undo'), onClick: () => set.mutate({ key: noticeKey, skip: false }) } }),
      })}>
      {t('skip.button')}
    </Button>
  )
}
