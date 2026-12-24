import { useState, type ComponentProps } from 'react'
import { Eye, EyeOff } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'
import { Input } from './input'

/**
 * A field for a secret a person types or generates, with a button that shows it. It only ever shows what is in the field now: a
 * saved secret is never sent to the browser, so there is no button while the field is empty. Masked again when the field empties
 * and when the form closes. `revealed` lets the form show a secret it has just generated.
 * Nothing that reads the text gets it while shown: no spelling check, no autocorrect (some send the text away).
 */
export function SecretInput({ value, className, revealed, onRevealedChange, onChange, ...props }: Omit<ComponentProps<typeof Input>, 'type' | 'value'> & {
  value: string
  revealed?: boolean
  onRevealedChange?: (shown: boolean) => void
}) {
  const { t } = useTranslation()
  const [own, setOwn] = useState(false)
  const set = (v: boolean) => { setOwn(v); onRevealedChange?.(v) }
  const shown = (revealed ?? own) && value !== ''
  // emptied by the form (another provider picked): the next thing typed starts masked
  if (value === '' && own) setOwn(false)
  return (
    <div className={cn('relative w-full min-w-0', className)}>
      <Input {...props} value={value} onChange={(e) => { if (!e.target.value) set(false); onChange?.(e) }} type={shown ? 'text' : 'password'} spellCheck={false} autoCorrect="off" autoCapitalize="off"
        className={cn(value !== '' && 'pr-9', shown && 'font-mono')} />
      {value !== '' ? (
        <button type="button" aria-label={t(shown ? 'form.hideSecret' : 'form.showSecret')} aria-pressed={shown} aria-controls={props.id} disabled={props.disabled}
          onMouseDown={(e) => e.preventDefault()} onClick={() => set(!shown)}
          className="absolute inset-y-0 right-0 grid w-9 place-items-center rounded-md text-faint hover:text-ink">
          {shown ? <EyeOff aria-hidden className="size-4" /> : <Eye aria-hidden className="size-4" />}
        </button>
      ) : null}
    </div>
  )
}
