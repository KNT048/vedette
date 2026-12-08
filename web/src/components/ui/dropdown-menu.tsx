import type { ComponentProps } from 'react'
import { DropdownMenu as Menu } from 'radix-ui'
import { Check } from 'lucide-react'
import { cn } from '@/lib/utils'

export const DropdownMenu = Menu.Root
export const DropdownMenuTrigger = Menu.Trigger

export function DropdownMenuContent({ className, sideOffset = 6, ...props }: ComponentProps<typeof Menu.Content>) {
  return (
    <Menu.Portal>
      <Menu.Content sideOffset={sideOffset} className={cn('z-50 min-w-48 rounded-lg bg-surface p-1 shadow-md animate-pop data-[state=closed]:animate-pop-out', className)} {...props} />
    </Menu.Portal>
  )
}

/** `danger`: a destructive item (Delete, Remove): crimson words, after a separator, last in its menu. */
export function DropdownMenuItem({ className, danger = false, ...props }: ComponentProps<typeof Menu.Item> & { danger?: boolean }) {
  return <Menu.Item className={cn('flex h-8 cursor-default items-center gap-2 rounded-md px-2.5 text-sm text-muted outline-none data-[highlighted]:bg-sunken data-[highlighted]:text-ink data-[disabled]:opacity-50 [&_svg]:size-4 [&_svg]:text-faint',
    danger && 'text-danger data-[highlighted]:bg-danger-soft data-[highlighted]:text-danger [&_svg]:text-danger', className)} {...props} />
}

export function DropdownMenuLabel({ className, ...props }: ComponentProps<typeof Menu.Label>) {
  return <Menu.Label className={cn('px-2.5 pb-1 pt-1.5 text-caption text-faint', className)} {...props} />
}

export const DropdownMenuSeparator = ({ className, ...props }: ComponentProps<typeof Menu.Separator>) => <Menu.Separator className={cn('-mx-1 my-1 h-px bg-rule', className)} {...props} />
export const DropdownMenuRadioGroup = Menu.RadioGroup
export function DropdownMenuRadioItem({ className, children, ...props }: ComponentProps<typeof Menu.RadioItem>) {
  return (
    <Menu.RadioItem className={cn('flex h-8 cursor-default items-center gap-2 rounded-md px-2.5 text-sm text-muted outline-none data-[highlighted]:bg-sunken data-[highlighted]:text-ink data-[state=checked]:font-medium data-[state=checked]:text-ink', className)} {...props}>
      <span className="grid size-4 place-items-center"><Menu.ItemIndicator><Check className="size-3.5 text-accent" aria-hidden /></Menu.ItemIndicator></span>
      {children}
    </Menu.RadioItem>
  )
}

export function DropdownMenuCheckboxItem({ className, children, ...props }: ComponentProps<typeof Menu.CheckboxItem>) {
  return (
    <Menu.CheckboxItem className={cn('flex h-8 cursor-default items-center gap-2 rounded-md px-2.5 text-sm text-muted outline-none data-[highlighted]:bg-sunken data-[highlighted]:text-ink data-[state=checked]:text-ink', className)} {...props}>
      <span className="grid size-4 place-items-center"><Menu.ItemIndicator><Check className="size-3.5 text-accent" aria-hidden /></Menu.ItemIndicator></span>
      {children}
    </Menu.CheckboxItem>
  )
}
