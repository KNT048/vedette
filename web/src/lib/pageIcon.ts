import { createContext } from 'react'
import type { LucideIcon } from 'lucide-react'

/** The menu icon of the page shown, drawn beside its title (PageHeader): the sign the person just pressed is the one they land on.
 *  Set by Layout for a page of the menu itself; null for a page below one (a device, a finding), Settings and Help. */
export const PageIcon = createContext<LucideIcon | null>(null)
