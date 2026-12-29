import { useEffect, useId, useSyncExternalStore } from 'react'

// Which page-level forms hold unsaved changes now. A page has one guard (components/common/UnsavedGuard, in the shell) that asks
// before the page, its tab or the browser tab is left; forms only say they are dirty (SaveBar does it by itself). A dialog has its own guard,
// and a router takes one blocker at a time, so the page's guard steps aside while a dialog's is up.

const dirtyForms = new Set<string>()
let dialogGuards = 0
const listeners = new Set<() => void>()
const changed = () => listeners.forEach((l) => l())
const subscribe = (l: () => void) => { listeners.add(l); return () => { listeners.delete(l) } }

/** A form of the page (not of a dialog) says whether it holds changes that are not saved. */
export function useUnsaved(dirty: boolean) {
  const id = useId()
  useEffect(() => {
    if (!dirty) return
    dirtyForms.add(id)
    changed()
    return () => { dirtyForms.delete(id); changed() }
  }, [id, dirty])
}

/** A dialog's own guard is up. */
export function useDialogGuardUp() {
  useEffect(() => {
    dialogGuards++
    changed()
    return () => { dialogGuards--; changed() }
  }, [])
}

export const usePageUnsaved = () => useSyncExternalStore(subscribe, () => dirtyForms.size > 0)
export const useDialogGuarding = () => useSyncExternalStore(subscribe, () => dialogGuards > 0)
