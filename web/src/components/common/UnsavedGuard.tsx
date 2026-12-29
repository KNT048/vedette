import { useCallback, useEffect } from 'react'
import { useBlocker, type BlockerFunction } from 'react-router'
import { DiscardConfirm } from '@/components/ui/dialog'
import { useDialogGuarding, usePageUnsaved } from '@/lib/unsaved'

const tabOf = (search: string) => new URLSearchParams(search).get('tab')

/** Asks before a page whose form holds unsaved changes is left: a link, Back, another tab of the page (its panel is unmounted, so the
 *  form is lost as well), a reload. Once in the shell. Filters and #anchors of the same tab keep the form, so they are let
 *  through; so is the sign-in page, where an ended session leads. */
export function UnsavedGuard() {
  const dirty = usePageUnsaved()
  const dialog = useDialogGuarding()
  useEffect(() => {
    if (!dirty) return
    const warn = (e: BeforeUnloadEvent) => e.preventDefault() // the browser asks in its own words
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [dirty])
  return dirty && !dialog ? <Ask /> : null
}

function Ask() {
  const leaving = useBlocker(useCallback<BlockerFunction>(({ currentLocation: at, nextLocation: to }) =>
    to.pathname !== '/login' && (to.pathname !== at.pathname || tabOf(to.search) !== tabOf(at.search)), []))
  return leaving.state === 'blocked' ? <DiscardConfirm onKeep={() => leaving.reset()} onDiscard={() => leaving.proceed()} /> : null
}
