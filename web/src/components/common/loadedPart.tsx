import { useEffect, useState, type ComponentType, type ReactNode } from 'react'
import { Loading } from './States'

/**
 * A part of a page whose code is fetched when the part is first drawn (a panel another module plugs in, a tab, a dialog): a skeleton
 * (or `fallback`) until its file is here, then the part.
 *
 * Use this instead of React.lazy. A Suspense fallback that has been drawn is held by React for about 300 ms, however fast the file
 * arrives (on the box's own network: some 12 ms), so a lazy part always flashed a skeleton. This one waits in its own state and is
 * replaced in the frame its file lands; once loaded, it is drawn at once everywhere. A page or a Settings section needs neither: its
 * route loads its file before the page changes (`lazy` of the route, `load` of the section).
 */
export function loadedPart<P extends object>(load: () => Promise<{ default: (props: P) => ReactNode }>, fallback: ReactNode = <Loading />): ComponentType<P> {
  let Part: ((props: P) => ReactNode) | undefined
  let asked: Promise<void> | undefined
  // a failed fetch is forgotten, so drawing the part again (the error page's retry) asks again
  const fetchPart = () => (asked ??= load().then((m) => { Part = m.default }, (e: unknown) => { asked = undefined; throw e }))
  return function LoadedPart(props: P) {
    const [, setHere] = useState(!!Part)
    const [failed, setFailed] = useState<{ error: unknown } | null>(null)
    useEffect(() => {
      let shown = true
      fetchPart().then(() => { if (shown) setHere(true) }, (error: unknown) => { if (shown) setFailed({ error }) })
      return () => { shown = false }
    }, [])
    if (failed) throw failed.error // the page's error boundary says it, as for a page whose file cannot be read
    return Part ? <Part {...props} /> : <>{fallback}</>
  }
}
