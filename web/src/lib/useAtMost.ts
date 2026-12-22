import { useEffect, useState } from 'react'

/** How long a page that could already be drawn waits, at most, for the answer that would move it. */
export const STEADY_MS = 400

/** `waiting`, for at most `ms` from when it began: a page waits a moment for a late answer rather than draw and jump, and never long. */
export const useAtMost = (waiting: boolean, ms = STEADY_MS): boolean => useSteady(waiting, ms).held

/** The same wait, and whether it ran out (`late`): the page drew without the answer, which then goes below what is already read. */
export function useSteady(waiting: boolean, ms = STEADY_MS): { held: boolean; late: boolean } {
  const [over, setOver] = useState(false)
  useEffect(() => {
    if (!waiting) return undefined
    const id = setTimeout(() => setOver(true), ms)
    return () => clearTimeout(id)
  }, [waiting, ms])
  return { held: waiting && !over, late: over }
}
