import { useEffect, useState } from 'react'

/** The clock of a relative time ("about 4 min left"): re-reads the time every `stepMs` while the component is mounted, locally (no request). */
export function useNow(stepMs = 30_000): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), stepMs)
    return () => clearInterval(id)
  }, [stepMs])
  return now
}
