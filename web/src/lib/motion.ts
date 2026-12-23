import { useSyncExternalStore } from 'react'

/** system: as much motion as this computer asks for; full: every motion, also where the computer asks for less. */
export type MotionPref = 'system' | 'full'
const KEY = 'vedette-motion'
const listeners = new Set<() => void>()

function read(): MotionPref {
  try {
    return localStorage.getItem(KEY) === 'full' ? 'full' : 'system'
  } catch { return 'system' }
}
let pref: MotionPref = read()

/** index.css reads data-motion: its reduced-motion rules leave a page that says `full` alone. */
function apply() {
  if (pref === 'full') document.documentElement.dataset.motion = 'full'
  else delete document.documentElement.dataset.motion
  listeners.forEach((l) => l())
}

export function initMotion() {
  apply()
  // a choice made in another tab of this browser applies here too, as the theme's does
  window.addEventListener('storage', (e) => {
    if (e.key !== KEY && e.key !== null) return
    pref = read()
    apply()
  })
}

export function setMotion(p: MotionPref) {
  pref = p
  try { localStorage.setItem(KEY, p) } catch { /* private window or blocked storage: kept for this visit */ }
  apply()
}

export function useMotion(): MotionPref {
  return useSyncExternalStore((l) => { listeners.add(l); return () => listeners.delete(l) }, () => pref)
}

/** Whether a move must be left out: the computer asks for less motion and the person did not ask for all of it here. */
export const lessMotion = () => pref !== 'full' && window.matchMedia('(prefers-reduced-motion: reduce)').matches
