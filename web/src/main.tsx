import './lib/zodConfig' // first: before any schema parses (issue #201)
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import './lib/i18n'
import { initTheme } from './lib/theme'
import { initMotion } from './lib/motion'
import { installClientErrors } from './lib/clientErrors'
import { App } from './app/App'
import { DEMO } from './demo/demo'

// After the box updates, an open tab still points at an old chunk that was replaced → reload the page (at most once per 10 s, to avoid a loop).
window.addEventListener('vite:preloadError', (e) => {
  try {
    if (Date.now() - Number(sessionStorage.getItem('vedette-reload') ?? 0) < 10_000) return
    sessionStorage.setItem('vedette-reload', String(Date.now()))
  } catch { return }
  e.preventDefault()
  location.reload()
})

installClientErrors()

async function start() {
  // /api/v1 is answered by MSW, except modules in VITE_API_REAL (they go to the Go backend through the Vite proxy).
  // VITE_API_MOCK=off = every module is real: MSW does not run.
  if (import.meta.env.VITE_API_MOCK !== 'off') {
    try {
      const { worker } = await import('./mocks/browser')
      if (DEMO) (await import('./demo/mocks')).prepareDemo(worker)
      // BASE_URL: the demo is served below a path (https://<owner>.github.io/vedette/), and so is its worker script.
      await worker.start({ onUnhandledFrame: 'bypass', quiet: true, serviceWorker: { url: `${import.meta.env.BASE_URL}mockServiceWorker.js` } })
    } catch (err) {
      console.error('The preview could not start its sample-data worker:', err) // the cause stays in the console: a blocked worker and a broken mock look the same on the page
      // No service worker (a private window, a browser that blocks it) and the preview cannot run: say so instead of showing a blank page.
      const p = document.createElement('p')
      p.style.cssText = 'max-width:36rem;margin:4rem auto;padding:0 1rem;font:16px/1.5 system-ui,sans-serif'
      p.textContent = 'This preview needs a service worker to serve its sample data, and this browser blocked it. Open the page in a normal (not private) window, or allow service workers for this site, then reload.'
      document.getElementById('root')!.replaceChildren(p)
      return
    }
  }
  initTheme()
  initMotion()
  createRoot(document.getElementById('root')!).render(<StrictMode><App /></StrictMode>)
}

void start()
