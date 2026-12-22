// The lazy guard: a page's code is here before the page is drawn. React holds a Suspense fallback it has drawn for about 300 ms,
// however fast the file behind it arrives, so a page or section drawn through React.lazy flashes a grey skeleton on its first visit.
//  - a Settings section names its file (`load`), which the settings route reads before the section opens;
//  - a page is a route with `lazy`, which the router reads before the page changes;
//  - a part of a page (a tab, a panel of another module, a dialog) is a loadedPart, which waits without Suspense.
// So no file calls React.lazy. A named exception is listed in ALLOWED with why it stays; an entry no longer used fails too.
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { features, settingsSections } from '@/app/feature'

const SRC = resolve(process.cwd(), 'src') // vitest runs from web/

const ALLOWED: Record<string, string> = {
  'app/router.tsx': 'the component gallery, in development builds only',
  'features/ai/index.tsx': 'the AI settings and panels: to move to load and loadedPart',
  'features/ai/AiSettings.tsx': 'the advanced tab: to move to loadedPart',
  'features/ai/parts.tsx': 'the connection dialog: to move to loadedPart',
}

/** Whether a source takes `lazy` from React, by name or through the namespace (a route's own `lazy:` property is another thing). */
export const usesReactLazy = (text: string) =>
  /import\s+(?:\w+\s*,\s*)?\{[^}]*\blazy\b[^}]*\}\s*from\s*'react'/.test(text) || /\bReact\.lazy\(/.test(text)

describe('lazy guard', () => {
  it('finds React.lazy, and leaves a lazy route alone', () => {
    expect(usesReactLazy("import { lazy, Suspense } from 'react'")).toBe(true)
    expect(usesReactLazy("import React, { useState,\n  lazy } from 'react'")).toBe(true)
    expect(usesReactLazy('const P = React.lazy(() => import("./P"))')).toBe(true)
    expect(usesReactLazy("import { useState } from 'react'\nconst r = { path: 'x', lazy: () => import('./X') }")).toBe(false)
  })

  it('no page, section or part is drawn through React.lazy', () => {
    const found = (readdirSync(SRC, { recursive: true, encoding: 'utf8' }))
      .filter((f) => /\.tsx?$/.test(f) && !/\.test\.tsx?$/.test(f))
      .filter((f) => usesReactLazy(readFileSync(join(SRC, f), 'utf8')))
      .map((f) => relative(SRC, join(SRC, f)).split('\\').join('/')).sort()
    expect(found, 'use the route\'s lazy, the section\'s load, or loadedPart').toEqual(Object.keys(ALLOWED).sort())
  })

  it('every Settings section names its file, unless it opens a page elsewhere or is drawn from code already here', () => {
    const own = settingsSections.filter((s) => !s.load && !s.to).map((s) => s.id).sort()
    // ai: see ALLOWED; channels, siem: in the first bundle, so there is nothing to wait for
    expect(own).toEqual(['ai', 'channels', 'siem'])
    expect(features.length).toBeGreaterThan(5)
  })
})
