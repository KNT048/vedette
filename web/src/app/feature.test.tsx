import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { createMemoryRouter, RouterProvider } from 'react-router'
import { describe, expect, it } from 'vitest'
import { loadedPart } from '@/components/common/loadedPart'
import { settingsSections } from './feature'
import { feature as core } from '@/features/core'

type Mod = { default: () => React.ReactNode }
const later = () => { let done!: (m: Mod) => void; const file = new Promise<Mod>((r) => { done = r }); return { file, done } }

describe('a Settings section loads before it opens', () => {
  it('the settings route waits for the file of any section a feature declares', async () => {
    const route = core.routes.find((r) => r.path === 'settings')!.children!.find((r) => r.path === ':section')!
    const { file, done } = later()
    const Page = () => <p>the section</p>
    settingsSections.push({ id: 'probe', label: 'core:settings.general', group: 'system', module: 'core', minRole: 'viewer', order: 999, load: () => file })
    try {
      const router = createMemoryRouter([{ path: '/', element: <p>the page before</p> }, { path: '/settings/:section', loader: route.loader, element: <p>open</p> }])
      render(<RouterProvider router={router} />)
      act(() => { void router.navigate('/settings/probe') })
      await waitFor(() => expect(router.state.navigation.state).toBe('loading'))
      expect(screen.getByText('the page before')).toBeInTheDocument() // the page left stays; no skeleton takes its place
      await act(async () => { done({ default: Page }); await file })
      expect(await screen.findByText('open')).toBeInTheDocument()
      expect(Object.values(router.state.loaderData)).toContain(Page)
    } finally { settingsSections.pop() }
  })
})

describe('loadedPart', () => {
  it('draws the part as soon as its file is here, and at once the next time', async () => {
    const { file, done } = later()
    const Part = loadedPart(() => file)
    const first = render(<Part />)
    expect(screen.getByRole('status')).toBeInTheDocument()
    await act(async () => { done({ default: () => <p>the part</p> }); await file })
    expect(screen.getByText('the part')).toBeInTheDocument() // no 300 ms hold, as a Suspense fallback has
    first.unmount()
    render(<Part />)
    expect(screen.getByText('the part')).toBeInTheDocument()
    expect(screen.queryByRole('status')).toBeNull()
  })

  it('a file that cannot be read goes to the error page, and is asked for again after', async () => {
    let asked = 0
    const Part = loadedPart(async () => { if (++asked === 1) throw new Error('offline'); return { default: () => <p>the part</p> } })
    const router = createMemoryRouter([{ path: '/', element: <Part />, errorElement: <button onClick={() => { void router.navigate('/again') }}>retry</button> }, { path: '/again', element: <Part /> }])
    render(<RouterProvider router={router} />)
    fireEvent.click(await screen.findByRole('button', { name: 'retry' }))
    expect(await screen.findByText('the part')).toBeInTheDocument()
  })
})
