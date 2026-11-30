// POST /auth/login answers ok false only with the two-step code step (twofa). Any other ok false is not a session: the sign-in
// page shows an error and stays, it never opens the app as if signed in.
import { describe, expect, it } from 'vitest'
import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'

describe('sign-in answer without a session', () => {
  it('ok false without twofa: an error, still on the sign-in page', async () => {
    server.use(http.post('*/api/v1/auth/login', () => HttpResponse.json({ ok: false })))
    const u = userEvent.setup()
    renderApp('/login', { role: null })
    await u.type(await screen.findByLabelText('Email'), 'ann@acme.example')
    await u.type(screen.getByLabelText('Password'), 'the-right-password')
    await u.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByText('Something went wrong. Try again in a few minutes.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeInTheDocument()
    expect(screen.queryByLabelText(/code/i)).not.toBeInTheDocument()
  })
})
