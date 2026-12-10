// A failure always reads as a sentence: the box's own words, what a lost connection means, a status without a body in plain words.
import { describe, expect, it } from 'vitest'
import { http, HttpResponse } from 'msw'
import { server } from '@/test/server'
import { api, ApiError } from './api'
import { errorText, UserError } from './errorText'

describe('errorText', () => {
  it('says the box\'s own sentence when it sent one', () => {
    expect(errorText(new ApiError(409, 'in_use', 'The channel is used by 2 rules.'))).toBe('The channel is used by 2 rules.')
  })

  it('turns a request that never reached the box into a sentence, whatever the browser calls it', () => {
    for (const m of ['Failed to fetch', 'NetworkError when attempting to fetch resource.', 'Load failed']) {
      expect(errorText(new TypeError(m))).toBe('The box did not answer. Check the connection to it and try again.')
    }
  })

  it('never shows a program error\'s words; keeps a sentence the app wrote for the person', () => {
    expect(errorText(new TypeError("Cannot read properties of undefined (reading 'id')"))).toBe('Something went wrong. Try again in a few minutes.')
    expect(errorText(new Error('unchecked placeholder ip'))).toBe('Something went wrong. Try again in a few minutes.')
    expect(errorText(new UserError('Every 5 minutes is the shortest interval.'))).toBe('Every 5 minutes is the shortest interval.')
    expect(errorText('Added 2 of 5, then it stopped.')).toBe('Added 2 of 5, then it stopped.')
    expect(errorText(undefined)).toBe('Something went wrong. Try again in a few minutes.')
  })

  it('a status the box sent without a body reads as a sentence with its code, never a bare "HTTP 502"', async () => {
    const at = (status: number) => {
      server.use(http.get('*/api/v1/x', () => new HttpResponse('<html>Bad gateway</html>', { status, headers: { 'Content-Type': 'text/html' } })))
      return api.get('/x').then(() => '', errorText)
    }
    expect(await at(502)).toBe('The box did not answer in time (HTTP 502). It may be restarting: try again in a minute.')
    expect(await at(500)).toBe('The box hit an error (HTTP 500). Try again in a few minutes.')
    expect(await at(413)).toBe('Too large for the box to accept (HTTP 413).')
    expect(await at(418)).toBe('The box refused this request (HTTP 418).')
    expect(await at(403)).toBe("You don't have access to this")
  })
})
