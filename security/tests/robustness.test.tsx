// @vitest-environment jsdom
// Round 2 regression tests: non-security correctness/robustness bugs found by
// line-by-line review (loading race, stale autocomplete, mislabelled fallback,
// unsupported timezone mapping, silent storage loss, modal focus management).
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import App from '../../src/App'
import { TZ_COUNTRY, isSupportedCountry } from '../../src/countries'
import { consumeStorageIssues } from '../../src/security'

const liveTitle = {
  id: 'tmlive1',
  name: 'Live Title',
  year: '2024',
  type: 'movie',
  posterUrl: '/poster/123/{profile}/.{format}',
  rating: 8.5,
  overview: 'desc',
  offers: [{ provider: 'Netflix', kind: 'stream', monetization: 'FLATRATE', url: 'https://www.netflix.com/title/1' }],
}

function envelope(results: unknown[]) {
  return new Response(JSON.stringify({ source: 'justwatch-live', country: 'LB', results }), { status: 200 })
}

function deferred<T>() {
  let resolve!: (value: T) => void
  let reject!: (reason?: unknown) => void
  const promise = new Promise<T>((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

describe('Round 2 bug-fix regressions', () => {
  beforeEach(() => {
    localStorage.clear()
    consumeStorageIssues()
  })
  afterEach(() => {
    cleanup()
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
    vi.useRealTimers()
  })

  it('timezone map only maps to supported JustWatch countries (Asia/Shanghai no longer CN)', () => {
    for (const [tz, code] of Object.entries(TZ_COUNTRY)) {
      expect(isSupportedCountry(code), `${tz} -> ${code}`).toBe(true)
    }
    expect(TZ_COUNTRY['Asia/Shanghai']).toBe('HK')
  })

  it('clearing a pending search clears the skeleton and ignores the stale response', async () => {
    const pendingSearch = deferred<Response>()
    const fetchMock = vi.fn(async (input: any) => {
      const url = new URL(String(input), 'https://app.example')
      if (url.searchParams.get('popular') === '1') return envelope([liveTitle])
      if (url.searchParams.get('suggest') === '1') return envelope([])
      if (url.searchParams.get('q') === 'abc') return pendingSearch.promise
      return envelope([])
    })
    vi.stubGlobal('fetch', fetchMock)
    const { container } = render(<App />)
    await screen.findByRole('heading', { name: 'Live Title' })
    await waitFor(() => expect(container.querySelector('.grid[aria-busy="true"]')).toBeNull())

    const input = screen.getByRole('combobox', { name: 'Search titles' }) as HTMLInputElement
    fireEvent.change(input, { target: { value: 'abc' } })
    expect(screen.getByRole('heading', { name: /Results for “abc”/ })).toBeTruthy()
    expect(container.querySelector('.grid[aria-busy="true"]')).not.toBeNull()
    await waitFor(
      () => expect(fetchMock.mock.calls.some((c) => String(c[0]).includes('q=abc') && !String(c[0]).includes('suggest=1'))).toBe(true),
      { timeout: 1500 },
    )

    fireEvent.change(input, { target: { value: '' } })
    await waitFor(() => expect(container.querySelector('.grid[aria-busy="true"]')).toBeNull())
    expect(screen.getByRole('heading', { name: 'Trending this week' })).toBeTruthy()

    await act(async () => {
      pendingSearch.resolve(
        envelope([{ ...liveTitle, id: 'tmstale', name: 'Stale Result' }]),
      )
      await Promise.resolve()
    })
    expect(screen.queryByRole('heading', { name: 'Stale Result' })).toBeNull()
    expect(screen.getByRole('heading', { name: 'Trending this week' })).toBeTruthy()
  })

  it('an in-flight autocomplete response cannot reopen the listbox after the query is cleared', async () => {
    const pendingSuggest = deferred<Response>()
    const fetchMock = vi.fn(async (input: any) => {
      const url = new URL(String(input), 'https://app.example')
      if (url.searchParams.get('popular') === '1') return envelope([])
      if (url.searchParams.get('suggest') === '1') return pendingSuggest.promise
      return envelope([])
    })
    vi.stubGlobal('fetch', fetchMock)
    render(<App />)
    await waitFor(() => expect(fetchMock.mock.calls.some((c) => String(c[0]).includes('popular=1'))).toBe(true))
    const input = screen.getByRole('combobox', { name: 'Search titles' }) as HTMLInputElement
    fireEvent.change(input, { target: { value: 'in' } })
    await waitFor(() => expect(fetchMock.mock.calls.some((c) => String(c[0]).includes('suggest=1'))).toBe(true), { timeout: 1500 })

    fireEvent.change(input, { target: { value: '' } })
    expect(screen.queryByRole('listbox', { name: 'Search suggestions' })).toBeNull()
    await act(async () => {
      pendingSuggest.resolve(
        envelope([
          { id: 'tm1', name: 'Interstellar', year: '2014', type: 'movie', posterUrl: '/poster/9/{profile}/.{format}', rating: 8.7 },
        ]),
      )
      await Promise.resolve()
    })
    expect(screen.queryByRole('listbox', { name: 'Search suggestions' })).toBeNull()
    expect(screen.queryByText('Interstellar')).toBeNull()
  })

  it('search fallback while trending is live does not keep a catalog notice after clearing the query', async () => {
    const fetchMock = vi.fn(async (input: any) => {
      const url = new URL(String(input), 'https://app.example')
      if (url.searchParams.get('popular') === '1') return envelope([liveTitle])
      if (url.searchParams.get('suggest') === '1') return envelope([])
      if (url.searchParams.get('q')) return new Response('down', { status: 500 })
      return new Response('no catalog', { status: 404 })
    })
    vi.stubGlobal('fetch', fetchMock)
    render(<App />)
    await screen.findByRole('heading', { name: 'Live Title' })
    const input = screen.getByRole('combobox', { name: 'Search titles' }) as HTMLInputElement
    fireEvent.change(input, { target: { value: 'zzz' } })
    expect(screen.getByRole('heading', { name: /Results for “zzz”/ })).toBeTruthy()
    expect(await screen.findByText(/Live search unavailable here — showing catalog results/)).toBeTruthy()
    expect(screen.queryByRole('heading', { name: 'Live Title' })).toBeNull()

    fireEvent.change(input, { target: { value: '' } })
    await waitFor(() => expect(screen.queryByText(/Live search unavailable here — showing catalog results/)).toBeNull())
    expect(screen.getByRole('heading', { name: 'Trending this week' })).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'Live Title' })).toBeTruthy()

    // Starting a new search must not resurrect the previous search's stale
    // catalog source while the new live request is still pending.
    const pendingNew = deferred<Response>()
    fetchMock.mockImplementation(async (input: any) => {
      const url = new URL(String(input), 'https://app.example')
      if (url.searchParams.get('suggest') === '1') return envelope([])
      if (url.searchParams.get('q') === 'new') return pendingNew.promise
      return envelope([liveTitle])
    })
    fireEvent.change(input, { target: { value: 'new' } })
    expect(screen.queryByText(/Live search unavailable here — showing catalog results/)).toBeNull()
    await waitFor(
      () => expect(fetchMock.mock.calls.some((c) => String(c[0]).includes('q=new') && !String(c[0]).includes('suggest=1'))).toBe(true),
      { timeout: 1500 },
    )
    expect(screen.queryByText(/Live search unavailable here — showing catalog results/)).toBeNull()
    await act(async () => {
      pendingNew.resolve(envelope([{ ...liveTitle, id: 'tmnew', name: 'New Live Result' }]))
      await Promise.resolve()
    })
    expect(await screen.findByRole('heading', { name: 'New Live Result' })).toBeTruthy()
    expect(screen.queryByText(/Live search unavailable here — showing catalog results/)).toBeNull()
  })

  it('surfaces a health notice when saved localStorage data was corrupt and resets it safely', async () => {
    localStorage.setItem('onescreen.watchlist.v2', '{bad json')
    localStorage.setItem('onescreen.services', '"not-an-array"')
    localStorage.setItem('onescreen.country', '"__proto__"')
    vi.stubGlobal('fetch', vi.fn(async () => envelope([])))
    render(<App />)
    expect(await screen.findByText(/Some saved browser data was invalid or unavailable and has been reset safely/)).toBeTruthy()
    expect(screen.getByText('Nothing saved yet. Use the bookmark on any title to build your list.')).toBeTruthy()
    expect(screen.getByText(/3 of \d+/)).toBeTruthy()
    const countryButton = screen.getByRole('button', { name: /Country for availability/ })
    expect(countryButton.getAttribute('aria-label')).not.toContain('__proto__')
  })

  it('warns when browser storage writes fail (quota/unavailable) instead of failing silently', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => envelope([])))
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('QuotaExceededError')
    })
    render(<App />)
    expect(await screen.findByText(/Browser storage is unavailable; changes will last for this session only/)).toBeTruthy()
  })

  it('Detail dialog focuses Close on open, closes on Escape and restores focus to its opener', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => envelope([liveTitle])))
    render(<App />)
    const cardHeading = await screen.findByRole('heading', { name: 'Live Title' })
    const card = cardHeading.closest('article')!
    const opener = within(card).getAllByRole('button', { name: /Where to watch Live Title/ })[0]
    opener.focus()
    fireEvent.click(opener)
    const dialog = await screen.findByRole('dialog')
    expect(document.activeElement).toBe(within(dialog).getByRole('button', { name: 'Close' }))
    fireEvent.keyDown(window, { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(document.activeElement).toBe(opener)
  })

  it('Pick for me does not immediately repeat the same title and is disabled for an empty watchlist', async () => {
    const titles = [
      { id: 'tm1', mediaType: 'movie', name: 'Alpha', year: '2020', overview: '', posterUrl: null, rating: 7, offers: { LB: [{ providerName: 'Netflix', kind: 'stream', url: 'https://www.netflix.com/1' }] } },
      { id: 'tm2', mediaType: 'movie', name: 'Beta', year: '2021', overview: '', posterUrl: null, rating: 8, offers: { LB: [{ providerName: 'Netflix', kind: 'stream', url: 'https://www.netflix.com/2' }] } },
    ]
    localStorage.setItem('onescreen.watchlist.v2', JSON.stringify(titles))
    vi.stubGlobal('fetch', vi.fn(async () => envelope([])))
    vi.spyOn(Math, 'random').mockReturnValue(0.5)
    render(<App />)
    const watchlist = screen.getByRole('region', { name: 'Watchlist' })
    const pick = within(watchlist).getByRole('button', { name: /Pick for me/ })
    fireEvent.click(pick)
    expect(watchlist.querySelector('.picked strong')?.textContent).toBe('Beta')
    fireEvent.click(pick)
    expect(watchlist.querySelector('.picked strong')?.textContent).toBe('Alpha')
    cleanup()
    localStorage.clear()
    vi.stubGlobal('fetch', vi.fn(async () => envelope([])))
    render(<App />)
    expect((within(screen.getByRole('region', { name: 'Watchlist' })).getByRole('button', { name: /Pick for me/ }) as HTMLButtonElement).disabled).toBe(true)
  })
})
