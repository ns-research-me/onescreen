// @vitest-environment jsdom
// Round 4 formal state verification: search lifecycle, data-source mode and
// boot matrices. Pure transition model properties + App integration tests.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import * as fc from 'fast-check'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { webcrypto } from 'node:crypto'
import { Blob as NodeBlob } from 'node:buffer'
import { DecompressionStream as NodeDecompressionStream } from 'node:stream/web'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import App from '../../src/App'
import { __resetCatalogCacheForTests } from '../../src/catalog'
import { consumeStorageIssues } from '../../src/security'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const manifestText = readFileSync(join(ROOT, 'public/catalog/manifest.json'), 'utf8')
const catalogBin = readFileSync(join(ROOT, 'public/catalog/catalog.bin'))

const liveTitle = {
  id: 'tmlive1',
  name: 'State Machine Title',
  year: '2024',
  type: 'movie',
  posterUrl: '/poster/1/{profile}/.{format}',
  rating: 8.1,
  overview: 'desc',
  offers: [{ provider: 'Netflix', kind: 'stream', monetization: 'FLATRATE', url: 'https://www.netflix.com/title/1' }],
}
function envelope(results: unknown[]) {
  return new Response(JSON.stringify({ source: 'justwatch-live', country: 'LB', results }), { status: 200 })
}

// ---- Formal search-lifecycle model (mirrors the tested App transitions) ----
type SearchState =
  | 'idle'
  | 'typing_pending'
  | 'loading_live'
  | 'live_results'
  | 'live_empty'
  | 'catalog_results'
  | 'catalog_unavailable'
  | 'detail_open'
type SearchEvent =
  | 'TYPE_NONEMPTY'
  | 'CLEAR'
  | 'DEBOUNCE'
  | 'LIVE_OK_NONEMPTY'
  | 'LIVE_OK_EMPTY'
  | 'LIVE_FAIL'
  | 'CATALOG_OK_MATCH'
  | 'CATALOG_OK_EMPTY'
  | 'CATALOG_FAIL'
  | 'COUNTRY_CHANGE'
  | 'OPEN_TITLE'
  | 'CLOSE_TITLE'

function reduceSearch(state: SearchState, event: SearchEvent): SearchState {
  if (event === 'CLEAR') return 'idle'
  if (event === 'TYPE_NONEMPTY') return 'typing_pending'
  if (event === 'COUNTRY_CHANGE') return 'typing_pending'
  switch (state) {
    case 'idle':
      return 'idle'
    case 'typing_pending':
      if (event === 'DEBOUNCE') return 'loading_live'
      return state
    case 'loading_live':
      if (event === 'LIVE_OK_NONEMPTY') return 'live_results'
      if (event === 'LIVE_OK_EMPTY') return 'live_empty'
      if (event === 'LIVE_FAIL') return 'catalog_unavailable'
      return state
    case 'live_results':
      if (event === 'OPEN_TITLE') return 'detail_open'
      return state
    case 'live_empty':
      return state
    case 'catalog_results':
      if (event === 'OPEN_TITLE') return 'detail_open'
      return state
    case 'catalog_unavailable':
      if (event === 'CATALOG_OK_MATCH') return 'catalog_results'
      if (event === 'CATALOG_OK_EMPTY') return 'live_empty'
      if (event === 'CATALOG_FAIL') return 'catalog_unavailable'
      return state
    case 'detail_open':
      if (event === 'CLOSE_TITLE') return 'live_results'
      return state
    default:
      throw new Error(`undefined state ${String(state)}`)
  }
}

const EVENTS: SearchEvent[] = ['TYPE_NONEMPTY', 'CLEAR', 'DEBOUNCE', 'LIVE_OK_NONEMPTY', 'LIVE_OK_EMPTY', 'LIVE_FAIL', 'CATALOG_OK_MATCH', 'CATALOG_OK_EMPTY', 'CATALOG_FAIL', 'COUNTRY_CHANGE', 'OPEN_TITLE', 'CLOSE_TITLE']
const STATES: SearchState[] = ['idle', 'typing_pending', 'loading_live', 'live_results', 'live_empty', 'catalog_results', 'catalog_unavailable', 'detail_open']

describe('state×event model properties', () => {
  it('every state×event cell resolves to a defined state; all states are reachable from idle', () => {
    for (const s of STATES) for (const e of EVENTS) expect(STATES).toContain(reduceSearch(s, e))
    const reachable = new Set<SearchState>(['idle'])
    let changed = true
    while (changed) {
      changed = false
      for (const s of [...reachable]) for (const e of EVENTS) {
        const next = reduceSearch(s, e)
        if (!reachable.has(next)) { reachable.add(next); changed = true }
      }
    }
    expect([...reachable].sort()).toEqual([...STATES].sort())
  })

  it('fast-check: arbitrary event sequences never reach an undefined state', () => {
    fc.assert(
      fc.property(fc.array(fc.constantFrom(...EVENTS), { maxLength: 80 }), (events) => {
        let state: SearchState = 'idle'
        for (const e of events) {
          state = reduceSearch(state, e)
          expect(STATES).toContain(state)
        }
      }),
      { numRuns: 300, seed: 20261225 },
    )
  })
})

function enableCatalogRuntime() {
  if (typeof (globalThis as any).Blob?.prototype?.stream !== 'function') vi.stubGlobal('Blob', NodeBlob)
  if (!(globalThis as any).DecompressionStream) (globalThis as any).DecompressionStream = NodeDecompressionStream
  if (!(globalThis as any).crypto?.subtle) vi.stubGlobal('crypto', webcrypto)
}

describe('App state×event integration reachability', () => {
  beforeEach(() => {
    localStorage.clear()
    consumeStorageIssues()
    __resetCatalogCacheForTests()
  })
  afterEach(() => {
    cleanup()
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it('boot → typing_pending → loading_live → live_results → detail_open → detail closed', async () => {
    let resolveSearch!: (r: Response) => void
    const pending = new Promise<Response>((res) => (resolveSearch = res))
    const fetchMock = vi.fn(async (input: any) => {
      const u = new URL(String(input), 'https://app.example')
      if (u.searchParams.get('popular') === '1') return envelope([liveTitle])
      if (u.searchParams.get('suggest') === '1') return envelope([])
      return pending
    })
    vi.stubGlobal('fetch', fetchMock)
    const { container } = render(<App />)
    await screen.findByRole('heading', { name: 'State Machine Title' })
    await waitFor(() => expect(container.querySelector('.grid[aria-busy="true"]')).toBeNull())
    const input = screen.getByRole('combobox', { name: 'Search titles' })
    fireEvent.change(input, { target: { value: 'matrix' } })
    expect(screen.getByRole('heading', { name: /Results for “matrix”/ })).toBeTruthy()
    expect(container.querySelector('.grid[aria-busy="true"]')).not.toBeNull()
    await waitFor(() => expect(fetchMock.mock.calls.some((c) => String(c[0]).includes('q=matrix'))).toBe(true), { timeout: 1500 })
    resolveSearch(envelope([{ ...liveTitle, id: 'tmres', name: 'Matrix Result' }]))
    const resultHeading = await screen.findByRole('heading', { name: 'Matrix Result' })
    const card = resultHeading.closest('article')!
    fireEvent.click(within(card).getAllByRole('button', { name: /Where to watch Matrix Result/ })[0])
    expect(await screen.findByRole('dialog')).toBeTruthy()
    fireEvent.keyDown(window, { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })

  it('live failure → catalog_unavailable → catalog_results using the real verified snapshot (Pages path)', async () => {
    enableCatalogRuntime()
    let failLive = true
    const fetchMock = vi.fn(async (input: any) => {
      const u = String(input)
      if (u.endsWith('/catalog/manifest.json')) return new Response(manifestText, { status: 200 })
      if (u.endsWith('/catalog/catalog.bin')) return new Response(catalogBin, { status: 200 })
      if (u.includes('/api/search') && failLive) return new Response('offline', { status: 503 })
      return envelope([])
    })
    vi.stubGlobal('fetch', fetchMock)
    render(<App />)
    await waitFor(() => expect(screen.getByText(/Live search unavailable here — showing catalog results/)).toBeTruthy(), { timeout: 3000 })
    const input = screen.getByRole('combobox', { name: 'Search titles' })
    // Catalog is loaded; popular fallback fills trending from the snapshot.
    await waitFor(() => expect(document.querySelectorAll('article.card').length).toBeGreaterThan(0), { timeout: 3000 })
    fireEvent.change(input, { target: { value: 'Interstellar' } })
    expect(screen.getByRole('heading', { name: /Results for “Interstellar”/ })).toBeTruthy()
    const results = await screen.findAllByRole('heading', { name: 'Interstellar' }, { timeout: 3000 })
    expect(results.length).toBeGreaterThan(0)
  }, 15000)

  it('live success with zero results reaches live_empty and shows the no-results state (not trending)', async () => {
    const fetchMock = vi.fn(async (input: any) => {
      const u = new URL(String(input), 'https://app.example')
      if (u.searchParams.get('popular') === '1') return envelope([liveTitle])
      return envelope([])
    })
    vi.stubGlobal('fetch', fetchMock)
    render(<App />)
    await screen.findByRole('heading', { name: 'State Machine Title' })
    fireEvent.change(screen.getByRole('combobox', { name: 'Search titles' }), { target: { value: 'zzzz' } })
    expect(await screen.findByText(/No results for “zzzz”/)).toBeTruthy()
    expect(screen.queryByRole('heading', { name: 'State Machine Title' })).toBeNull()
    expect(screen.getByRole('heading', { name: /Results for “zzzz”/ })).toBeTruthy()
  })

  it('catalog_unavailable when both live and catalog fail shows an error notice and never crashes', async () => {
    const fetchMock = vi.fn(async (input: any) => {
      const u = String(input)
      if (u.includes('/api/search')) return new Response('offline', { status: 503 })
      return new Response('missing', { status: 404 })
    })
    vi.stubGlobal('fetch', fetchMock)
    render(<App />)
    expect(await screen.findByRole('alert')).toBeTruthy()
    expect(screen.getByRole('alert').textContent).toMatch(/Could not load the catalog/)
    expect(screen.getByText(/Live search unavailable here — showing catalog results/)).toBeTruthy()
  })
})
