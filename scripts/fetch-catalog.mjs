#!/usr/bin/env node
/**
 * Fetches a popular-title catalog from JustWatch's public GraphQL API and
 * writes an integrity-pinned gzip snapshot (catalog.bin + manifest.json +
 * src/catalogMeta.generated.json) for the static fallback.
 *
 * Usage: node scripts/fetch-catalog.mjs [popularCount]
 *
 * Security properties:
 *  - target count is validated before any network call;
 *  - every upstream string/URL goes through shared/security.js (https-only
 *    provider allowlist, canonical poster ids, bounded text);
 *  - upstream body reads are size-capped and time-limited;
 *  - output is serialized + written atomically, so a failed/partial run
 *    leaves the previous snapshot intact.
 */
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  MAX_ID_LENGTH,
  MAX_PROVIDER_LENGTH,
  MAX_TITLE_LENGTH,
  MAX_UPSTREAM_RESPONSE_BYTES,
  readJsonLimited,
  sanitizeId,
  sanitizeProviderUrl,
  sanitizeRating,
  sanitizeText,
  sanitizeYear,
} from '../shared/security.js'
import { CATALOG_COUNTRIES } from '../shared/catalog-schema.js'
import { serializeCatalog, writeCatalogAtomic } from './lib/catalog-format.mjs'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const OUT_DIR = join(ROOT, 'public', 'catalog')
const GENERATED_META_PATH = join(ROOT, 'src', 'catalogMeta.generated.json')
const JUSTWATCH_URL = 'https://apis.justwatch.com/graphql'
const COUNTRY = 'LB'
const COUNTRIES = CATALOG_COUNTRIES
const PAGE = 100
const MAX_POPULAR_TARGET = 5000
const MAX_PAGES = 100
const MAX_RAW_OFFERS = 80
const REQUEST_TIMEOUT_MS = 30_000

const FIELDS = `
  id objectType
  content(country: ${COUNTRY}, language: en) {
    title originalReleaseYear shortDescription posterUrl
    scoring { imdbScore tmdbScore }
  }
  ${COUNTRIES.map((c) => `${c.toLowerCase()}: offers(country: ${c}, platform: WEB) {
    monetizationType standardWebURL
    package { packageId clearName shortName }
  }`).join('\n  ')}`

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

function parseTarget(arg) {
  if (arg === undefined) return 1600
  if (!/^\d{1,4}$/.test(arg)) throw new Error(`popularCount must be an integer between 1 and ${MAX_POPULAR_TARGET}`)
  const n = Number(arg)
  if (!Number.isInteger(n) || n < 1 || n > MAX_POPULAR_TARGET) {
    throw new Error(`popularCount must be an integer between 1 and ${MAX_POPULAR_TARGET}`)
  }
  return n
}

async function gql(query, variables = {}) {
  for (let attempt = 0; attempt < 4; attempt++) {
    const res = await fetch(JUSTWATCH_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': 'Mozilla/5.0' },
      body: JSON.stringify({ query, variables }),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    })
    if (res.status === 429 || res.status >= 500) {
      if (attempt === 3) throw new Error(`JustWatch responded ${res.status}`)
      try {
        await res.body?.cancel?.()
      } catch {
        /* ignore */
      }
      await sleep(2000 * (attempt + 1))
      continue
    }
    if (!res.ok) {
      try {
        await res.body?.cancel?.()
      } catch {
        /* ignore */
      }
      throw new Error(`JustWatch responded ${res.status}`)
    }
    const json = await readJsonLimited(res, MAX_UPSTREAM_RESPONSE_BYTES)
    if (!json || typeof json !== 'object' || Array.isArray(json)) throw new Error('JustWatch returned an invalid payload')
    if (json.errors) throw new Error('JustWatch returned GraphQL errors')
    if (!json.data || typeof json.data !== 'object' || Array.isArray(json.data)) {
      throw new Error('JustWatch returned an invalid payload')
    }
    return json.data
  }
  throw new Error('JustWatch request failed after retries')
}

async function fetchPopular(target) {
  const nodes = []
  let after = null
  for (let page = 0; page < MAX_PAGES && nodes.length < target; page++) {
    const data = await gql(
      `query($after: String) {
        popularTitles(country: ${COUNTRY}, first: ${PAGE}, after: $after) {
          edges { node { ${FIELDS} } }
          pageInfo { hasNextPage endCursor }
        }
      }`,
      { after },
    )
    const popular = data?.popularTitles
    if (!popular || !Array.isArray(popular.edges)) throw new Error('JustWatch popularTitles shape changed')
    nodes.push(...popular.edges.map((e) => e?.node).filter(Boolean))
    console.log(`popular: ${nodes.length}`)
    const pageInfo = popular.pageInfo
    if (!pageInfo || !pageInfo.hasNextPage || pageInfo.endCursor === after) break
    after = pageInfo.endCursor
    await sleep(350)
  }
  return nodes.slice(0, target)
}

// Famous titles people search for even if they are not trending in LB right now.
const SEED = [
  'Interstellar', 'Inception', 'The Dark Knight', 'Pulp Fiction', 'The Shawshank Redemption',
  'Forrest Gump', 'The Matrix', 'Titanic', 'Avatar', 'Avengers: Endgame', 'Iron Man',
  'Spider-Man: No Way Home', 'Joker', 'Parasite', 'Coco', 'Toy Story', 'Finding Nemo',
  'The Lion King', 'Frozen', 'Shrek', 'Harry Potter and the Philosopher\'s Stone',
  'The Lord of the Rings: The Fellowship of the Ring', 'Star Wars: Episode IV - A New Hope',
  'Dune', 'Dune: Part Two', 'Oppenheimer', 'Barbie', 'John Wick', 'John Wick: Chapter 4',
  'Top Gun: Maverick', 'The Batman', 'Deadpool', 'Guardians of the Galaxy', 'Thor: Ragnarok',
  'Black Panther', 'Doctor Strange', 'The Hunger Games', 'Twilight', 'The Notebook',
  'La La Land', 'Whiplash', 'Spirited Away', 'Your Name', 'Chernobyl', 'Breaking Bad',
  'Game of Thrones', 'Stranger Things', 'Wednesday', 'Money Heist', 'The Witcher',
  'The Mandalorian', 'Loki', 'WandaVision', 'The Last of Us', 'House of the Dragon',
  'The Boys', 'Fallout', 'Severance', 'Ted Lasso', 'The Office', 'Friends', 'Sherlock',
  'True Detective', 'Fargo', 'Peaky Blinders', 'Narcos', 'Dark', 'Squid Game', 'The Crown',
  'Black Mirror', 'Rick and Morty', 'Arcane', 'Attack on Titan', 'Death Note', 'One Piece',
  'The Simpsons', 'South Park', 'Better Call Saul', 'The Sopranos', 'Mad Men', 'Succession',
  'Fleabag', 'The Bear', 'The Pitt', 'Shogun', 'True Blood', 'Dexter', 'Prison Break', 'Lost', 'Vikings',
  'The Walking Dead', 'Grey\'s Anatomy', 'How I Met Your Mother', 'Brooklyn Nine-Nine',
  'Modern Family', 'The Big Bang Theory', 'Young Sheldon', 'Cobra Kai', 'Emily in Paris',
  'Bridgerton', 'You', 'Outer Banks', 'Never Have I Ever', 'Heartstopper', 'Lupin',
  'The Queen\'s Gambit', 'Godless', 'Mindhunter', 'Ozark', 'Homeland', 'Billions',
  'The Marvelous Mrs. Maisel', 'Fargo', 'Westworld', 'His Dark Materials', 'Andor',
  'Obi-Wan Kenobi', 'Ahsoka', 'The Penguin', 'True Detective: Night Country', 'Slow Horses',
  'The Pitt', 'Adolescence', 'Silo', 'Foundation', 'For All Mankind', 'Shrinking',
  'Gladiator', 'Gladiator II', 'The Godfather', 'Goodfellas', 'Fight Club', 'Se7en',
  'The Silence of the Lambs', 'Saving Private Ryan', 'Schindler\'s List', 'Braveheart',
  'The Green Mile', 'Cast Away', 'The Terminal', 'Catch Me If You Can', 'Shutter Island',
  'Gone Girl', 'The Social Network', 'The Wolf of Wall Street', 'Django Unchained',
  'Inglourious Basterds', 'Kill Bill: Vol. 1', 'Mad Max: Fury Road', 'Blade Runner 2049',
  'Arrival', 'Ex Machina', 'Her', 'Eternal Sunshine of the Spotless Mind', 'Amélie',
  'Oldboy', 'Memories of Murder', 'Your Name', 'Princess Mononoke', 'Howl\'s Moving Castle',
  'Spider-Man: Into the Spider-Verse', 'Spider-Man: Across the Spider-Verse', 'Inside Out',
  'Inside Out 2', 'Up', 'WALL·E', 'Ratatouille', 'The Incredibles', 'Monsters, Inc.',
  'Kung Fu Panda', 'How to Train Your Dragon', 'Despicable Me', 'Minions', 'The Super Mario Bros. Movie',
  'Wonka', 'Paddington 2', 'Knives Out', 'Glass Onion', 'Everything Everywhere All at Once',
  'The Whale', 'Past Lives', 'Poor Things', 'The Holdovers', 'Killers of the Flower Moon',
  'Anora', 'The Brutalist', 'Conclave', 'Wicked', 'Moana 2', 'The Wild Robot',
]

async function fetchSeed(titles) {
  const found = []
  for (const title of titles) {
    try {
      const data = await gql(
        `query($q: String) {
          popularTitles(country: ${COUNTRY}, first: 6, filter: { searchQuery: $q }) {
            edges { node { ${FIELDS} } }
          }
        }`,
        { q: title },
      )
      const edges = Array.isArray(data?.popularTitles?.edges) ? data.popularTitles.edges : []
      const nodes = edges.map((e) => e?.node).filter(Boolean)
      const norm = (s) => s.toLowerCase().replace(/[^a-z0-9]/g, '')
      const exact = nodes.find((n) => norm(sanitizeText(n.content?.title, MAX_TITLE_LENGTH)) === norm(title))
      if (exact) found.push(exact)
      else if (nodes[0]) found.push(nodes[0])
    } catch (e) {
      console.warn(`seed "${title}" failed: ${e.message}`)
    }
    await sleep(220)
  }
  console.log(`seed: ${found.length}/${titles.length}`)
  return found
}

const MONET = { FLATRATE: 's', FREE: 's', ADS: 's', RENT: 'r', BUY: 'b' }

function buildCatalog(nodes) {
  const providers = []
  const providerIdx = new Map()
  const seen = new Set()
  const titles = []
  for (const n of nodes) {
    if (!n || typeof n !== 'object' || Array.isArray(n)) continue
    const id = sanitizeId(n.id)
    const c = n.content
    if (!id || !c || typeof c !== 'object' || Array.isArray(c) || seen.has(id)) continue
    const title = sanitizeText(c.title, MAX_TITLE_LENGTH)
    if (!title) continue
    seen.add(id)

    const offers = {}
    for (const country of COUNTRIES) {
      const rawOffers = n[country.toLowerCase()]
      const list = []
      const offerSeen = new Set()
      const counts = { s: 0, r: 0, b: 0 }
      const caps = { s: 5, r: 3, b: 3 }
      if (!Array.isArray(rawOffers)) {
        continue
      }
      for (const o of rawOffers.slice(0, MAX_RAW_OFFERS)) {
        if (!o || typeof o !== 'object') continue
        const kind = MONET[o.monetizationType]
        if (!kind || !o.package || typeof o.package !== 'object') continue
        const providerName = sanitizeText(o.package.clearName, MAX_PROVIDER_LENGTH)
        if (!providerName) continue
        if (/dvd|blu-ray|amazon channel|apple tv channel|roku premium channel/i.test(providerName)) continue
        const rawPackageId =
          typeof o.package.packageId === 'string' || typeof o.package.packageId === 'number'
            ? String(o.package.packageId).slice(0, MAX_ID_LENGTH)
            : ''
        if (!rawPackageId) continue
        const key = `${rawPackageId}:${kind}`
        if (offerSeen.has(key) || counts[kind] >= caps[kind]) continue
        offerSeen.add(key)
        counts[kind]++
        let idx = providerIdx.get(rawPackageId)
        if (idx === undefined) {
          idx = providers.length
          providerIdx.set(rawPackageId, idx)
          providers.push({
            id: rawPackageId,
            name: providerName,
            short: sanitizeText(o.package.shortName, MAX_PROVIDER_LENGTH),
          })
        }
        if (kind === 's') {
          const url = sanitizeProviderUrl(o.standardWebURL)
          list.push(url ? [idx, kind, url] : [idx, kind])
        } else {
          list.push([idx, kind])
        }
      }
      if (list.length) offers[country] = list
    }

    const poster = c.posterUrl?.match(/\/poster\/(\d{1,15})\//)?.[1] ?? null
    const yearText = sanitizeYear(c.originalReleaseYear)
    const rating = sanitizeRating(c.scoring?.imdbScore ?? c.scoring?.tmdbScore)
    titles.push({
      id,
      t: title,
      y: yearText ? Number(yearText) : null,
      k: n.objectType === 'SHOW' ? 'tv' : 'movie',
      r: rating,
      p: poster,
      d: sanitizeText(c.shortDescription, 150),
      o: offers,
    })
  }
  return { generatedAt: new Date().toISOString(), countries: [...COUNTRIES], providers, titles }
}

async function main() {
  const target = parseTarget(process.argv[2])
  const popular = await fetchPopular(target)
  const seed = await fetchSeed([...new Set(SEED)])
  const catalog = buildCatalog([...popular, ...seed])
  if (catalog.titles.length === 0) throw new Error('JustWatch returned no usable titles; keeping previous snapshot')
  const serialized = serializeCatalog(catalog)
  console.log(`catalog: ${catalog.titles.length} titles, ${catalog.providers.length} providers`)
  console.log(`json ${(serialized.json.length / 1024).toFixed(0)}KB -> gzip ${(serialized.gzip.length / 1024).toFixed(0)}KB`)
  writeCatalogAtomic({ outDir: OUT_DIR, generatedMetaPath: GENERATED_META_PATH, serialized })
  console.log(`wrote integrity-pinned ${serialized.manifest.file} + manifest.json (sha256 ${serialized.manifest.sha256.slice(0, 12)}…)`)
}

main().catch((err) => {
  console.error(`fetch-catalog failed: ${err.message}`)
  process.exitCode = 1
})
