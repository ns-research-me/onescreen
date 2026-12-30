# Baseline React / DOM Probe Evidence (`9b17a1a`, pre-fix)

Executed against a detached worktree of commit
`9b17a1aa8d47a0df25d8c4370690d90d87b8cef0` with jsdom + React Testing Library
(the same tooling used by the hardened tests). The probe file was not part of
the product tree.

## Observed failures

1. **Non-array `localStorage` watchlist crashes render**
   - Input: `onescreen.watchlist.v2 = '{"a":1}'`
   - Result: uncaught render error `watchlist.map is not a function`
   - Fixed by: `loadWatchlist` validation (`src/security.ts`); regression test
     `client-security.test.tsx > does not crash when every localStorage key holds corrupt JSON`.

2. **Hostile live API response renders unsafe poster/link data**
   - Input: upstream response with `posterUrl: "https://evil.example/live.png"`,
     Netflix stream offer `javascript:alert(document.domain)`, Disney+ offer
     `https://evil.example/phish`, Netflix rent offer `http://www.netflix.com/title/9`.
   - Observed images: `["https://evil.example/live.png","https://evil.example/live.png"]`
     (card + hero wall loaded the evil host).
   - Observed anchors in detail modal:
     - trailer: `https://www.youtube.com/results?...` (`rel="noreferrer"`, no `referrerpolicy`)
     - Netflix stream: `javascript:throw new Error('React has blocked a javascript: URL as a security precaution.')`
       (React 19 guard rewrites the scheme; click causes an uncaught error; still a `javascript:` href)
     - Disney+: `https://evil.example/phish` (allowed, anchor `rel="noreferrer"`)
     - Netflix rent: `http://www.netflix.com/title/9` (mixed-content HTTP retained)
   - Fixed by: shared URL/poster sanitizers at API + client + render; host
     allowlist; HTTPS-only; canonical JustWatch posters; safe rel/referrer;
     CSP. Regression test: `client-security.test.tsx > renders hostile live + poisoned localStorage data as inert text with safe links only`.

3. **Poisoned country `__proto__` + stored title crashes detail render**
   - Input: `onescreen.country = '"__proto__"'`; watchlist item with `offers.LB`.
   - Result: uncaught `TypeError: offers.filter is not a function` at
     `availabilityFor` (`src/catalog.ts:116`) when opening the stored title.
   - Also: search input `maxLength = -1` (no bound), page showed
     `Availability for __proto__`.
   - Fixed by: `loadCountry`, own-property + `Array.isArray` lookup in
     `availabilityFor`, input `maxLength=100` + clamping. Regression tests:
     `client-security.test.tsx` corrupt JSON render test and input-bounds test.

4. **Pre-fix executable catalog chunks on Pages** — live
   `https://ns-research-me.github.io/onescreen/catalog/part-0.js` served
   `window.__CATALOG_PARTS[0]="…"` (see `LIVE_VALIDATION.md`), matching the
   `loadScript` loader in baseline `src/catalog.ts`.
