# Git History Secret Scan

## Method

- Repository obtained with **git clone** (Git 2.56.1) from
  `https://github.com/ns-research-me/onescreen.git`; `main` recorded at
  `9b17a1aa8d47a0df25d8c4370690d90d87b8cef0` (default branch). A GitHub archive
  download + blob-SHA API check was also prepared as a fallback, but git was
  available and clone was used.
- Scanned **all reachable refs** (main + gh-pages + tags) with gitleaks
  **8.30.1** (`gitleaks git --redact --log-opts=--all .`) and scanned the
  working tree (`gitleaks dir --redact .`).
- History size: `git rev-list --all --count` = **92 commits** (66 on main, 43
  on gh-pages with shared ancestry, 21 merge commits). Gitleaks reported
  **71 commits scanned** because it skips merge commits by default; all
  non-merge changes across both branches were scanned (2.51 MB), plus
  gh-pages unique files were manually reviewed.

## Results

| Scan | Result |
|---|---|
| Baseline history (all refs, non-merge commits 71, 2.51 MB) | **0 leaks** (`gitleaks-history.json`, exit 0) |
| Baseline working tree (843,471 B) | **0 leaks** (`gitleaks-worktree.json`, exit 0) |
| Final pre-commit tree (after hardening, 878,975 B) | **0 leaks** (`gitleaks-final-dir.json`, exit 0) |
| Final history (pre-commit, all refs) | **0 leaks** (`gitleaks-final-history.json`, exit 0) |
| Post-commit series verification (7 audit commits added; gitleaks: 78 non-merge commits / 3.17 MB) | **0 leaks** (exit 0) |
| Post-commit working tree (docs + evidence + code; ~1.02 MB) | **0 leaks** (exit 0) |
| Legacy branches with `.env.example` / `src/tmdb.ts` | Commits `2dee658` Add `.env.example`, `6ea0ba1` Add `src/tmdb.ts`, `99158ea` Remove `src/tmdb.ts`, `9a01ea9` Remove `.env.example` reviewed manually |

## Triage of interesting history items

1. **`.env.example` (`2dee658`, removed `9a01ea9`)** — contained only the
   placeholder `VITE_TMDB_API_KEY=your_tmdb_api_key_here`. Not a secret. Note:
   Vite inlines `VITE_*` into the public bundle by design, so a future real
   TMDB key would be public; current main does not use TMDB at all.
2. **`src/tmdb.ts` (`6ea0ba1`, removed `99158ea`)** — legacy prototype using
   `import.meta.env.VITE_TMDB_API_KEY` in the TMDB query string. No key value
   was committed; no `.env` file ever committed; built bundles in the gh-pages
   branch contain no embedded key (reviewed `assets/index-ByvlVkko.js`).
3. **`.env`** — never committed; listed in `.gitignore` from the initial commit.
4. **Generic token-like strings** — gitleaks found none; manual grep for
   `api_key`, `AIza`, `sk-`, `Bearer`, `ghp_`, `github_pat_` in tracked files
   produced no credential values (the `sk-` substring in built bundles is
   React DOM internal minified code, not a key).

## Caveats

- Secret scanning proves only that the configured rule set found no matching
  high-entropy/pattern secrets in scanned commits; it cannot prove absence of
  arbitrary low-entropy secrets. Manual review of env usage and `.env*` files
  was performed as a second layer.
- Post-commit history should be scanned in CI on every push (workflow does
  this with `fetch-depth: 0`).
