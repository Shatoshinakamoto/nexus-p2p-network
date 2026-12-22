# Web changelog

## 2026-12-22 - Development tools raised, development server on this computer only

### Security
- `package-lock.json`: vite 8.3.5 -> 8.3.8 (GHSA-p4f5-76q4-ffq7, exploited), cross-spawn 7.0.6 -> 7.1.2, semver 6.3.2 and 7.8.6, typescript-eslint 8.74.0 with minimatch 11.0.12. `npm audit`: 0 vulnerabilities, development tools included.
- `npm run dev` listens on `127.0.0.1` instead of every network address.

## 2026-11-10 - Phone layout

### Changed
- App shell: below 768 px the sidebar becomes a menu opened from a top bar; desktop unchanged.

## 2026-11-10 - Results page (download run outputs and exports)

### Added
- `/app/results` and `/api/artifacts`, `/api/artifacts/{id}/download`: the signed-in user's gateway artifacts with a Download button, relayed with the user's own per-user gateway key (see `docs/features/web-results.md` in the repository root).

## 2026-11-01 - Auth and quota hardening

### Changed (breaking defaults)
- Registration is closed by default (`ALLOW_REGISTRATION` must be exactly `true`).
- Removed built-in dev admin credentials; the bootstrap admin needs explicit `ADMIN_EMAIL`/`ADMIN_PASSWORD`, is one-time (only when no admin exists), requires 12+ characters and rejects placeholders.
- Invalid default caps now fail closed (503); `0` no longer means unlimited; `unlimited` must be written explicitly.

### Added
- Same-origin enforcement for login/register/logout; malformed or `null` Origin is a 403 instead of a 500.
- Login throttle counts failed attempts only and resets on success.
- Per-user session cap (10); `destroyUserSessions`.
- Atomic quota reservation (`reserveQuota`) so concurrent requests cannot exceed daily/monthly caps; failed meter writes stay counted.
- Rate limiter rejects invalid configuration instead of allowing everything.
- Settings API accepts `registration_open` (`true`/`false`) and `unlimited` for default caps.
- `tests/unit/security.test.ts` (adversarial tests), `docs/SECURITY.md`, `docs/TEST_RESULTS.md`.

### Security
- Upgraded zod to 4.6.7 (GHSA-mrhx-c7xc-m3w5); production audit is clean.

### Fixed
- Stale README "default credentials" section.
