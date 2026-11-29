# @octopus-security/auth-client

Shared JWT auth client and Express middleware for Octopus services.

## Install

Add to `.npmrc` in the consuming repo:

```
@octopus-security:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}
```

Then:

```bash
npm install @octopus-security/auth-client
```

`GITHUB_TOKEN` needs `read:packages` on the `Octopus-Security` org.

## Usage

### Protect an Express route

```js
const { createAuthMiddleware, requireRole } = require('@octopus-security/auth-client');

const authenticate = createAuthMiddleware();
const authenticateOptional = createAuthMiddleware({ optional: true });

app.get('/protected', authenticate, (req, res) => {
  // req.user = { userId, username, role }
  res.json({ user: req.user });
});

app.get('/admin-only', authenticate, requireRole('admin'), (req, res) => {
  res.json({ ok: true });
});
```

### Honour session revocation

`createAuthMiddleware()` verifies the signature locally. That is fast and needs no
network, but it **cannot see a revoked session** — `octopus-auth` invalidates
tokens by bumping a per-user epoch, and only `octopus-auth` knows the current one.
A password reset, an admin cutting off an account, or someone pressing "sign out
everywhere" changes neither the signature nor the expiry, so a local check keeps
letting a dead session through for up to the full 7 days.

Turn on remote mode to close that:

```js
const authenticate = createAuthMiddleware({ remote: true, cacheTtlMs: 60_000 });
```

or, without touching code, set `AUTH_REMOTE_VERIFY=1` in the service's stack env.

Each token is confirmed against `/api/auth/verify` and the answer cached, so
**`cacheTtlMs` is this service's revocation window**. Signature and expiry are
still checked locally first, so a forged or expired token never costs a call.

Two behaviours to know about:

- **It fails closed.** If `octopus-auth` is unreachable, requests are rejected. A
  revocation check that opens the gate when it cannot reach the authority is not a
  revocation check. This makes auth a hard dependency for these routes — the same
  bargain every service already makes with the SSO cookie.
- **`role` comes from auth, not the token.** A demotion lands within one TTL
  instead of surviving until the token expires.

Services that authenticate the shared `octopus_sso` cookie by calling
`/api/auth/verify` already get revocation for free (with their own cache TTL as
the window) and need no change. Remote mode is for `Authorization: Bearer` routes.

### Verify a token directly

```js
const { verifyToken } = require('@octopus-security/auth-client');

try {
  const user = verifyToken(token); // { userId, username, role }
} catch (e) {
  // invalid or expired
}
```

### Sign a token (octopus-auth only)

```js
const { signToken } = require('@octopus-security/auth-client');

const token = signToken({ userId, username, role }, { expiresIn: '7d' });
```

### HTTP client for server-side auth calls

```js
const { AuthClient } = require('@octopus-security/auth-client');

const auth = new AuthClient(); // defaults to http://octopus-auth:3002
// or: new AuthClient(process.env.AUTH_SERVICE_URL)

const { ok, data } = await auth.login(username, password);
const { ok, data } = await auth.register(username, password, email, inviteCode);
const { ok, data } = await auth.verify(token);
const { ok, data } = await auth.refresh(token);
```

## Environment variables

| Variable | Required | Default |
|---|---|---|
| `JWT_SECRET` | One of these two | — |
| `AUTH_PUBLIC_KEY` | One of these two | — |
| `AUTH_PRIVATE_KEY` | `octopus-auth` only | — |
| `AUTH_KEY_ID` | No | unset (no `kid` header) |
| `AUTH_SERVICE_URL` | No | `http://octopus-auth:3002` |
| `AUTH_REMOTE_VERIFY` | No | unset (local verification only) |

A verifier needs `JWT_SECRET` **or** `AUTH_PUBLIC_KEY`; during the RS256
migration it holds both, and tokens of either kind verify. Only `octopus-auth`
gets `AUTH_PRIVATE_KEY`, and holding it is what makes it the only service able to
mint a session. A service that verifies remotely needs no key at all — cortex
deliberately has none.

### The local pre-check is an optimisation, and must never refuse

In remote mode both middlewares check the signature locally first, so an expired
or forged token costs no network call. That check is **skipped** for a token
whose algorithm the service holds no key for, and the remote verifier decides.

This is not a nicety. `verifyToken` answers *"does this check out against a key I
hold"*, which is not *"is this token valid"* — and the two diverge exactly when
auth switches algorithm before its verifiers have the new key. Reading the first
as the second locked every user out of the estate mid-migration, including out of
the admin panel you would use to undo it. `canPreCheck(token)` is that
distinction, and it is exported if you need it.

`createAuthMiddleware({ remote: false })` is the deliberate exception: with
nothing behind it, deferring would mean admitting an unverified session, so it
keeps rejecting.

## req.user shape

After `createAuthMiddleware()` runs successfully, `req.user` is always:

```js
{ userId, username, role }  // role defaults to 'user' if absent in token
```

## Map

`index.js` only re-exports everything from `lib/`; `package.json` `files` publishes `index.js` and `lib/`.

| File | What belongs there |
|---|---|
| `index.js` | The public surface: spreads each `lib/` module's exports. A new module is not public until it is listed here. |
| `lib/keys.js` | Which keys can verify and sign: `parsePublicKeys`, `verificationKeys`, `signingKey`, `asymmetricReady`, `normalisePem`. Reads `JWT_SECRET`, `AUTH_PUBLIC_KEY`, `AUTH_PRIVATE_KEY`, `AUTH_KEY_ID`. |
| `lib/verify.js` | `verifyToken`, `signToken`, `getSecret`, `kidOf`, `canPreCheck`. Rejects purpose tokens. |
| `lib/middleware.js` | `createAuthMiddleware` (Bearer gate) and `requireRole`. |
| `lib/sso.js` | `createSSOMiddleware` (browser cookie), `parseCookies`, `DEFAULT_COOKIE`. |
| `lib/remote-verify.js` | `createRemoteVerifier`, `remoteVerifyEnabled`: ask the auth service whether a session still exists (revocation). |
| `lib/client.js` | `AuthClient`: HTTP client for server-side calls (register, verify, refresh). |
| `test/` | `node:test` suites: `contract` (purpose tokens, roles), `revocation`, `rs256`, `sso`, `pre-check`, `verify-dedupe`, `register`. |
| `.github/workflows/` | `test.yml` on push; `publish.yml` on a `v*` tag, which runs the tests first. |

## Adding things

Run the tests with `npm test`. They need `jsonwebtoken` and `express`; where `npm install` is not
possible, borrow a sibling checkout that has them with `NODE_PATH`.

**An export.**
1. Put the function in the `lib/` module it belongs to (or a new `lib/<name>.js`) and add it to that
   module's `module.exports`.
2. A new module must also be spread in `index.js`.
3. Document it under "Usage" above, and its env var (if any) in the table.
4. Test it through the package entry (`require('..')`) so the export itself is proven, as the existing
   suites do.

**An option on `AuthClient`** (`lib/client.js`). Add it as an optional trailing argument and send it
only when set, so existing callers' request bodies do not change.
Test: `test/register.test.js` captures `fetch` and asserts the body, including that an unset option is
absent.

**A verification rule.** Rules are the contract and fail closed: a new check must reject, never skip,
when its input is missing. Add the case to `test/contract.test.js` (tokens) or
`test/revocation.test.js` (remote and cache behaviour).

**An environment variable.** Read it in the `lib/` module that needs it, add a row to the table above, and
remember the consuming service must pass it in its own `docker-compose.yml` for it to exist there.

**Releasing.** Consumers install by git tag, so a change reaches a service only after a `v*` tag is
pushed (CI publishes after the tests pass) and the service bumps its tag and is rebuilt. Bump `version` in
`package.json` with the tag.

## The auth contract

Every Octopus service trusts tokens signed with the same shared `JWT_SECRET`.
That has one consequence worth internalising before you write auth anywhere:

> **A valid signature does not mean the caller is logged in.**

`octopus-auth` issues short-lived *purpose* tokens part-way through login, signed
with that same secret:

| `purpose` | Issued when | Means |
|---|---|---|
| `totp-challenge` | Password accepted, 2FA code not yet given | **Not** authenticated |
| `totp-enroll` | 2FA-less account being forced to enrol | **Not** authenticated |

A session token carries **no `purpose` claim**. `verifyToken()` therefore rejects
any token that has one — otherwise a caller holding only a stolen password could
present a challenge token and be let through, defeating `REQUIRE_2FA`, which
exists precisely to survive a stolen password.

And one more, which is why remote mode exists:

> **A valid signature does not mean the session still exists.**

Sessions carry an `epoch` claim matching `User.tokenEpoch` in `octopus-auth`.
Bumping that column orphans every token already issued to the user — there is no
token store and no denylist. Only `/api/auth/verify` and `/api/auth/refresh` can
see it, so any service checking tokens purely locally is blind to revocation by
construction.

If you are writing auth for a service that does *not* use this package, it must
apply both rules. `test/contract.test.js` and `test/revocation.test.js` are the
executable definition — 43 cases covering purpose tokens, expiry, wrong secrets,
`alg: none`, missing secrets, role handling, cache windows, and fail-closed
behaviour.

```bash
npm test
```

CI runs it on every push, and `npm publish` is gated on it.
