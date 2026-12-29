# Hardened private WebDAV pilot (experimental)

This branch preserves the MIT-licensed upstream project and deliberately restricts its capabilities. It is **not production ready** and is **not deployed**.

- Region/API, upload and download CDN hosts must be explicitly reviewed and configured as separate exact allowlists; HTTPS only. Credential-bearing redirects are never automatically followed, and CDN redirects do not carry cookies or authorization. Unknown hosts/endpoints fail closed.
- A non-root dedicated folder, a single strong randomly generated credential, and the durable quota binding are mandatory. Browser viewer, signed URL routes, previews, automatic mutation and public default endpoint are disabled. Use a trusted private endpoint only after independent authorization and review.
- Read-only by default. Optional test writes require both a deliberate pilot switch and create-only precondition, and are limited to 20 MiB; existing objects are never intentionally overwritten. Delete, move, copy, locking, resumable upload endpoints and metadata mutations are prohibited in this profile.
- Daily UTC request budget 500 including authentication failures (30 failed auth), up to 100 MiB cumulative admitted upload, 200 MiB conservative admitted download, 20 MiB per object. This intentionally errs toward refusing requests. Upstream verified capacity must stay below 80% for writes. Secrets must only be provisioned by an approved secret management path; never commit credentials or a session cookie.
- The upstream cookie-based API is not the official OAuth integration, and a folder restriction in this service does not scope the upstream cookie. Obtain written authorization and preferably use the provider's official app credentials before any real integration. Do not use it with a personal account, confidential data, or to evade plan limits.

## Local offline verification
Node.js 22 or later. No provider accounts, credentials or Cloudflare deployment are needed.

    npm ci --ignore-scripts --legacy-peer-deps --no-fund --no-audit
    npm run typecheck
    npm run test:astra

The dedicated pilot suite exercises exact host/HTTPS checks, credential redirect isolation, request policy, durable counter semantics, worker entry rejects, simulated client download, and byte cap. The upstream broad feature tests target functionality intentionally disabled in this profile and are not a pilot-compatibility claim. Running the pilot test does not validate Cloudflare's production runtime, real upstream API, full end-to-end upload/recovery, or contractual permission. Do not configure a real cookie or deploy based on the local suite. Re-audit lockfile before execution; no npm lifecycle scripts are required for the pilot tests.

Before a synthetic live test: obtain provider authorization, verify free plan and independent spending limit, choose approved private access and verified exact upstream hosts, review production Durable Object transaction and resource behavior, use separate scope-limited credentials where supported, and validate independent SHA-256 restoration. The original author and MIT license are retained.

## GitHub repository isolation
Do not enable repository Actions until reviewed. This branch's CI is manual only, on GitHub-hosted runners, with read-only contents scope and pinned actions; it does not run external pull requests, target workflows, deployment or reusable cross-repository workflows. Never approve/execute external contributor code, add repository or environment secrets, cloud integrations, shared PATs or self-hosted runners; keep auto-merge disabled. Review contributions locally in an isolated sandbox, not on an authenticated workstation. Protect the reviewed branch through appropriate repo-specific approvals; keep the default upstream branch unchanged until a separate review. These controls are local to this repository and do not require account-wide changes. Official guidance: https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository
