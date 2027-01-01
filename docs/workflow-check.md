# Workflow Check website

The static Astro build still publishes `apps/web/dist`. Developer resources start at
`/tools/`. The offline Website Health example retains its original noindex directive.

## Commercial release gate

1. In the production **static website build job for invokeworks.dev**, set
   `PUBLIC_WORKFLOW_EMAIL` as a build-time environment variable inherited by
   the process that runs pnpm from the repository root. Use only the founder-approved,
   monitored business address. This value becomes public HTML. Never put secrets here.
2. Set that job’s build command to `pnpm build:commercial` after dependency installation.
   Keep the publish directory at `apps/web/dist`. Publish only on exit code zero and
   only the artifact from that run. Where an external job already runs `pnpm build`,
   it can instead run `node scripts/validate-inquiry.mjs` before the build and
   `node scripts/validate-inquiry.mjs --artifact` after it, with both checks required.
3. The first check rejects missing, malformed and reserved example destinations.
   The second verifies that the generated request section contains a mailto link
   to the configured address. Neither can prove ownership or delivery. Before
   launch, open the draft at `/workflow-check/#request` on a preview and verify
   receipt and reply using the approved inbox.

Astro embeds the destination during compilation. Rebuild after changes. Settings on
the running MCP server, LiveAuth or the static file server cannot change an existing
artifact. This repository has no hosting dashboard configuration or deployment workflow.
The operator must enable the gate in the external build job. The GitHub workflow runs
verification only. A plain `pnpm build` bypasses the commercial gate.

## Local development and CI

Normal development and CI builds accept a missing mailbox and show an unavailable
notice. To preview an email draft locally, set `PUBLIC_WORKFLOW_EMAIL` in ignored
`apps/web/.env.local` and restart Astro. For the commercial gate supply the variable
in the build process environment itself. The Node checks do not read Astro env files.

## Founder review

- Confirm the $250 USD scope, scheduling, seven-day retest, invoicing, refunds,
  cancellations, release responsibility and liability terms. Decide how to exchange
  temporary access, remove it, handle customer materials, record AI authorization
  and communicate retention and privacy terms. No service terms or privacy page
  existed in this checkout. The software license is separate.
- Run `pnpm build` and `node --test scripts/health-*.test.mjs` with Node 22.
  Check the request link, print previews, checklist storage and mobile menu locally.
  Do not use live payment or MCP requests for QA.

## Rollback

Restore the previous static artifact or revert the redesign commit and rebuild the web
package through the normal release process. No server or data migration is needed.
