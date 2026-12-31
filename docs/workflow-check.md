# Workflow Check website

The static Astro build still publishes `apps/web/dist`. Developer resources start at
`/tools/`. The offline Website Health example retains its original noindex directive.

## Before launch

- Confirm a monitored public business inbox. Set `PUBLIC_WORKFLOW_EMAIL` for the
  web build (locally in ignored `apps/web/.env.local`) and rebuild. This value is
  public. Never use credentials. Without a usable address, the request section
  displays an unavailable notice. The link opens a draft in the visitor’s mail app.
  Verify delivery and replies manually with the approved inbox before launch.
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
