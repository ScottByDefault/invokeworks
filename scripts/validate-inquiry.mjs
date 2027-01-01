import { readFileSync } from 'node:fs';
import { assertInquiryLink, commercialAddress } from '../apps/web/src/inquiry.mjs';

const address = commercialAddress(process.env.PUBLIC_WORKFLOW_EMAIL);
if (process.argv.includes('--artifact')) {
  const page = readFileSync(
    new URL('../apps/web/dist/workflow-check/index.html', import.meta.url),
    'utf8',
  );
  assertInquiryLink(page, address);
  console.log(
    'Commercial inquiry link matches the configured address. Verify delivery separately.',
  );
}
