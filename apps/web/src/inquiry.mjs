// Support a single plain mailbox. Restrict the character set for a direct mailto link.
/** @param {string | undefined} value */
export function inquiryAddress(value) {
  const address = value?.trim() ?? '';
  const [local, domain, ...extra] = address.split('@');
  if (!domain || extra.length || local.length > 64 || address.length > 254) return null;
  if (!/^[\w+-]+(?:\.[\w+-]+)*$/.test(local)) return null;
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(domain)) return null;
  return address;
}

/** @param {string | undefined} value */
export function commercialAddress(value) {
  const address = inquiryAddress(value);
  if (
    !address ||
    /(?:@|\.)(?:invalid|test|localhost|example|example\.(?:com|net|org))$/i.test(address)
  ) {
    throw new Error(
      'Set PUBLIC_WORKFLOW_EMAIL to an approved business inbox in the static web build environment.',
    );
  }
  return address;
}

/** @param {string} html @param {string} address */
export function assertInquiryLink(html, address) {
  const request = html.match(/<section[^>]*id="request"[^>]*>([\s\S]*?)<\/section>/)?.[1];
  if (!request?.includes('href="mailto:' + address + '?subject=')) {
    throw new Error(
      'Built inquiry link does not match PUBLIC_WORKFLOW_EMAIL. Rebuild before publishing.',
    );
  }
}
