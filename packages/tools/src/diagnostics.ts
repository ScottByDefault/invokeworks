import net from 'node:net';
import { z } from 'zod';
import { normalizeSiteTarget, scoreSiteAudit, type SiteAuditIssue } from './site-audit.js';
export type Issue = SiteAuditIssue;
export const scoreDiagnostics = scoreSiteAudit;
export const publicHostname = z
  .string()
  .trim()
  .min(1)
  .max(253)
  .refine((value) => {
    try {
      const url = normalizeSiteTarget(value);
      return (
        !/[/:?#@]/.test(value) &&
        !net.isIP(url.hostname) &&
        url.hostname.includes('.') &&
        !/\.(local|internal|localhost)$/i.test(url.hostname)
      );
    } catch {
      return false;
    }
  }, 'Expected a public DNS hostname')
  .transform((value) => value.toLowerCase().replace(/\.$/, ''));
export const publicUrl = z
  .string()
  .trim()
  .max(2048)
  .refine((value) => {
    try {
      return /^https?:\/\//i.test(value) && Boolean(normalizeSiteTarget(value));
    } catch {
      return false;
    }
  }, 'Expected a public HTTP(S) URL');
export const urlInput = z.object({ url: publicUrl });
export function issue(
  code: string,
  message: string,
  severity: Issue['severity'] = 'warning',
): Issue {
  return { code, message, severity };
}
export function errorCode(error: unknown): string {
  if (typeof error !== 'object' || !error) return '';
  if ('code' in error && typeof error.code === 'string') return error.code;
  return 'cause' in error ? errorCode(error.cause) : '';
}
