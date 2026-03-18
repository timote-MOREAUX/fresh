import type { Middleware } from "./mod.ts";

/** Options for Content-Security-Policy middleware */
export interface CSPOptions {
  /** If true, sets Content-Security-Policy-Report-Only header instead of Content-Security-Policy */
  reportOnly?: boolean;

  /** If set, adds Reporting-Endpoints, report-to, and report-uri directive */
  reportTo?: string;

  /** Additional CSP directives to add or override the defaults */
  csp?: string[];
}

/**
 * Middleware to set Content-Security-Policy headers
 *
 * @param options - CSP options
 *
 * @example Basic usage
 * ```ts
 * app.use(csp({
 *   reportOnly: true,
 *   reportTo: '/api/csp-reports',
 *   csp: [
 *     "script-src 'self' 'unsafe-inline' 'https://example.com'",
 *   ],
 * }));
 * ```
 */
export function csp<State>(options: CSPOptions = {}): Middleware<State> {
  const { reportOnly = false, reportTo, csp = [] } = options;

  const defaultCsp = [
    "default-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "font-src 'self'",
    "img-src 'self' data:",
    "media-src 'self' data: blob:",
    "worker-src 'self' blob:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "upgrade-insecure-requests",
  ];

  const userNames = new Set(csp.map((d) => d.split(/\s+/, 1)[0]));
  const hasCustomScriptSrc = userNames.has("script-src");

  const staticBase = [
    ...csp,
    ...defaultCsp.filter((d) => !userNames.has(d.split(/\s+/, 1)[0])),
    ...(reportTo ? [`report-to csp-endpoint`, `report-uri ${reportTo}`] : []),
  ].join("; ");

  const headerName = reportOnly
    ? "Content-Security-Policy-Report-Only"
    : "Content-Security-Policy";

  return async (ctx) => {
    const res = await ctx.next();

    const value = hasCustomScriptSrc ? staticBase : staticBase + "; " + (
      ctx.nonce !== null
        ? `script-src 'self' 'nonce-${ctx.nonce}'`
        : `script-src 'self'`
    );

    res.headers.set(headerName, value);
    if (reportTo) {
      res.headers.set("Reporting-Endpoints", `csp-endpoint="${reportTo}"`);
    }
    return res;
  };
}
