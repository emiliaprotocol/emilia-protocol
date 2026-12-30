/**
 * Where a redirect points, or undefined for any other response. Requests use
 * `redirect: 'manual'`, so that only the configured host is sent anything or
 * gives an answer. 'error' would hide the reason, and Cloudflare Workers
 * reject it before compatibility date 2026-12-22.
 */
export declare function redirectTarget(response: any, requestUrl: string): string | undefined;
//# sourceMappingURL=redirect.d.ts.map