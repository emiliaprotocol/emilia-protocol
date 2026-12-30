// SPDX-License-Identifier: Apache-2.0
/**
 * Where a redirect points, or undefined for any other response. Requests use
 * `redirect: 'manual'`, so that only the configured host is sent anything or
 * gives an answer. 'error' would hide the reason, and Cloudflare Workers
 * reject it before compatibility date 2026-12-22.
 */
export function redirectTarget(response, requestUrl) {
    // Browsers hide the status and the target of a redirect they did not follow.
    const redirected = response?.type === 'opaqueredirect'
        || [301, 302, 303, 307, 308].includes(response?.status);
    if (!redirected)
        return undefined;
    const location = response.headers?.get('location');
    if (location) {
        try {
            // The origin only: the rest of the target can hold secrets.
            const { origin } = new URL(location, requestUrl);
            if (origin !== 'null')
                return origin;
        }
        catch {
            // Not a URL.
        }
    }
    return 'another address';
}
//# sourceMappingURL=redirect.js.map