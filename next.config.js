const { withSentryConfig } = require('@sentry/nextjs');
const path = require('node:path');

// CSP is set dynamically per-request in middleware.js using a nonce,
// removing 'unsafe-inline' from script-src (resolves HIGH-09 pentest finding).
// These static headers cover everything CSP does not.
const securityHeaders = [
  { key: 'X-DNS-Prefetch-Control', value: 'on' },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
  { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains; preload' },
];

/** @type {import('next').NextConfig} */
const nextConfig = {
  output: 'standalone',
  // Trust Desk questionnaire parsers (xlsx/pdf-parse/mammoth) are heavy,
  // optionally-imported, and not bundler-friendly (pdf-parse ships pdfjs +
  // workers). Externalize them so Next does NOT bundle them but DOES trace
  // them into the serverless deployment, so the runtime import() resolves.
  serverExternalPackages: ['xlsx', 'pdf-parse', 'mammoth'],
  // Pin file-tracing root to this repo. Without it, Next.js walks up the
  // filesystem looking for a lockfile and may pick a parent monorepo root
  // (e.g., ~/Documents/package-lock.json), which produces a "multiple
  // lockfiles detected" warning at build time.
  outputFileTracingRoot: __dirname,
  // Published packages resolve their protocol dependencies by npm name and
  // fall back to monorepo source at runtime. Webpack must resolve both branches
  // before it can bundle a route, so point those package names at the exact
  // in-repo implementations for the website and reference control rooms.
  /** @param {import('webpack').Configuration & { resolve: { alias: Record<string, string> } }} config */
  webpack(config) {
    // During the TypeScript migration, keep explicit `.js` imports stable while
    // allowing webpack to resolve the source file after it becomes `.ts`/`.tsx`.
    // Node-run tools will use the compiled package/runtime path instead; this
    // alias is intentionally bundler-only.
    config.resolve.extensionAlias = {
      ...(config.resolve.extensionAlias || {}),
      '.js': ['.ts', '.tsx', '.js'],
      '.jsx': ['.tsx', '.jsx'],
      // .mjs deliberately maps to itself only: Next's SWC loader has no rule
      // for .mts, and every renamed .mts in bundle-reachable trees has a
      // generated, drift-gated .mjs companion -- the bundle ships the
      // companion while tsc types the source.
      '.mjs': ['.mjs'],
    };
    // `$` keeps exported package subpaths (for example
    // @emilia-protocol/verify/document-action-binding) resolvable through the
    // package's exports map instead of appending them to index.js.
    config.resolve.alias['@emilia-protocol/require-receipt$'] = path.resolve(__dirname, 'packages/require-receipt/index.js');
    config.resolve.alias['@emilia-protocol/verify$'] = path.resolve(__dirname, 'packages/verify/index.js');
    // TypeScript migration: source files are .ts/.tsx but import specifiers keep
    // the .js extension (the NodeNext/bundler convention). Teach webpack to try
    // the TypeScript source for a .js specifier, falling back to real .js/.mjs.
    // Single point that makes every `import './x.js'` resolve to `./x.ts`.
    config.resolve.extensionAlias = {
      '.js': ['.ts', '.tsx', '.js', '.jsx'],
      '.mjs': ['.mjs'],
      ...(config.resolve.extensionAlias || {}),
    };
    return config;
  },
  // instrumentation.js is loaded automatically since Next.js 15 — the
  // experimental.instrumentationHook flag is no longer needed (and emits a
  // build warning if set).
  async rewrites() {
    return [
      // Serve /.well-known/ep-keys.json from the dynamic API route.
      // ep-trust.json is static (public/.well-known/ep-trust.json).
      {
        source: '/.well-known/ep-keys.json',
        destination: '/api/discovery/keys',
      },
    ];
  },
  async redirects() {
    return [
      { source: '/llm.txt', destination: '/llms.txt', permanent: true },
      // /api is not a page — the API lives under /api/*. Send humans to the docs.
      { source: '/api', destination: '/docs', permanent: true },
      // Permanent moves (308). These run before routing, so Google consolidates the
      // old URL into the destination instead of indexing it as "Page with redirect".
      { source: '/score', destination: '/explorer', permanent: true },
      { source: '/enterprise', destination: '/product/enterprise', permanent: true },
      { source: '/m2m', destination: '/model-to-matter', permanent: true },
      { source: '/amelia-i', destination: '/signal', permanent: true },
      { source: '/amelia-integrity', destination: '/signal', permanent: true },
      { source: '/amelia-grip', destination: '/signal', permanent: true },
      { source: '/brain', destination: '/authority-brain', permanent: true },
      { source: '/solutions', destination: '/use-cases', permanent: true },
      { source: '/developers', destination: '/docs', permanent: true },
      // Retire legacy insurance collateral that overstated the current product.
      // These URLs were previously distributed, so keep them useful while the
      // carrier design work moves through independent review.
      { source: '/briefs/emilia-insurance-onepager.pdf', destination: '/insurance', permanent: true },
      { source: '/briefs/emilia-underwriter-brief.pdf', destination: '/insurance', permanent: true },
      // These were old copies of the pages they now lead to.
      { source: '/landing.html', destination: '/', permanent: true },
      { source: '/operators.html', destination: '/operators', permanent: true },
      { source: '/apply.html', destination: '/apply', permanent: true },
    ];
  },
  async headers() {
    return [
      {
        source: '/:path*',
        headers: securityHeaders,
      },
      {
        source: '/api/:path*',
        headers: [
          { key: 'Cache-Control', value: 'no-store, no-cache, must-revalidate' },
        ],
      },
    ];
  },
};

// Wrap with Sentry to enable automatic error reporting and source maps.
// Only enable Sentry build plugin when SENTRY_AUTH_TOKEN is set — prevents
// build failures on federation operators and CI environments without Sentry.
if (process.env.SENTRY_AUTH_TOKEN) {
  module.exports = withSentryConfig(nextConfig, {
    org: process.env.SENTRY_ORG,
    project: process.env.SENTRY_PROJECT,
    silent: !process.env.CI,
    widenClientFileUpload: true,
    disableLogger: true,
    automaticVercelMonitors: false,
  });
} else {
  module.exports = nextConfig;
}
