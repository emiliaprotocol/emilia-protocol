/**
 * EP Design Tokens
 * @license Apache-2.0
 * Single source of truth for colors, typography, spacing, and radius.
 * Every page imports from here. No inline hex values.
 */

import type { CSSProperties } from 'react';

// ─── Colors ─────────────────────────────────────────────────
export const color = {
  bg:         '#ffffff',
  card:       '#f6faf7',
  cardHover:  '#eaf1ec',

  t1:         '#0e1f1a',   // primary text (ink)
  t2:         '#2f423a',   // secondary text / body
  t3:         '#47584f',   // tertiary text / captions

  gold:       '#177650',   // accent; a green now, the name stays. Reads on paper and on the dark bands.
  green:      '#0a5c41',   // success, primary buttons
  blue:       '#1d5c8f',   // kept for specific UI states (protocol endpoints)
  red:        '#a8261c',   // destructive / error

  border:     '#d3dfd7',
  borderHover:'#a9c0b3',
  inputBorder:'#a9c0b3',
};

// ─── Typography ─────────────────────────────────────────────
export const font = {
  sans: "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
  mono: "ui-monospace, 'SF Mono', Menlo, Consolas, monospace",
};

// ─── Radius ─────────────────────────────────────────────────
// Two sizes only. Controls = small. Containers = base.
export const radius = {
  sm: 4,     // buttons, tags, small controls
  base: 8,   // cards, inputs, containers
};

// ─── Shared Style Objects ───────────────────────────────────
// These replace the per-page `s = { ... }` objects.

export const styles: Record<string, CSSProperties> = {
  page: {
    minHeight: '100vh',
    background: color.bg,
    color: color.t1,
    fontFamily: font.sans,
  },
  container: {
    maxWidth: 1080,
    margin: '0 auto',
    padding: '0 24px',
  },
  section: {
    maxWidth: 760,
    margin: '0 auto',
    padding: '80px 24px',
  },
  sectionWide: {
    maxWidth: 1080,
    margin: '0 auto',
    padding: '80px 24px',
  },
  sectionAlt: {
    background: '#eaf1ec',
    borderTop: `1px solid ${color.border}`,
    borderBottom: `1px solid ${color.border}`,
  },
  eyebrow: {
    fontFamily: font.mono,
    fontSize: 10,
    letterSpacing: 2,
    textTransform: 'uppercase',
    color: color.t3,
    marginBottom: 16,
  },
  eyebrowBlue: {
    fontFamily: font.mono,
    fontSize: 10,
    letterSpacing: 2,
    textTransform: 'uppercase',
    color: color.t3,
    marginBottom: 16,
  },
  h1: {
    fontFamily: font.sans,
    fontSize: 'clamp(32px, 5vw, 48px)',
    fontWeight: 700,
    letterSpacing: -1,
    marginBottom: 16,
    lineHeight: 1.1,
  },
  h1Large: {
    fontFamily: font.sans,
    fontWeight: 700,
    fontSize: 'clamp(42px, 7vw, 72px)',
    lineHeight: 0.95,
    letterSpacing: -2,
    margin: '0 0 16px',
  },
  h2: {
    fontFamily: font.sans,
    fontSize: 'clamp(28px, 3vw, 38px)',
    fontWeight: 700,
    letterSpacing: -0.5,
    marginBottom: 16,
  },
  h3: {
    fontFamily: font.sans,
    fontSize: 18,
    fontWeight: 700,
    letterSpacing: -0.3,
    marginBottom: 10,
    color: color.t1,
  },
  body: {
    fontSize: 16,
    color: color.t2,
    lineHeight: 1.75,
    marginBottom: 24,
  },
  lead: {
    fontSize: 18,
    color: color.t2,
    lineHeight: 1.72,
    marginBottom: 24,
  },
  card: {
    background: color.card,
    border: `1px solid ${color.border}`,
    borderRadius: radius.base,
    padding: '24px 28px',
  },
  cardTitle: {
    fontFamily: font.sans,
    fontSize: 16,
    fontWeight: 700,
    color: color.t1,
    marginBottom: 6,
  },
  cardBody: {
    fontSize: 14,
    color: color.t2,
    lineHeight: 1.65,
  },
  input: {
    width: '100%',
    padding: '12px 16px',
    borderRadius: radius.base,
    border: `1px solid ${color.inputBorder}`,
    background: color.card,
    color: color.t1,
    fontSize: 15,
    fontFamily: 'inherit',
    outline: 'none',
  },
  label: {
    display: 'block',
    fontSize: 13,
    fontWeight: 600,
    color: color.t2,
    marginBottom: 6,
    fontFamily: font.mono,
    letterSpacing: 0.5,
  },
  mono: {
    fontFamily: font.mono,
    fontSize: 13,
    color: color.blue,
  },
  divider: {
    height: 1,
    background: color.border,
    maxWidth: 400,
    margin: '0 auto',
  },
  tableHead: {
    padding: '12px 16px',
    borderBottom: `1px solid ${color.borderHover}`,
    fontSize: 12,
    fontWeight: 700,
    color: color.t1,
    fontFamily: font.mono,
    letterSpacing: 1,
    textTransform: 'uppercase',
    textAlign: 'left',
  },
  tableCell: {
    padding: '12px 16px',
    borderBottom: `1px solid ${color.border}`,
    fontSize: 14,
    color: color.t2,
    lineHeight: 1.5,
  },
  list: {
    color: color.t2,
    lineHeight: 1.8,
    fontSize: 16,
    paddingLeft: 18,
  },
};

// ─── CTA Styles ─────────────────────────────────────────────
// Three tiers only: primary (solid), secondary (outline), ghost.

const ctaBase: CSSProperties = {
  minHeight: 44,
  boxSizing: 'border-box',
  display: 'inline-flex',
  alignItems: 'center',
  justifyContent: 'center',
  gap: 8,
  padding: '12px 24px',
  borderRadius: radius.sm,
  fontFamily: font.mono,
  fontSize: 13,
  fontWeight: 500,
  letterSpacing: 0.3,
  textDecoration: 'none',
  cursor: 'pointer',
  border: 'none',
  transition: 'opacity 0.15s',
};

export const cta: Record<string, CSSProperties> = {
  primary: {
    ...ctaBase,
    background: color.green,
    color: '#ffffff',
  },
  primaryBlue: {
    ...ctaBase,
    background: color.t1,
    color: color.bg,
  },
  secondary: {
    ...ctaBase,
    background: 'transparent',
    color: color.t1,
    border: `1px solid ${color.borderHover}`,
  },
  secondaryBlue: {
    ...ctaBase,
    background: 'transparent',
    color: color.t1,
    border: `1px solid ${color.borderHover}`,
  },
  ghost: {
    ...ctaBase,
    background: 'transparent',
    color: color.t3,
    border: 'none',
    padding: '12px 0',
  },
  disabled: {
    ...ctaBase,
    background: color.border,
    color: color.t3,
    cursor: 'default',
  },
};

// ─── Grid helpers ───────────────────────────────────────────
export const grid = {
  auto: (minWidth: number = 280): CSSProperties => ({
    display: 'grid',
    gridTemplateColumns: `repeat(auto-fit, minmax(${minWidth}px, 1fr))`,
    gap: 16,
  }),
  cols2: {
    display: 'grid',
    gridTemplateColumns: '1fr 1fr',
    gap: 16,
  } as CSSProperties,
  stack: {
    display: 'grid',
    gap: 16,
  } as CSSProperties,
};
