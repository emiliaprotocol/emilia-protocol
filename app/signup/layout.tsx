import type { Metadata } from 'next';

export const metadata: Metadata = {
  title: 'Start Free — Get a Test Key',
  description:
    'Get an EMILIA Protocol test key in 30 seconds — no credit card, no sales call. Send one risky '
    + 'action and see whether it would have passed, needed a person’s approval, or been refused.',
  alternates: { canonical: '/signup' },
  openGraph: {
    title: 'Start free with EMILIA Protocol — a test key in 30 seconds',
    description: 'Send one risky action and see whether it would have needed a person’s approval. The key only watches.',
    url: 'https://www.emiliaprotocol.ai/signup',
    type: 'website',
  },
  keywords: ['EMILIA Protocol API key', 'free AI agent authorization', 'authorization receipt sandbox', 'get started'],
};

export default function SignupLayout({ children }: { children: React.ReactNode }) {
  return children;
}
