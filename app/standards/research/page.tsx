// SPDX-License-Identifier: Apache-2.0
import Link from 'next/link';
import SiteNav from '@/components/SiteNav';
import SiteFooter from '@/components/SiteFooter';
import { discoveryMetadata } from '@/lib/discovery-metadata';
import record from '@/public/ietf-references.json';

export const metadata = discoveryMetadata({
  title: 'AI agent authorization research | EMILIA Internet-Drafts and citations',
  description: 'Trace Iman Schrock’s work on AI agent authorization, passkeys, execution and receipts. Check the source drafts and every reference in a dated IETF snapshot.',
  alternates: { canonical: '/standards/research' },
});

const questions = [
  ['What did the buyer approve?', 'canonical-action-identifier', 'A buyer orders 50 units. A supplier receives an order for 500. Compare the identifiers calculated from the terms each side saw. The quantity changes the identifier when both sides include it in the agreed fields.'],
  ['What did the person confirm?', 'webauthn-action-approval', 'Bind the confirmation to the order being reviewed. A passkey alone cannot tell the supplier whether that person had purchasing authority.'],
  ['Could that person commit the company?', 'ep-authority-introduction', 'Check who granted authority and what it covers. A purchasing limit or a revoked role can change the answer even when the signature is valid.'],
  ['Which evidence does the supplier need?', 'ep-authorization-evidence-chain', 'Combine the order, approval and delegation under the supplier’s rules. The supplier still decides whether to accept.'],
  ['What if the agent retries?', 'ep-bounded-capability-receipts', 'Record how much authority has already been used. A lost reply should never be treated as a fresh spending limit.'],
  ['What happened after approval?', 'ep-outcome-binding', 'The buyer can document approval and the supplier can document acceptance. To establish shipment, look for separate evidence from fulfillment or the carrier.'],
];
const archive = (id: string) => 'https://www.ietf.org/archive/id/' + id + '.txt';
const total = record.drafts.reduce((n, d) => n + d.external.length, 0);
const distinct = new Set(record.drafts.flatMap(d => d.external)).size;
const shared = record.drafts.reduce((n, d) => n + d.shared.length, 0);
const lead = record.drafts[0]!;
const base = 'https://www.emiliaprotocol.ai';
const dataset = {
  '@context': 'https://schema.org', '@type': 'Dataset', name: 'EMILIA Internet-Draft references, ' + record.snapshot,
  description: record.method, url: base + '/standards/research', temporalCoverage: record.snapshot,
  creator: { '@type': 'Organization', name: 'EMILIA Protocol', url: base },
  distribution: { '@type': 'DataDownload', encodingFormat: 'application/json', contentUrl: base + '/ietf-references.json' },
};

export default function Research() {
  return <>
    <SiteNav />
    <main style={{maxWidth: 890, margin: 'auto', padding: '52px 24px', lineHeight: 1.65, overflowWrap: 'anywhere'}}>
      <script type="application/ld+json" dangerouslySetInnerHTML={{__html: JSON.stringify(dataset).replace(/</g, '\\u003c')}} />
      <Link href="/standards">EMILIA standards</Link> / Research
      <h1 style={{fontSize:'clamp(32px,5vw,56px)',lineHeight:1.12}}>Who authorized the agent to do that?</h1>
      <p style={{fontSize:20}}>A buyer approved 50 units. The order arriving at the warehouse says 500. Which record would settle the dispute?</p>
      <p>Iman Schrock and collaborators have written a series of Internet-Drafts on how to answer questions like this. These are proposals submitted to the IETF. A citation shows that another document references the work. It tells us nothing about deployment or endorsement.</p>
      <p><a href="#sources">Browse {record.drafts.length} drafts and {total} outside references</a> · <a href="/ietf-references.json">Download the data</a></p>
      <h2 style={{marginTop:48}}>Follow one order</h2>
      {questions.map(([question, suffix, detail]) => {
        const draft = record.drafts.find(d => d.id.startsWith('draft-schrock-' + suffix + '-'))!;
        return <section key={suffix} style={{borderTop:'1px solid #ccc',paddingBottom:22}}>
          <h3>{question}</h3><p>{detail}</p><a href={archive(draft.id)}>{draft.title}</a>
        </section>;
      })}
      <p><Link href="/caid">Try the identifier comparison</Link> or read the <a href="https://github.com/Universal-Commerce-Protocol/ucp/issues/1316">buyer approval proposal for UCP</a>.</p>
      <h2>When an old receipt arrives late</h2>
      <p>In a <a href="https://github.com/Universal-Commerce-Protocol/ucp/issues/1316#issuecomment-8087081990">public offline test</a>, a contributor reported that all 43 buyer approval tests passed unchanged. Their follow-up used fictional orders. A late receipt for February 3 made an earlier ship date appear current, even though the order had moved to February 10.</p>
      <p>Keeping the resulting order version with the receipt fixed their display. The example checks the delivery address. It does not sign a ship date. That distinction matters when deciding what a receipt can prove.</p>
      <h2 id="sources" style={{marginTop:48}}>Who references this work?</h2>
      <p>In the {record.snapshot} snapshot of {record.corpus.toLocaleString('en-US')} Internet-Drafts, {distinct} outside drafts made {total} references to this collection. One paper can cite several proposals. Another {shared} references involve shared authors and are listed separately.</p>
      <p><a href={archive(lead.id)}>{lead.title}</a> was the most referenced in this collection, with {lead.external.length} outside drafts by {lead.firstAuthors} distinct first authors.</p>
      <details><summary>How we counted</summary><p>{record.method}</p><p>Each source link opens the text at the revision we counted. Datatracker may show later changes. A zero means no matching references in this sample.</p></details>
      {record.drafts.map(d => <article key={d.id} id={d.id.slice(0,-3)} style={{marginTop:25,borderTop:'1px solid #ccc'}}>
        <h3><a href={archive(d.id)}>{d.title}</a></h3>
        <a href={'https://datatracker.ietf.org/doc/' + d.id.slice(0,-3) + '/'}>{d.id} · Current status</a>
        <details><summary style={{cursor:'pointer'}}>{d.external.length} outside · {d.shared.length} shared-author references</summary>
          {(['external','shared'] as const).map(key => <div key={key}>
            <strong>{key === 'external' ? 'Outside' : 'Shared authors'}</strong>
            {d[key].length ? <ul>{d[key].map(id => <li key={id}><a href={archive(id)}>{id}</a></li>)}</ul> : ' — none found'}
          </div>)}
        </details>
      </article>)}
    </main>
    <SiteFooter />
  </>;
}
