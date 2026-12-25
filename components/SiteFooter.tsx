import { Seal } from '@/components/clearing/ui';
import { ENTITY } from '@/lib/site-config';

type FooterLink = [string, string];

const COL_CLEARINGHOUSE: FooterLink[] = [
  ['/clearinghouse', 'EMILIA Clearinghouse'],
  ['/check', 'Check an order'],
  ['/join', 'Protect your name'],
  ['/desk', 'Your desk'],
  ['/clearinghouse/how-it-works', 'How it works'],
  ['/clearinghouse/ai-agents', 'For AI agents'],
  ['/clearinghouse/pricing', 'Clearinghouse Pricing'],
  ['/docs/clearinghouse', 'Developers'],
];

const COL_PRODUCTS: FooterLink[] = [
  ['/gate', 'EMILIA Gate'],
  ['/pricing', 'Gate Pricing'],
  ['/workforce', 'AI Workforce'],
  ['/product/accountable-signoff', 'EMILIA Approver'],
  ['/host', 'EMILIA Host'],
  ['/authority-brain', 'Authority Brain'],
  ['/assurance', 'Assurance Plane'],
  ['/products', 'Product Story'],
];

const COL_SOLUTIONS: FooterLink[] = [
  ['/use-cases', 'All Solutions'],
  ['/cyber-authority', 'AI Defender Authority'],
  ['/private-equity', 'Private Equity'],
  ['/financial', 'Finance Operations'],
  ['/use-cases/enterprise', 'Code and Cloud'],
  ['/government', 'Government'],
  ['/health/program-integrity', 'Health Program Integrity'],
  ['/grace', 'Energy and GRACE'],
];

const COL_DEVELOPERS: FooterLink[] = [
  ['/docs', 'Docs'],
  ['https://github.com/emiliaprotocol/emilia-protocol', 'GitHub'],
  ['/quickstart', 'Gate Quickstart'],
  ['/verify', 'Open Verifier'],
  ['/caid', 'CAID Playground'],
  ['/scan', 'Local Scan + Gate Starter'],
  ['/mcp', 'MCP Integration'],
  ['/llms.txt', 'LLM Context'],
  ['/.well-known/emilia-context.json', 'Machine Context'],
];

const COL_PROTOCOL: FooterLink[] = [
  ['/protocol', 'EMILIA Protocol'],
  ['/spec', 'Specifications'],
  ['/proof', 'Engineering Evidence'],
  ['/diligence', 'Public Diligence'],
  ['/observatory', 'Standards Observatory'],
  ['/standards', 'Standards Map'],
  ['/governance', 'Governance'],
];

const COL_COMPANY: FooterLink[] = [
  ['/about', 'About'],
  ['/partners', 'Partners'],
  ['/contact', 'Contact'],
  ['/security', 'Security'],
  ['/auditors', 'For Auditors'],
  ['/trust-desk', 'Trust Desk'],
  ['/legal/privacy', 'Privacy Policy'],
  ['/legal/terms', 'Terms of Service'],
];

type Column = { title: string; links: FooterLink[] };

const COLUMNS: Column[] = [
  { title: 'Clearinghouse', links: COL_CLEARINGHOUSE },
  { title: 'Products', links: COL_PRODUCTS },
  { title: 'Solutions', links: COL_SOLUTIONS },
  { title: 'Developers', links: COL_DEVELOPERS },
  { title: 'Protocol', links: COL_PROTOCOL },
  { title: 'Company', links: COL_COMPANY },
];

export default function SiteFooter() {
  const year = new Date().getFullYear();

  return (
    <footer className="ep-footer">
      <div className="ep-footer-shell">
        <div className="ep-footer-promise">
          <Seal address="emiliaprotocol.ai" size={56} />
          <p>EMILIA Protocol<br />Don&rsquo;t take our word for it. Check.</p>
        </div>

        <div className="ep-footer-columns">
          {COLUMNS.map(col => (
            <div key={col.title}>
              <h2>{col.title}</h2>
              <ul>
                {col.links.map(([href, label]) => (
                  <li key={href}>
                    <a
                      href={href}
                      target={href.startsWith('http') ? '_blank' : undefined}
                      rel={href.startsWith('http') ? 'noopener noreferrer' : undefined}
                      className="ep-footer-link"
                    >{label}</a>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>

        <div className="ep-footer-legal">
          <p>
            <strong>{ENTITY.legalName}</strong><br />
            {ENTITY.entityType} · {ENTITY.jurisdiction} · {ENTITY.address}
            {ENTITY.registrationNumber && <> · Reg. {ENTITY.registrationNumber}</>}
          </p>
          <p>
            &copy; {year} {ENTITY.legalName} Protocol artifacts are Apache 2.0.<br />
            <a href={`mailto:${ENTITY.privacyEmail}`} className="ep-footer-link">{ENTITY.privacyEmail}</a>
            <a href={`mailto:${ENTITY.securityEmail}`} className="ep-footer-link">{ENTITY.securityEmail}</a>
            <a href={`mailto:${ENTITY.legalEmail}`} className="ep-footer-link">{ENTITY.legalEmail}</a>
          </p>
        </div>
      </div>
    </footer>
  );
}
