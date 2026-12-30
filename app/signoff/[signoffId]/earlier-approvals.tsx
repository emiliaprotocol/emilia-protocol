// SPDX-License-Identifier: Apache-2.0
// Tells the approver that the same thing was approved before, and what is known about
// it. This stands beside the signed rendering and is not part of it.

import { visibleText } from '@/lib/wysiwys/neutralize';
import { LOOK_BACK_DAYS, type EarlierApproval, type EarlierApprovals } from '@/lib/execution/earlier-approvals';

const minute = (time: string) => `${new Date(time).toISOString().slice(0, 16).replace('T', ' ')} UTC`;
/** Used, and nobody knows whether it ran. */
const isOpen = ({ used_at, outcome }: EarlierApproval) => used_at !== null && (!outcome || outcome.status === 'indeterminate');

function whatIsKnown({ used_at, valid_until, outcome }: EarlierApproval): string {
  if (used_at === null) return `Approved and not used yet. It can be used until ${minute(valid_until as string)}.`;
  switch (outcome?.status) {
    case undefined: return 'Nobody has reported whether it ran.';
    case 'indeterminate': return 'It may have run. Whoever carried it out does not know.';
    case 'executed': return 'It was reported as done.';
    case 'execution_drift': return 'Something else ran than was approved, according to the report.';
    case 'not_executed': return 'It was reported that nothing ran.';
    default: return `The outcome on file is "${visibleText(String(outcome?.status))}".`;
  }
}

function headingAndAdvice(approvals: EarlierApproval[]): [string, string] {
  if (approvals.some(isOpen)) {
    return ['An approval for this was already used, and it is not known whether it ran.',
      'Find out before you sign. If it did run, your signature lets it run a second time.'];
  }
  if (approvals.some(({ used_at }) => used_at === null)) {
    return ['There is another approval for this that can still be used.', 'If you sign, both can be used.'];
  }
  return ['An approval for this was already used.', approvals.every(({ outcome }) => outcome?.status === 'not_executed')
    ? 'This is the statement of whoever carried it out.' : 'If you sign, it can be done a second time.'];
}

/** `earlier` is null when the check failed. */
export default function EarlierApprovalsNotice({ earlier }: { earlier: EarlierApprovals | null }) {
  const approvals = earlier?.approvals ?? [];
  if (earlier?.complete && approvals.length === 0) return null;
  const [heading, advice] = headingAndAdvice(approvals);
  return (
    <section
      aria-label="Earlier approvals for the same target"
      style={{ margin: '20px 0', padding: '14px 16px', borderRadius: 10, background: '#16140F', border: '1px solid #C97954', fontSize: 14, lineHeight: 1.5 }}
    >
      {approvals.length > 0 && (
        <>
          <strong style={{ color: '#E39A76' }}>{heading}</strong>
          <ul style={{ margin: '10px 0', paddingLeft: 18 }}>
            {approvals.map((approval) => (
              <li key={approval.receipt_id} style={{ marginBottom: 6, overflowWrap: 'anywhere' }}>
                {approval.used_at && `Used ${minute(approval.used_at)}${approval.used_by ? ` by ${visibleText(approval.used_by)}` : ''}. `}
                {approval.amount !== null && `${visibleText(`${approval.currency ?? 'Amount'} ${approval.amount}`)}. `}
                {whatIsKnown(approval)}
              </li>
            ))}
          </ul>
          <p style={{ margin: '0 0 6px' }}>{advice}</p>
          <p style={{ margin: 0, color: '#8A857C', fontSize: 12 }}>
            {`The same kind of action on the same target, in the last ${LOOK_BACK_DAYS} days.`}
          </p>
        </>
      )}
      {earlier && !earlier.complete && (
        <p style={{ margin: approvals.length ? '8px 0 0' : 0 }}>There are more requests for this target than could be checked.</p>
      )}
      {!earlier && (
        <strong style={{ color: '#E39A76' }}>
          It could not be checked whether this was approved before. Reload this page before you sign.
        </strong>
      )}
    </section>
  );
}
