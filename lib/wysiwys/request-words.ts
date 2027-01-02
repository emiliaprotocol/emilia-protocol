// SPDX-License-Identifier: Apache-2.0
/**
 * lib/wysiwys/request-words — what the approval page says beside the requester's own words.
 *
 * Most of a signed action says what will happen: an amount, a payee, a target. A few lines only
 * say something about it. Whoever asks for the approval writes them, and often that is the agent.
 * Nobody checks whether they are true. The signed rendering prints `risk_flags` as "Risk signals",
 * which reads like a finding of EMILIA.
 *
 * The label is part of the frozen EP-WYSIWYS-RENDER-v1 profile, and so is the line: changing
 * either would change display_hash for every approval already requested. So the page says beside
 * the line where the words come from. These notes are no part of what is signed.
 */
/**
 * The note for a rendered line, or null for a line that needs none.
 *
 * `created` is what EMILIA recorded when it took the request. Whether the request named the policy
 * is read from there, never guessed from the name: a caller could use one that looks like a default.
 */
export function requestNote(label: string, created: { policy_from_request?: unknown } = {}): string | null {
  if (label === 'Risk signals') {
    return 'This line holds only what the request sent. EMILIA has not checked it, and an empty line does not mean that there is no risk.';
  }
  return label === 'Policy' && created.policy_from_request === true
    ? 'Named by the request. EMILIA has not checked it.' : null;
}
