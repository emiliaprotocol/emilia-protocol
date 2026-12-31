// SPDX-License-Identifier: Apache-2.0
/**
 * What has to stand behind a new passkey of an approver.
 *
 * An API key speaks for the organization, and only a person's own passkey speaks
 * for that person. Enrollment is never refused for want of a confirmation, so a
 * lost phone locks nobody out. But a passkey that nobody confirmed counts for
 * nothing until UNCONFIRMED_WAIT_MS have passed. Until then every signing page of
 * that approver shows it, and any approver can take it away with a passkey.
 *
 *   nobody in the organization ever had one    it counts at once
 *   this approver has one, or had one          their own passkey confirms it
 *   this approver never had one                another approver's does, if they
 *                                              hold an authority
 *
 * A passkey that was taken away still counts as one they had. So taking one away
 * never makes the next one easier.
 *
 * Connecting a directory ends every passkey from before it. One that counted until
 * then can still confirm its owner's next one, and the first one of the organization
 * after the change, while its owner still holds a grant that they held then. So the
 * change leaves nobody waiting who can still approve on that grant, and somebody
 * whom the organization has shut off since confirms nothing. That the directory
 * knows somebody confirms nothing: it says who they are, not whose device this is.
 *
 * What the confirming passkey signs is this enrollment, and the id and the key of
 * the new passkey. It needs no storage, and stands behind nothing else.
 *
 * A passkey that has to wait gets a later valid_from. Every place that accepts an
 * approver's passkey looks at that date already: signing, consuming, policy
 * rollouts, phone pairing, and the database functions behind them.
 */
import crypto from 'node:crypto';
import { verifyAuthenticationResponse } from '@simplewebauthn/server';
import { AUTHORITY_COLUMNS, decideGuardAuthority } from './guard-authority.js';
import { logger } from './logger.js';
import { getRpConfig } from './webauthn.js';
import { assertSameOriginWebAuthnResponse } from './webauthn-client-data.js';

export const UNCONFIRMED_WAIT_MS = 72 * 60 * 60 * 1000;
/** As many as a browser is given to choose from. With more, it offers whatever it finds. */
const MOST_LISTED = 50;
/** As many rows as one read asks for where all of them have to be looked at. */
const MOST_READ = 1000;

const COLUMNS = 'credential_id, approver_id, public_key_cose, sign_count, transports, key_class, enrollment_basis, valid_from, valid_to, revoked_at';
interface Passkey {
  credential_id: string; approver_id: string; public_key_cose: string; sign_count: number | string; transports: any;
  key_class: string; enrollment_basis: string; valid_from: string | null; valid_to: string | null; revoked_at: string | null;
}

/**
 * Who stood behind a passkey when it was enrolled: a passkey of that approver, one
 * of another approver, one from before the directory was connected, or only the key.
 */
export type VouchedBy = 'own_passkey' | 'colleague' | 'before_directory' | 'enrollment_key';
export interface Vouched {
  by: VouchedBy;
  /** From when it counts. Null: at once. */
  counts_from: string | null;
  confirmed_by?: string;
  confirming_credential_id?: string;
  assertion?: unknown;
}
export interface PasskeyRefusal { status: number; code: string; detail: string; confirm?: Record<string, unknown> }

export const VOUCHED_EVENT = 'approver.passkey.vouched';
export const REMOVED_EVENT = 'approver.passkey.removed';

const UNAVAILABLE: PasskeyRefusal = { status: 503, code: 'approver_directory_unavailable', detail: 'Could not read the enrolled passkeys, so nothing was changed. Try again.' };
const CANNOT_CONFIRM: PasskeyRefusal = { status: 409, code: 'passkey_cannot_confirm', detail: 'That passkey cannot confirm this one. Send wait: true to enroll it without a confirmation.' };

/** Class A and inside its dates. Whether it was taken away is asked apart. */
const inDates = (passkey: Passkey, at: number): boolean => passkey.key_class === 'A'
  && (!passkey.valid_from || Date.parse(passkey.valid_from) <= at)
  && (!passkey.valid_to || Date.parse(passkey.valid_to) > at);
const works = (passkey: Passkey, at: number): boolean => !passkey.revoked_at && inDates(passkey, at);

const enrolled = (supabase: any, organizationId: string) => supabase.from('approver_credentials').select(COLUMNS).eq('organization_id', organizationId);
const sha256 = (...parts: string[]) => crypto.createHash('sha256').update(parts.join('\n'), 'utf8').digest('base64url');

/**
 * Passkeys from before the organization connected its directory that can still
 * confirm. A trigger ends every passkey with the first provisioning token. Such a
 * one confirms only if it counted when it ended, and its owner still holds a grant
 * of Class A that they held then. One that ended before the change was taken away
 * for another reason. Null when it cannot be read.
 */
async function endedByDirectory(supabase: any, organizationId: string, now: Date): Promise<Passkey[] | null> {
  const failed = (error: unknown) => {
    logger.error('[approver-passkeys] load of passkeys from before the directory failed:', error);
    return null;
  };
  const tokens = await supabase.from('scim_provisioning_tokens').select('created_at').eq('organization_id', organizationId).order('created_at', { ascending: true }).limit(1);
  if (tokens.error) return failed(tokens.error);
  const connected: string | undefined = tokens.data[0]?.created_at;
  if (!connected) return [];
  const old = await enrolled(supabase, organizationId).eq('enrollment_basis', 'operator_attested')
    .gte('revoked_at', connected).order('revoked_at', { ascending: false }).limit(MOST_READ);
  if (old.error) return failed(old.error);
  const counted = (old.data as Passkey[]).filter((passkey) => passkey.revoked_at
    && inDates(passkey, Date.parse(passkey.revoked_at)) && inDates(passkey, now.getTime()));
  if (counted.length === 0) return [];
  // The grants that are still in force and can have been held then: the newest passkey ended last.
  const grants = await supabase.from('authorities').select(`${AUTHORITY_COLUMNS}, created_at`)
    .eq('organization_id', organizationId).eq('subject_type', 'human_approver').eq('status', 'active').eq('assurance_class', 'A')
    .is('revoked_at', null).lte('created_at', counted[0].revoked_at).limit(MOST_READ);
  if (grants.error) return failed(grants.error);
  return counted.filter((passkey) => {
    const ended = Date.parse(passkey.revoked_at!);
    const held = (grants.data as Record<string, any>[]).filter((grant) => grant.subject_ref === passkey.approver_id
      && Date.parse(grant.created_at) <= ended && Date.parse(grant.valid_from) <= ended);
    return grantsClassA(held, organizationId, passkey.approver_id, now);
  });
}

export interface Confirming {
  by: 'own_passkey' | 'colleague';
  passkeys: Passkey[];
  /** Too many to list, so `passkeys` is empty and the browser offers whatever it finds. */
  many: boolean;
  /** They ended when the organization connected its directory. */
  beforeDirectory: boolean;
}
/** No passkey could confirm it, so all that is left is to wait. */
const nobodyConfirms = ({ passkeys, many }: Confirming): boolean => !many && passkeys.length === 0;

/** Whose passkey confirms a new one of this approver. Null for the very first of the organization. */
export async function whoConfirms(
  supabase: any,
  { organizationId, approverId, now }: { organizationId: string; approverId: string; now: Date },
): Promise<{ confirming: Confirming | null } | { refusal: PasskeyRefusal }> {
  const at = now.getTime();
  const [mine, others, ever] = await Promise.all([
    enrolled(supabase, organizationId).eq('approver_id', approverId),
    enrolled(supabase, organizationId).is('revoked_at', null).order('valid_from', { ascending: true }).limit(MOST_READ), // those that wait come last
    enrolled(supabase, organizationId).limit(1),
  ]);
  const failed = mine.error || others.error || ever.error;
  if (failed) {
    logger.error('[approver-passkeys] credential load failed:', failed);
    return { refusal: UNAVAILABLE };
  }
  if (ever.data.length === 0) return { confirming: null };
  const working = (others.data as Passkey[]).filter((passkey) => works(passkey, at));
  const before = async (by: Confirming['by'], theirs: (passkey: Passkey) => boolean): Promise<{ confirming: Confirming } | { refusal: PasskeyRefusal }> => {
    const ended = await endedByDirectory(supabase, organizationId, now);
    if (!ended) return { refusal: UNAVAILABLE };
    const passkeys = ended.filter(theirs);
    return { confirming: { by, passkeys, many: passkeys.length > MOST_LISTED, beforeDirectory: passkeys.length > 0 } };
  };
  const had = mine.data as Passkey[];
  if (had.length > 0) {
    const own = had.filter((passkey) => works(passkey, at));
    if (own.length > 0) return { confirming: { by: 'own_passkey', passkeys: own, many: false, beforeDirectory: false } };
    return before('own_passkey', (passkey) => passkey.approver_id === approverId);
  }
  const many = working.length > MOST_LISTED; // one that waits confirms nobody, so it does not count here
  if (many || working.length > 0) return { confirming: { by: 'colleague', passkeys: many ? [] : working, many, beforeDirectory: false } };
  // Nobody has one that works. Names were other names before the directory, so any of those may be theirs.
  return before('colleague', () => true);
}

/** What the enrollment page is told: who confirms, whether anybody can, and from when the passkey counts without it. */
export const describeConfirming = (confirming: Confirming, now: Date) => ({
  by: confirming.by,
  ...(confirming.beforeDirectory ? { before_directory: true } : {}),
  nobody: nobodyConfirms(confirming),
  or_counts_from: new Date(now.getTime() + UNCONFIRMED_WAIT_MS).toISOString(),
});

const holdsNul = (value: unknown): boolean => (typeof value === 'string' ? value.includes('\u0000')
  : value !== null && typeof value === 'object' && Object.entries(value).some(([name, member]) => name.includes('\u0000') || holdsNul(member)));

/** Did this passkey of the organization sign exactly this, with a finger or a code? */
async function signedBy(supabase: any, organizationId: string, passkey: Passkey, challenge: string, assertion: any): Promise<boolean> {
  const { rpID, origin } = getRpConfig();
  // What was signed is written down, and PostgreSQL stores no U+0000 in JSON.
  if (holdsNul(assertion)) return false;
  try {
    assertSameOriginWebAuthnResponse(assertion);
    const { verified, authenticationInfo } = await verifyAuthenticationResponse({
      response: assertion,
      expectedChallenge: challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserVerification: true,
      credential: {
        id: passkey.credential_id,
        publicKey: new Uint8Array(Buffer.from(passkey.public_key_cose, 'base64url')),
        counter: Number(passkey.sign_count) || 0,
        transports: passkey.transports || undefined,
      },
    });
    if (!verified) return false;
    await supabase.from('approver_credentials').update({ sign_count: authenticationInfo.newCounter }).eq('organization_id', organizationId).eq('credential_id', passkey.credential_id);
    return true;
  } catch {
    return false;
  }
}

/**
 * Whether these grants let this approver approve anything at all: one of Class A that
 * is in force. Which actions it is for and up to which amount are questions about an
 * approval, and here nothing is approved.
 */
function grantsClassA(rows: Record<string, any>[], organizationId: string, approverId: string, now: Date): boolean {
  const grants = rows.map((grant) => ({ ...grant, max_amount_usd: null }));
  return decideGuardAuthority(grants, { organizationId, approverId, requiredAssurance: 'A', at: now.toISOString() }).authorized;
}

/** The same, asked of the registry. Null when it cannot be read. */
async function holdsAuthority(supabase: any, organizationId: string, approverId: string, now: Date): Promise<boolean | null> {
  const { data, error } = await supabase.from('authorities').select(AUTHORITY_COLUMNS)
    .eq('subject_type', 'human_approver').eq('subject_ref', approverId).eq('organization_id', organizationId)
    .order('valid_from', { ascending: false }).limit(100);
  if (error) return null;
  return grantsClassA(data ?? [], organizationId, approverId, now);
}

/** Decides what stands behind this new passkey, or what is still missing. Stores nothing. */
export async function vouchForPasskey(
  supabase: any,
  { organizationId, approverId, enrollmentChallenge, credentialId, publicKey }: {
    organizationId: string;
    /** As the passkey is stored: normalized for an organization with a directory. */
    approverId: string;
    enrollmentChallenge: string;
    credentialId: string;
    publicKey: Uint8Array;
  },
  { confirmation, wait, now = new Date() }: { confirmation?: any; wait?: unknown; now?: Date },
): Promise<{ vouched: Vouched } | { refusal: PasskeyRefusal }> {
  const found = await whoConfirms(supabase, { organizationId, approverId, now });
  if ('refusal' in found) return found;
  const { confirming } = found;
  if (!confirming) return { vouched: { by: 'enrollment_key', counts_from: null } };

  const challenge = sha256('emilia-new-approver-passkey-v1', enrollmentChallenge, credentialId, Buffer.from(publicKey).toString('base64url'));
  if (confirmation === undefined || confirmation === null) {
    const said = describeConfirming(confirming, now);
    if (wait === true) return { vouched: { by: 'enrollment_key', counts_from: said.or_counts_from } };
    const who = said.nobody ? 'No passkey can confirm this one.'
      : confirming.by === 'own_passkey' ? 'This approver has a passkey already. It can confirm the new one.' : 'Another approver can confirm this passkey with theirs.';
    return { refusal: {
      status: 409,
      code: 'passkey_needs_confirmation',
      detail: `${who} Without that, send wait: true and it counts from ${said.or_counts_from}.`,
      confirm: { ...said, challenge, rpId: getRpConfig().rpID, credential_ids: confirming.many ? [] : confirming.passkeys.map((passkey) => passkey.credential_id) },
    } };
  }

  let passkey = confirming.passkeys.find((candidate) => candidate.credential_id === confirmation.id) || null;
  if (!passkey && confirming.many && !confirming.beforeDirectory && typeof confirmation.id === 'string') {
    const { data, error } = await enrolled(supabase, organizationId).eq('credential_id', confirmation.id).is('revoked_at', null).limit(1);
    if (error) return { refusal: UNAVAILABLE };
    // Asked of this very passkey: a colleague's is somebody else's. One of their own, made a moment ago, is not.
    passkey = (data as Passkey[]).find((candidate) => candidate.approver_id !== approverId && works(candidate, now.getTime())) || null;
  }
  if (!passkey || !await signedBy(supabase, organizationId, passkey, challenge, confirmation)) return { refusal: CANNOT_CONFIRM };
  // Those from before the directory were asked about their grant when they were listed.
  if (confirming.by === 'colleague' && !confirming.beforeDirectory) {
    // A passkey proves who somebody is, the registry that they may approve anything at all.
    const holds = await holdsAuthority(supabase, organizationId, passkey.approver_id, now);
    if (holds === null) return { refusal: UNAVAILABLE };
    if (!holds) return { refusal: CANNOT_CONFIRM };
  }
  const by: VouchedBy = confirming.by === 'colleague' && confirming.beforeDirectory ? 'before_directory' : confirming.by;
  return { vouched: { by, counts_from: null, confirmed_by: passkey.approver_id, confirming_credential_id: passkey.credential_id, assertion: confirmation } };
}

// --- Taking a waiting passkey away ---------------------------------------------

/** What a passkey signs to take this waiting one away. Signing it again takes away nothing else. */
export const removalChallenge = (organizationId: string, credentialId: string): string => sha256('emilia-remove-approver-passkey-v1', organizationId, credentialId);

/**
 * What the signing page needs for the button: the challenge, and the passkeys of
 * this approver that the browser may offer. With none of them, it offers whatever
 * the device has: any approver of the organization can sign.
 */
export async function removalOptions(supabase: any, { organizationId, approverId, credentialId, now = new Date() }: {
  organizationId: string; approverId: string; credentialId: string; now?: Date;
}): Promise<{ challenge: string; rpId: string; credential_ids: string[] }> {
  const { data } = await enrolled(supabase, organizationId).eq('approver_id', approverId);
  const own = ((data ?? []) as Passkey[]).filter((passkey) => works(passkey, now.getTime()));
  return { challenge: removalChallenge(organizationId, credentialId), rpId: getRpConfig().rpID, credential_ids: own.map((passkey) => passkey.credential_id) };
}

/**
 * Takes away a passkey that does not count yet. Whoever asks signs with a passkey
 * of the organization that works, or with one that ended when the directory was
 * connected. A passkey that counts already is never taken away here.
 */
export async function removeWaitingPasskey(supabase: any, { organizationId, approverIds, credentialId, assertion, now = new Date() }: {
  organizationId: string;
  /** The approver as named, and as a directory stores the name. */
  approverIds: string[];
  credentialId: unknown;
  assertion: any;
  now?: Date;
}): Promise<{ removed: { credential_id: string; approver_id: string; removed_by: string } } | { refusal: PasskeyRefusal }> {
  const at = now.getTime();
  const notWaiting: PasskeyRefusal = { status: 409, code: 'passkey_not_waiting', detail: 'This approver has no such passkey that is waiting to count.' };
  if (typeof credentialId !== 'string' || typeof assertion?.id !== 'string') return { refusal: notWaiting };
  const [target, signer] = await Promise.all([
    enrolled(supabase, organizationId).eq('credential_id', credentialId).is('revoked_at', null).limit(1),
    enrolled(supabase, organizationId).eq('credential_id', assertion.id).limit(1),
  ]);
  if (target.error || signer.error) return { refusal: UNAVAILABLE };
  const waiting = (target.data as Passkey[]).find((passkey) => approverIds.includes(passkey.approver_id) && Date.parse(passkey.valid_from ?? '') > at);
  if (!waiting) return { refusal: notWaiting };
  const cannot: PasskeyRefusal = { status: 403, code: 'passkey_cannot_remove', detail: 'That passkey cannot take this one away. It takes a passkey of your organization that works.' };
  const [passkey] = signer.data as Passkey[];
  if (!passkey) return { refusal: cannot };
  if (!works(passkey, at)) {
    const ended = await endedByDirectory(supabase, organizationId, now);
    if (!ended) return { refusal: UNAVAILABLE };
    if (!ended.some((candidate) => candidate.credential_id === passkey.credential_id)) return { refusal: cannot };
  }
  if (!await signedBy(supabase, organizationId, passkey, removalChallenge(organizationId, waiting.credential_id), assertion)) return { refusal: cannot };

  // Written down first, so that nothing is taken away without a record of who did it.
  const { error: noteErr } = await supabase.from('audit_events').insert({
    event_type: REMOVED_EVENT, actor_id: passkey.approver_id, actor_type: 'principal', target_type: 'approver_credential', target_id: waiting.credential_id, action: 'removed', before_state: null,
    after_state: { organization_id: organizationId, approver_id: waiting.approver_id, removed_by: passkey.approver_id, removing_credential_id: passkey.credential_id, assertion },
  });
  if (noteErr) {
    logger.error('[approver-passkeys] removal note failed:', noteErr);
    return { refusal: { status: 500, code: 'internal_error', detail: 'Could not record this, so nothing was taken away. Try again.' } };
  }
  const { data: ended, error } = await supabase.from('approver_credentials').update({ revoked_at: now.toISOString() })
    .eq('organization_id', organizationId).eq('credential_id', waiting.credential_id).is('revoked_at', null).gt('valid_from', now.toISOString()).select('credential_id');
  if (error) return { refusal: UNAVAILABLE };
  if (ended?.length !== 1) return { refusal: notWaiting };
  return { removed: { credential_id: waiting.credential_id, approver_id: waiting.approver_id, removed_by: passkey.approver_id } };
}
