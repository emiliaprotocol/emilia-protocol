// SPDX-License-Identifier: Apache-2.0
import { destinationText, type DestinationOrder } from './destination.js';
import { decide, type CheckAnswer } from './verdict.js';
import { normalizeDomain } from '../standing/domain-name.js';

/** Obtain these independently of the incoming order. A missing current revision stops the check. */
export interface BuyerContext {
  buyer: string;
  supplier: string;
  number: string;
  currentRevision: string | null;
  keys: string[];
}

export async function checkDestination(context: BuyerContext, answer: CheckAnswer, received: DestinationOrder, now = Date.now) {
  const { buyer, supplier, number, currentRevision, keys } = context;
  if (!buyer || normalizeDomain(buyer) !== buyer || answer.company !== buyer || !keys?.length) return 'unverified_buyer';
  if (!currentRevision) return 'revision_unavailable';
  let order: DestinationOrder;
  try {
    order = structuredClone(received);
    destinationText(buyer, order);
  } catch {
    return 'invalid_order';
  }
  if (order.number !== number || order.destination.supplier !== supplier || order.destination.revision !== currentRevision) {
    return 'wrong_order_or_revision';
  }
  return (await decide(answer, order, now, [...keys])).says;
}
