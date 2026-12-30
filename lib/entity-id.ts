// SPDX-License-Identifier: Apache-2.0

/**
 * The form of a row ID (entities.id). Several lookups take a row ID or an entity
 * ID and tell them apart by this form, so no entity ID may have it.
 */
export const ROW_ID_FORM = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
