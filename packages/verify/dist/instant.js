// SPDX-License-Identifier: Apache-2.0
/**
 * The one reading of time text in this package.
 *
 *   YYYY-MM-DD "T" hh:mm:ss [ "." 1*DIGIT ] ( "Z" / ( "+" / "-" ) hh:mm )
 *
 * This is RFC 3339 with an upper-case T and Z and an explicit offset, holding a
 * date and time that exist. Everything else is unreadable: a date alone, a
 * missing offset, a space for the T, lower case, 30 February, hour 24, second
 * 60, an offset past 23:59, any leading or trailing character. A fraction may
 * have any number of digits; what lies below a millisecond is cut off, never
 * rounded. "-00:00" is read as UTC.
 *
 * The Python (`emilia_verify/_instant.py`) and Go (`parseMillis`) verifiers read
 * exactly the same texts to exactly the same millisecond. All three are held to
 * the table in conformance/vectors/time-text.v1.json.
 */
const RFC3339 = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(?:Z|([+-])(\d{2}):(\d{2}))$/;
/** Milliseconds since 1970 UTC, or NaN when `value` is not readable time text. */
export function parseInstant(value) {
    if (typeof value !== 'string')
        return NaN;
    const match = RFC3339.exec(value);
    if (!match)
        return NaN;
    const [, year, month, day, hour, minute, second, fraction = '', sign, offsetHour = '0', offsetMinute = '0'] = match;
    if (Number(offsetHour) > 23 || Number(offsetMinute) > 59)
        return NaN;
    const local = new Date(0);
    local.setUTCFullYear(Number(year), Number(month) - 1, Number(day));
    local.setUTCHours(Number(hour), Number(minute), Number(second), Number(fraction.slice(0, 3).padEnd(3, '0')));
    // A date or time that does not exist has rolled over into another one.
    if (local.toISOString().slice(0, 19) !== value.slice(0, 19))
        return NaN;
    const offsetMs = (Number(offsetHour) * 60 + Number(offsetMinute)) * 60_000;
    return local.getTime() + (sign === '-' ? offsetMs : -offsetMs);
}
//# sourceMappingURL=instant.js.map