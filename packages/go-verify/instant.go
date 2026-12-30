// SPDX-License-Identifier: Apache-2.0
package emiliaverify

import (
	"regexp"
	"time"
)

// instantProfile is the one form of time text this package reads:
//
//	YYYY-MM-DD "T" hh:mm:ss [ "." 1*DIGIT ] ( "Z" / ( "+" / "-" ) hh:mm )
//
// This is RFC 3339 with an upper-case T and Z and an explicit offset. It stands
// before time.Parse because time.Parse also takes a one-digit hour, a comma
// before the fraction, and an offset of 24 hours or 60 minutes.
var instantProfile = regexp.MustCompile(
	`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`,
)

// parseMillis reads time text to milliseconds since 1970 UTC. Everything that
// is not in instantProfile, or that names a date or time that does not exist (30
// February, hour 24, second 60), is unreadable. A fraction may have any number
// of digits; what lies below a millisecond is cut off, never rounded. "-00:00" is
// read as UTC. The JavaScript (packages/verify/src/instant.ts) and Python
// (emilia_verify/_instant.py) verifiers read exactly the same texts to exactly
// the same millisecond. All three are held to
// conformance/vectors/time-text.v1.json.
func parseMillis(text string) (int64, bool) {
	if !instantProfile.MatchString(text) {
		return 0, false
	}
	t, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return 0, false
	}
	return t.UnixMilli(), true
}

// instantOf reads a value as presented. Anything that is not a string is unreadable.
func instantOf(value any) (int64, bool) {
	text, ok := value.(string)
	if !ok {
		return 0, false
	}
	return parseMillis(text)
}
