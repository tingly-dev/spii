package spii

import (
	"net"
	"strings"
)

func init() {
	registerRegex(TypeEmail,
		`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}\b`,
		nil,
	)

	// Order matters: the +86-prefixed and bare CN patterns are registered
	// before the generic international pattern so they claim the byte range
	// first (registry.Detect keeps the first detector to claim a range).
	registerRegex(TypePhoneCN, `\+86[-\s]?1[3-9]\d{9}\b`, nil)
	registerRegex(TypePhoneCN, `\b1[3-9]\d{9}\b`, nil)
	// Landline: 0 + 2-3 digit area code + 7-8 digit local number, e.g. 010-12345678.
	registerRegex(TypePhoneCN, `\b0\d{2,3}-\d{7,8}\b`, nil)

	// Generic E.164-ish international number: leading '+', country code,
	// 7-14 more digits, optional separators. Validated by digit count only
	// (8-15 digits total) to keep the regex itself simple.
	registerRegex(TypePhoneIntl, `\+[1-9]\d{0,3}(?:[-\s]?\d){6,13}\b`, func(match string) bool {
		digits := stripNonDigits(match)
		return len(digits) >= 8 && len(digits) <= 15
	})

	// A run of digits, each optionally followed by one space or dash, 13-19
	// digits total. Not tied to one grouping style (4-4-4-4 vs Amex's
	// 4-6-5) because real-world spacing varies and a rigid group pattern
	// silently drops digits from groups it doesn't expect.
	registerRegex(TypeCreditCard,
		`\b\d(?:[ -]?\d){12,18}\b`,
		func(match string) bool {
			digits := strings.NewReplacer(" ", "", "-", "").Replace(match)
			if len(digits) < 13 || len(digits) > 19 {
				return false
			}
			return luhnValid(digits) && hasKnownCardPrefix(digits)
		},
	)

	registerRegex(TypeCNResidentID, `\b\d{17}[\dXx]\b`, func(match string) bool {
		if !cnResidentIDValid(match) {
			return false
		}
		return looksLikeDateYYYYMMDD(match[6:14])
	})

	// Current PRC passport number formats: ordinary ("E"), official ("S"/"D"),
	// or diplomatic ("P")/public-affairs electronic ("G"), each followed by
	// 8 digits.
	registerRegex(TypeCNPassport, `\b[EeSsDdGgPp]\d{8}\b`, nil)

	registerRegex(TypeUSSSN, `\b\d{3}-\d{2}-\d{4}\b`, func(match string) bool {
		area, group, serial := match[0:3], match[4:6], match[7:11]
		if area == "000" || area == "666" || area >= "900" {
			return false
		}
		if group == "00" {
			return false
		}
		return serial != "0000"
	})

	registerRegex(TypeIPAddress, `\b\d{1,3}(?:\.\d{1,3}){3}\b`, func(match string) bool {
		ip := net.ParseIP(match)
		return ip != nil && ip.To4() != nil
	})
	registerRegex(TypeIPAddress, `\b(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}\b`, func(match string) bool {
		ip := net.ParseIP(match)
		return ip != nil && ip.To4() == nil
	})
}

// hasKnownCardPrefix checks the issuer prefix ranges for the networks this
// detector targets, cutting down on Luhn-valid-by-coincidence false
// positives from arbitrary digit runs.
func hasKnownCardPrefix(digits string) bool {
	switch len(digits) {
	case 13:
		return digits[0] == '4' // Visa (old 13-digit form)
	case 15:
		return digits[0] == '3' && (digits[1] == '4' || digits[1] == '7') // Amex
	case 16:
		if digits[0] == '4' {
			return true // Visa
		}
		if digits[:2] >= "51" && digits[:2] <= "55" {
			return true // Mastercard (old range)
		}
		if digits[:4] >= "2221" && digits[:4] <= "2720" {
			return true // Mastercard (2017+ range)
		}
		if digits[:2] == "62" {
			return true // UnionPay
		}
		if digits[:4] == "6011" || digits[:2] == "65" {
			return true // Discover
		}
		if digits[:3] >= "644" && digits[:3] <= "649" {
			return true // Discover
		}
		return false
	case 19:
		return digits[:2] == "62" // UnionPay (19-digit form)
	default:
		return false
	}
}
