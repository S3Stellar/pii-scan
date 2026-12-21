package detect

import (
	"strconv"
	"strings"
)

// digitsOnly returns s with every non-digit removed.
func digitsOnly(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// countLetters returns the number of ASCII letters in s.
func countLetters(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if c := s[i] | 0x20; c >= 'a' && c <= 'z' {
			n++
		}
	}
	return n
}

// LuhnValid reports whether a digit string passes the Luhn (mod-10) check
// used by payment card numbers.
func LuhnValid(digits string) bool {
	if len(digits) < 2 {
		return false
	}
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		c := digits[i]
		if c < '0' || c > '9' {
			return false
		}
		d := int(c - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// cardIssuerKnown checks the issuer identification number (IIN) prefix and the
// length range for the major card networks. Random digit runs that happen to
// pass Luhn (1 in 10) are filtered out here.
func cardIssuerKnown(d string) bool {
	n := len(d)
	prefix := func(k int) int {
		if n < k {
			return -1
		}
		v, _ := strconv.Atoi(d[:k])
		return v
	}
	switch {
	case d[0] == '4': // Visa
		return n == 13 || n == 16 || n == 19
	case prefix(2) >= 51 && prefix(2) <= 55, prefix(4) >= 2221 && prefix(4) <= 2720: // Mastercard
		return n == 16
	case prefix(2) == 34 || prefix(2) == 37: // American Express
		return n == 15
	case prefix(4) == 6011, prefix(2) == 65, prefix(3) >= 644 && prefix(3) <= 649: // Discover
		return n >= 16 && n <= 19
	case prefix(4) >= 3528 && prefix(4) <= 3589: // JCB
		return n >= 16 && n <= 19
	case prefix(3) >= 300 && prefix(3) <= 305, prefix(2) == 36, prefix(2) == 38: // Diners Club
		return n >= 14 && n <= 19
	}
	return false
}

// CreditCardValid validates a candidate that may contain spaces or dashes.
// Separators must be used consistently (all spaces or all dashes).
func CreditCardValid(raw string) bool {
	if strings.ContainsRune(raw, ' ') && strings.ContainsRune(raw, '-') {
		return false
	}
	d := digitsOnly(raw)
	if len(d) < 13 || len(d) > 19 {
		return false
	}
	return cardIssuerKnown(d) && LuhnValid(d)
}

// ibanLengths holds the official IBAN length for common countries. Countries
// missing from the table fall back to the generic 15-34 range.
var ibanLengths = map[string]int{
	"IL": 23, "DE": 22, "GB": 22, "FR": 27, "ES": 24, "IT": 27, "NL": 18,
	"BE": 16, "CH": 21, "AT": 20, "IE": 22, "PT": 25, "PL": 28, "SE": 24,
	"NO": 15, "DK": 18, "FI": 18, "GR": 27, "LU": 20, "AE": 23, "SA": 24,
}

// IBANValid applies the ISO 13616 checks: country length and mod-97 == 1.
func IBANValid(raw string) bool {
	s := strings.ToUpper(strings.ReplaceAll(raw, " ", ""))
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	if want, ok := ibanLengths[s[:2]]; ok && len(s) != want {
		return false
	}
	// Move the first four characters to the end, map letters to 10..35 and
	// compute the remainder digit by digit to avoid big-integer arithmetic.
	rearranged := s[4:] + s[:4]
	rem := 0
	for i := 0; i < len(rearranged); i++ {
		c := rearranged[i]
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			v := int(c-'A') + 10
			rem = (rem*100 + v) % 97
		default:
			return false
		}
	}
	return rem == 1
}

// IsraeliIDValid checks the Teudat Zehut check digit: weights 1,2,1,2...
// from the left over the 9-digit (zero-padded) number, two-digit products are
// reduced to their digit sum, and the total must be divisible by 10.
func IsraeliIDValid(raw string) bool {
	d := digitsOnly(raw)
	if len(d) < 5 || len(d) > 9 {
		return false
	}
	d = strings.Repeat("0", 9-len(d)) + d
	if d == "000000000" {
		return false
	}
	sum := 0
	for i := 0; i < 9; i++ {
		v := int(d[i]-'0') * (i%2 + 1)
		if v > 9 {
			v -= 9
		}
		sum += v
	}
	return sum%10 == 0
}

// USSSNValid rejects numbers the Social Security Administration never issues.
func USSSNValid(raw string) bool {
	d := digitsOnly(raw)
	if len(d) != 9 {
		return false
	}
	area, group, serial := d[:3], d[3:5], d[5:]
	if area == "000" || area == "666" || area[0] == '9' {
		return false
	}
	return group != "00" && serial != "0000"
}

// IPv4Valid checks four dot-separated octets in 0..255 without leading zeros.
func IPv4Valid(raw string) bool {
	parts := strings.Split(raw, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 || (len(p) > 1 && p[0] == '0') {
			return false
		}
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || v > 255 {
			return false
		}
	}
	return true
}
