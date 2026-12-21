// Package detect finds personal data (PII) in text. Each detector pairs a
// cheap regular expression that proposes candidates with a validator that
// confirms them (checksums, issuer ranges, format rules), so look-alikes such
// as order numbers or timestamps are rejected.
package detect

import (
	"regexp"
	"sort"
	"strings"
)

// Type identifies a kind of personal data.
type Type string

const (
	CreditCard Type = "credit_card"
	IBAN       Type = "iban"
	USSSN      Type = "us_ssn"
	Email      Type = "email"
	IsraeliID  Type = "israeli_id"
	Phone      Type = "phone"
	IPv4       Type = "ipv4"
)

// Confidence expresses how likely a finding is real.
type Confidence string

const (
	High   Confidence = "high"
	Medium Confidence = "medium"
)

// Finding is one confirmed match. Value holds the raw text and must never be
// logged or returned to callers unless explicitly requested; Masked is safe.
type Finding struct {
	Type       Type       `json:"type"`
	Start      int        `json:"start"`
	End        int        `json:"end"`
	Value      string     `json:"-"`
	Masked     string     `json:"masked"`
	Confidence Confidence `json:"confidence"`
}

type detector struct {
	typ      Type
	re       *regexp.Regexp
	validate func(string) bool
	// base confidence; detectors with weak validation are upgraded to High
	// only when a context keyword appears near the match.
	base     Confidence
	keywords []string
}

// Detectors run in precedence order: values with strong checksums claim their
// span first, so a Luhn-valid card number is never also reported as a phone
// number or an ID.
var detectors = []detector{
	{CreditCard, regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`), CreditCardValid, High, nil},
	{IBAN, regexp.MustCompile(`\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b`), IBANValid, High, nil},
	{USSSN, regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), USSSNValid, Medium, []string{"ssn", "social security"}},
	{Email, regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`), func(string) bool { return true }, High, nil},
	{IsraeliID, regexp.MustCompile(`\b\d{9}\b`), IsraeliIDValid, Medium, []string{"teudat", "zehut", "ת.ז", "תעודת זהות", "id number", "national id"}},
	{Phone, regexp.MustCompile(`(?:\+\d{1,3}[ -]?)?\b0?5\d[ -]?\d{3}[ -]?\d{4}\b|\+\d{8,15}\b`), func(string) bool { return true }, Medium, []string{"phone", "mobile", "tel", "טלפון", "נייד"}},
	{IPv4, regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`), IPv4Valid, Medium, nil},
}

// Types lists every supported detector type in precedence order.
func Types() []Type {
	out := make([]Type, len(detectors))
	for i, d := range detectors {
		out[i] = d.typ
	}
	return out
}

const contextWindow = 40

func nearKeyword(text string, start, end int, keywords []string) bool {
	if len(keywords) == 0 {
		return false
	}
	lo, hi := max(0, start-contextWindow), min(len(text), end+contextWindow)
	window := strings.ToLower(text[lo:hi])
	for _, k := range keywords {
		if strings.Contains(window, k) {
			return true
		}
	}
	return false
}

// Options narrows a scan.
type Options struct {
	// Only restricts detection to these types; empty means all.
	Only []Type
	// MinConfidence drops Medium findings when set to High.
	MinConfidence Confidence
}

func (o Options) wants(t Type) bool {
	if len(o.Only) == 0 {
		return true
	}
	for _, x := range o.Only {
		if x == t {
			return true
		}
	}
	return false
}

// Scan returns the confirmed findings in text, ordered by position, with no
// two findings overlapping.
func Scan(text string, opts Options) []Finding {
	var found []Finding
	claimed := func(s, e int) bool {
		for _, f := range found {
			if s < f.End && f.Start < e {
				return true
			}
		}
		return false
	}
	for _, d := range detectors {
		if !opts.wants(d.typ) {
			continue
		}
		for _, loc := range d.re.FindAllStringIndex(text, -1) {
			s, e := loc[0], loc[1]
			v := text[s:e]
			if claimed(s, e) || !d.validate(v) {
				continue
			}
			conf := d.base
			if conf == Medium && nearKeyword(text, s, e, d.keywords) {
				conf = High
			}
			if opts.MinConfidence == High && conf != High {
				continue
			}
			found = append(found, Finding{Type: d.typ, Start: s, End: e, Value: v, Masked: Mask(d.typ, v), Confidence: conf})
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Start < found[j].Start })
	return found
}

// Mask hides most of a value while keeping enough to recognise it.
func Mask(t Type, v string) string {
	switch t {
	case Email:
		at := strings.IndexByte(v, '@')
		if at <= 1 {
			return "*" + v[at:]
		}
		return v[:1] + strings.Repeat("*", at-1) + v[at:]
	case IPv4:
		if i := strings.LastIndexByte(v, '.'); i > 0 {
			return v[:i] + ".*"
		}
	}
	// Keep the last four significant characters; separators stay visible so
	// the masked value keeps its original shape.
	const keep = 4
	out := []byte(v)
	reveal := len(digitsOnly(v))+countLetters(v) > keep
	kept := 0
	for i := len(out) - 1; i >= 0; i-- {
		c := out[i]
		if c == ' ' || c == '-' {
			continue
		}
		if reveal && kept < keep {
			kept++
			continue
		}
		out[i] = '*'
	}
	return string(out)
}
