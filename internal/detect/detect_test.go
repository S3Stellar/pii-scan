package detect

import (
	"strings"
	"testing"
)

func TestLuhnValid(t *testing.T) {
	cases := map[string]bool{
		"4111111111111111": true,
		"4111111111111112": false,
		"79927398713":      true,
		"0":                false,
		"12a4":             false,
	}
	for in, want := range cases {
		if got := LuhnValid(in); got != want {
			t.Errorf("LuhnValid(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestCreditCardValid(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"4111 1111 1111 1111", true},  // Visa, spaces
		{"5500-0000-0000-0004", true},  // Mastercard, dashes
		{"378282246310005", true},      // Amex 15
		{"6011111111111117", true},     // Discover
		{"4111 1111-1111 1111", false}, // mixed separators
		{"1234567812345670", false},    // Luhn-valid, unknown issuer
		{"4111111111111", false},       // Visa prefix, bad Luhn
	}
	for _, c := range cases {
		if got := CreditCardValid(c.in); got != c.want {
			t.Errorf("CreditCardValid(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestIBANValid(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"GB82 WEST 1234 5698 7654 32", true},
		{"DE89370400440532013000", true},
		{"IL620108000000099999999", true},
		{"GB82 WEST 1234 5698 7654 33", false}, // checksum
		{"DE8937040044053201300", false},       // wrong length for DE
	}
	for _, c := range cases {
		if got := IBANValid(c.in); got != c.want {
			t.Errorf("IBANValid(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestIsraeliIDValid(t *testing.T) {
	cases := map[string]bool{
		"000000018": true,
		"123456782": true,
		"123456789": false,
		"000000000": false,
		"12345":     false,
	}
	for in, want := range cases {
		if got := IsraeliIDValid(in); got != want {
			t.Errorf("IsraeliIDValid(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestUSSSNValid(t *testing.T) {
	cases := map[string]bool{
		"123-45-6789": true,
		"000-12-3456": false,
		"666-12-3456": false,
		"912-34-5678": false,
		"123-00-4567": false,
		"123-45-0000": false,
	}
	for in, want := range cases {
		if got := USSSNValid(in); got != want {
			t.Errorf("USSSNValid(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestIPv4Valid(t *testing.T) {
	cases := map[string]bool{"10.0.0.1": true, "256.1.1.1": false, "1.2.3": false, "01.2.3.4": false}
	for in, want := range cases {
		if got := IPv4Valid(in); got != want {
			t.Errorf("IPv4Valid(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestScanFindsAndMasks(t *testing.T) {
	text := "Customer dana@example.com paid with 4111 1111 1111 1111 from IBAN GB82 WEST 1234 5698 7654 32."
	got := Scan(text, Options{})
	want := []Type{Email, CreditCard, IBAN}
	if len(got) != len(want) {
		t.Fatalf("got %d findings %+v, want %d", len(got), got, len(want))
	}
	for i, f := range got {
		if f.Type != want[i] {
			t.Errorf("finding %d type = %s, want %s", i, f.Type, want[i])
		}
		if strings.Contains(f.Masked, f.Value) {
			t.Errorf("finding %d not masked: %q", i, f.Masked)
		}
	}
	if got[1].Masked != "**** **** **** 1111" {
		t.Errorf("card mask = %q", got[1].Masked)
	}
	if got[0].Masked != "d***@example.com" {
		t.Errorf("email mask = %q", got[0].Masked)
	}
}

func TestMask(t *testing.T) {
	cases := []struct {
		typ  Type
		in   string
		want string
	}{
		{IBAN, "GB82 WEST 1234 5698 7654 32", "**** **** **** **** **54 32"},
		{CreditCard, "5500-0000-0000-0004", "****-****-****-0004"},
		{USSSN, "123-45-6789", "***-**-6789"},
		{IPv4, "10.20.30.40", "10.20.30.*"},
		{Phone, "1234", "****"},
	}
	for _, c := range cases {
		if got := Mask(c.typ, c.in); got != c.want {
			t.Errorf("Mask(%s, %q) = %q, want %q", c.typ, c.in, got, c.want)
		}
	}
}

func TestScanPrecedenceNoDoubleCount(t *testing.T) {
	// A 16-digit Luhn-valid Visa must be reported once, as a card, and not
	// again as a phone number or an ID inside the same span.
	got := Scan("card 4111111111111111 end", Options{})
	if len(got) != 1 || got[0].Type != CreditCard {
		t.Fatalf("got %+v, want exactly one credit_card", got)
	}
}

func TestScanRejectsLookAlikes(t *testing.T) {
	text := "order 1234567812345670, build 2026.12.21.7, ts 123456789"
	if got := Scan(text, Options{}); len(got) != 0 {
		t.Fatalf("expected no findings, got %+v", got)
	}
}

func TestContextRaisesConfidence(t *testing.T) {
	plain := Scan("ref 123456782", Options{})
	keyed := Scan("teudat zehut: 123456782", Options{})
	if len(plain) != 1 || plain[0].Confidence != Medium {
		t.Fatalf("plain = %+v, want one medium finding", plain)
	}
	if len(keyed) != 1 || keyed[0].Confidence != High {
		t.Fatalf("keyed = %+v, want one high finding", keyed)
	}
	if got := Scan("ref 123456782", Options{MinConfidence: High}); len(got) != 0 {
		t.Fatalf("MinConfidence=high should drop medium findings, got %+v", got)
	}
}

func TestOnlyFilter(t *testing.T) {
	got := Scan("a@b.io 4111111111111111", Options{Only: []Type{Email}})
	if len(got) != 1 || got[0].Type != Email {
		t.Fatalf("got %+v, want only email", got)
	}
}

func FuzzScan(f *testing.F) {
	f.Add("4111 1111 1111 1111 a@b.io GB82 WEST 1234 5698 7654 32")
	f.Add("")
	f.Add("ת.ז 123456782")
	f.Fuzz(func(t *testing.T, s string) {
		prevEnd := -1
		for _, fd := range Scan(s, Options{}) {
			if fd.Start < prevEnd || fd.End > len(s) || fd.Start >= fd.End {
				t.Fatalf("bad span %+v for input len %d", fd, len(s))
			}
			prevEnd = fd.End
		}
	})
}

func BenchmarkScan(b *testing.B) {
	line := strings.Repeat("lorem ipsum dolor sit amet 4111 1111 1111 1111 contact dana@example.com ", 20)
	b.SetBytes(int64(len(line)))
	for b.Loop() {
		Scan(line, Options{})
	}
}
