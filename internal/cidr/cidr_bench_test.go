package cidr

import "testing"

// sink prevents the compiler from optimizing the computation away.
var sink *Result

func BenchmarkParse(b *testing.B) {
	const in = "10.88.135.144/28"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sink, _ = Parse(in)
	}
}

func BenchmarkParseIPv6(b *testing.B) {
	const in = "2001:db8::/32"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sink, _ = Parse(in)
	}
}

func BenchmarkFormat(b *testing.B) {
	r, _ := Parse("10.88.135.144/28")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s := Format(r)
		_ = s
	}
}

func BenchmarkFormatIPv6(b *testing.B) {
	r, _ := Parse("2001:db8::/32")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s := Format(r)
		_ = s
	}
}
