package cidr

import (
	"math/big"
	"strconv"
	"strings"
)

// groupDecimal formats n with comma thousands grouping, reproducing
// JavaScript's Number.prototype.toLocaleString in an en-US locale:
// 256 => "256", 65536 => "65,536", 4294967296 => "4,294,967,296".
func groupDecimal(n uint64) string {
	return groupString(strconv.FormatUint(n, 10))
}

// groupBigInt formats z with comma thousands grouping. IPv6 counts reach 2^128
// (~3.40e38), far beyond uint64, so the grouping operates on the decimal text.
func groupBigInt(z *big.Int) string {
	return groupString(z.String())
}

// groupString inserts a comma every three digits from the right.
func groupString(s string) string {
	if len(s) <= 3 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + len(s)/3)
	first := len(s) % 3
	if first == 0 {
		first = 3
	}
	b.WriteString(s[:first])
	for i := first; i < len(s); i += 3 {
		b.WriteByte(',')
		b.WriteString(s[i : i+3])
	}
	return b.String()
}
