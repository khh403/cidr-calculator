// Package cidr computes IPv4 and IPv6 CIDR block properties, reproducing the
// output of the https://cidr.xyz calculator field-for-field for IPv4 and
// generalizing the same computation to 128 bits for IPv6.
//
// IPv4 path mirrors cidr.xyz's shipped Netmask library exactly:
//
//	size      = 2^(32 - prefix)
//	base      = ip & mask
//	first     = prefix <= 30 ? base + 1        : base              // /31,/32
//	last      = prefix <= 30 ? base + size - 2 : base + size - 1
//	broadcast = prefix <= 30 ? base + size - 1 : none
//
// IPv4 arithmetic is done in uint64 so the /0 case (size = 2^32, which
// overflows uint32) and the /31, /32 edge cases behave identically to the
// JavaScript reference.
//
// IPv6 generalizes the same model to 128 bits. IPv6 has no broadcast (RFC 4291
// reserves all addresses as unicast/anycast), but to keep one consistent model
// across both families the "Broadcast IP" field reports the block's last
// address (base+size-1) for prefix <= 126 and "None" for /127, /128 — the
// direct 128-bit analog of the v4 /31, /32 rule. /127 is point-to-point (like
// v4 /31), /128 is a single host (like v4 /32). Arithmetic uses math/big.Int
// because 2^128 overflows uint64.
//
// cidr.xyz itself ships only an IPv4 calculator, so there is no IPv6 reference
// to match field-for-field; the IPv6 fields are the faithful generalization of
// the verified IPv4 computation.
package cidr

import (
	"errors"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
)

// IPVersion distinguishes IPv4 and IPv6 results.
type IPVersion int

const (
	// IPv4 is the 32-bit address family.
	IPv4 IPVersion = 4
	// IPv6 is the 128-bit address family.
	IPv6 IPVersion = 6
)

// Sentinel errors for the testable failure modes. Wrap with %w to keep
// errors.Is usable for callers that want to branch on cause.
var (
	ErrEmptyInput    = errors.New("empty input")
	ErrMissingPrefix = errors.New("missing prefix")
	ErrInvalidIP     = errors.New("invalid ip address")
	ErrInvalidPrefix = errors.New("invalid prefix")
)

// Result holds the cidr.xyz-faithful computation for a single CIDR. Every
// string field matches the label and value cidr.xyz renders for IPv4; for
// IPv6 the same labels carry the generalized 128-bit values.
type Result struct {
	Version     IPVersion // address family of the parsed input
	Input       string    // original input, e.g. "10.0.0.0/24"
	Binary      string    // 32- or 128-bit binary of the input IP (cidr.xyz bit map)
	Netmask     string    // dotted-decimal (v4) or compressed hex (v6) netmask
	BaseIP      string    // "CIDR Base IP": network address
	BroadcastIP string    // "Broadcast IP": "None" for /31,/32 (v4) and /127,/128 (v6)
	Count       string    // "Count": address count with locale grouping, e.g. "4,294,967,296"
	FirstUsable string    // "First Usable IP"
	LastUsable  string    // "Last Usable IP"
}

// Parse parses an IPv4 or IPv6 CIDR in "host/prefix" form and returns the
// computed Result. The address family is auto-detected from the input: a host
// containing ':' is IPv6, otherwise IPv4. prefix must be 0-32 for IPv4 and
// 0-128 for IPv6.
func Parse(s string) (*Result, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, ErrEmptyInput
	}

	host, prefixStr, found := strings.Cut(s, "/")
	if !found {
		return nil, fmt.Errorf("%w: %q", ErrMissingPrefix, s)
	}

	if strings.Contains(host, ":") {
		return parseV6(s, host, prefixStr)
	}
	return parseV4(s, host, prefixStr)
}

// parseV4 parses an IPv4 CIDR, reproducing cidr.xyz's Netmask library exactly.
// prefix must be an integer 0-32; each octet 0-255.
func parseV4(input, host, prefixStr string) (*Result, error) {
	octets := strings.Split(host, ".")
	if len(octets) != 4 {
		return nil, fmt.Errorf("%w: %q (expected 4 octets)", ErrInvalidIP, host)
	}

	var ip uint64
	for i, o := range octets {
		v, err := strconv.Atoi(o)
		if err != nil || v < 0 || v > 255 {
			return nil, fmt.Errorf("%w: %q (octet %d out of range)", ErrInvalidIP, host, i+1)
		}
		ip = ip<<8 | uint64(v)
	}

	prefix, err := strconv.Atoi(prefixStr)
	if err != nil || prefix < 0 || prefix > 32 {
		return nil, fmt.Errorf("%w: %q (must be 0-32)", ErrInvalidPrefix, prefixStr)
	}

	return computeV4(input, ip, prefix), nil
}

// computeV4 applies the cidr.xyz formulas. ip is the raw input IP (used for the
// binary bit map, exactly as cidr.xyz derives its bit grid from the input
// octets); the network fields are derived from the masked base.
func computeV4(input string, ip uint64, prefix int) *Result {
	var mask uint64
	if prefix > 0 {
		mask = uint64(0xFFFFFFFF) << (32 - prefix) & 0xFFFFFFFF
	}

	base := ip & mask
	size := uint64(1) << (32 - prefix) // 2^(32-prefix); /0 => 2^32

	first := base
	last := base + size - 1
	broadcast := uint64(0)
	hasBroadcast := false
	if prefix <= 30 {
		first = base + 1
		last = base + size - 2
		broadcast = base + size - 1
		hasBroadcast = true
	}

	r := &Result{Version: IPv4, Input: input}
	r.Binary = toBinary(ip, 32)
	r.Netmask = long2ip(mask)
	r.BaseIP = long2ip(base)
	if hasBroadcast {
		r.BroadcastIP = long2ip(broadcast)
	} else {
		r.BroadcastIP = "None"
	}
	r.Count = groupDecimal(size) // size fits uint64 for all v4 prefixes
	r.FirstUsable = long2ip(first)
	r.LastUsable = long2ip(last)
	return r
}

// parseV6 parses an IPv6 CIDR. The host text is parsed by net.ParseIP, which
// handles :: compression and embedded IPv4 notation; prefix must be 0-128.
func parseV6(input, host, prefixStr string) (*Result, error) {
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() != nil {
		// To4()!=nil rejects v4-mapped v6 text such as "::ffff:10.0.0.1" —
		// those expose a v4 view and would misrender as a 32-bit value, so we
		// require a genuine 128-bit v6 address.
		return nil, fmt.Errorf("%w: %q (not a valid ipv6 address)", ErrInvalidIP, host)
	}

	prefix, err := strconv.Atoi(prefixStr)
	if err != nil || prefix < 0 || prefix > 128 {
		return nil, fmt.Errorf("%w: %q (must be 0-128)", ErrInvalidPrefix, prefixStr)
	}

	ipInt := new(big.Int).SetBytes(ip.To16())
	return computeV6(input, ipInt, prefix), nil
}

// computeV6 generalizes the cidr.xyz model to 128 bits. ip is the raw input IP
// (used for the binary bit map); network fields derive from the masked base.
func computeV6(input string, ip *big.Int, prefix int) *Result {
	const bits = 128

	// mask = NOT(2^(128-prefix) - 1), clamped to 128 bits => leading `prefix`
	// one-bits followed by (128-prefix) zero-bits.
	hostOnes := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(bits-prefix)), big.NewInt(1))
	mask := new(big.Int).Not(hostOnes)
	mask128 := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(bits)), big.NewInt(1)) // 2^128-1
	mask.And(mask, mask128)

	base := new(big.Int).And(ip, mask)
	size := new(big.Int).Lsh(big.NewInt(1), uint(bits-prefix)) // 2^(128-prefix)

	// Generalized /31,/32 rule: prefix <= bits-2 uses base+1 .. base+size-2,
	// broadcast = base+size-1; otherwise (/127,/128) broadcast=None,
	// first=base, last=base+size-1.
	first := new(big.Int).Set(base)
	last := new(big.Int).Add(base, new(big.Int).Sub(size, big.NewInt(1)))
	broadcast := big.NewInt(0)
	hasBroadcast := false
	if prefix <= bits-2 {
		first = new(big.Int).Add(base, big.NewInt(1))
		last = new(big.Int).Add(base, new(big.Int).Sub(size, big.NewInt(2)))
		broadcast = new(big.Int).Add(base, new(big.Int).Sub(size, big.NewInt(1)))
		hasBroadcast = true
	}

	r := &Result{Version: IPv6, Input: input}
	r.Binary = toBinaryBig(ip, bits)
	r.Netmask = intToIP(mask).String()
	r.BaseIP = intToIP(base).String()
	if hasBroadcast {
		r.BroadcastIP = intToIP(broadcast).String()
	} else {
		r.BroadcastIP = "None"
	}
	r.Count = groupBigInt(size)
	r.FirstUsable = intToIP(first).String()
	r.LastUsable = intToIP(last).String()
	return r
}

// long2ip renders a 32-bit value as dotted-decimal. n is masked to 32 bits so
// callers may pass uint64 intermediates safely.
func long2ip(n uint64) string {
	n &= 0xFFFFFFFF
	b := make([]byte, 0, 15)
	b = strconv.AppendUint(b, n>>24, 10)
	b = append(b, '.')
	b = strconv.AppendUint(b, (n>>16)&0xFF, 10)
	b = append(b, '.')
	b = strconv.AppendUint(b, (n>>8)&0xFF, 10)
	b = append(b, '.')
	b = strconv.AppendUint(b, n&0xFF, 10)
	return string(b)
}

// intToIP renders a non-negative big.Int (clamped to 128 bits) as a canonical
// RFC 5952 IPv6 string via net.IP.String. Panics only if z is negative, which
// never happens here — every input is parsed from an address or derived by
// addition/subtraction of non-negative values bounded by 2^128.
func intToIP(z *big.Int) net.IP {
	b := make([]byte, 16)
	z.FillBytes(b) // left-zero-pads to 16 bytes
	return net.IP(b)
}

// toBinary returns the `bits`-wide binary representation of ip, MSB first,
// matching cidr.xyz's bit map (e.g. 10.88.135.144 => "00001010010110001000011110010000").
// Supports 32- and 128-bit widths.
func toBinary(ip uint64, bits int) string {
	var b strings.Builder
	b.Grow(bits)
	for i := bits - 1; i >= 0; i-- {
		if (ip>>uint(i))&1 == 1 {
			b.WriteByte('1')
		} else {
			b.WriteByte('0')
		}
	}
	return b.String()
}

// toBinaryBig returns the `bits`-wide binary representation of a big.Int, MSB
// first, used for 128-bit IPv6 addresses that do not fit in a uint64.
func toBinaryBig(ip *big.Int, bits int) string {
	var b strings.Builder
	b.Grow(bits)
	for i := bits - 1; i >= 0; i-- {
		if ip.Bit(i) == 1 {
			b.WriteByte('1')
		} else {
			b.WriteByte('0')
		}
	}
	return b.String()
}
