package cidr

import (
	"errors"
	"fmt"
	"testing"
)

// expected values are derived from the cidr.xyz Netmask library source
// (Cidr.CP4HmwzC.js), not guessed. /0 uses size=2^32; /31,/32 take the
// prefix>30 branch (Broadcast="None", First=base, Last=base+size-1).
func TestParse(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    *Result
		wantErr error
	}{
		{
			name:  "homepage example /28",
			input: "10.88.135.144/28",
			want: &Result{
				Version: IPv4,
				Input:   "10.88.135.144/28", Binary: "00001010010110001000011110010000",
				Netmask: "255.255.255.240", BaseIP: "10.88.135.144", BroadcastIP: "10.88.135.159",
				Count: "16", FirstUsable: "10.88.135.145", LastUsable: "10.88.135.158",
			},
		},
		{
			name:  "class c /24",
			input: "10.0.0.0/24",
			want: &Result{
				Version: IPv4,
				Input:   "10.0.0.0/24", Binary: "00001010000000000000000000000000",
				Netmask: "255.255.255.0", BaseIP: "10.0.0.0", BroadcastIP: "10.0.0.255",
				Count: "256", FirstUsable: "10.0.0.1", LastUsable: "10.0.0.254",
			},
		},
		{
			name:  "host bits set get masked",
			input: "192.168.1.50/24",
			want: &Result{
				Version: IPv4,
				Input:   "192.168.1.50/24", Binary: "11000000101010000000000100110010",
				Netmask: "255.255.255.0", BaseIP: "192.168.1.0", BroadcastIP: "192.168.1.255",
				Count: "256", FirstUsable: "192.168.1.1", LastUsable: "192.168.1.254",
			},
		},
		{
			name:  "/16 with grouping",
			input: "172.16.0.0/16",
			want: &Result{
				Version: IPv4,
				Input:   "172.16.0.0/16", Binary: "10101100000100000000000000000000",
				Netmask: "255.255.0.0", BaseIP: "172.16.0.0", BroadcastIP: "172.16.255.255",
				Count: "65,536", FirstUsable: "172.16.0.1", LastUsable: "172.16.255.254",
			},
		},
		{
			name:  "/8 grouping",
			input: "10.0.0.0/8",
			want: &Result{
				Version: IPv4,
				Input:   "10.0.0.0/8", Binary: "00001010000000000000000000000000",
				Netmask: "255.0.0.0", BaseIP: "10.0.0.0", BroadcastIP: "10.255.255.255",
				Count: "16,777,216", FirstUsable: "10.0.0.1", LastUsable: "10.255.255.254",
			},
		},
		{
			name:  "/30 two usable",
			input: "10.0.0.0/30",
			want: &Result{
				Version: IPv4,
				Input:   "10.0.0.0/30", Binary: "00001010000000000000000000000000",
				Netmask: "255.255.255.252", BaseIP: "10.0.0.0", BroadcastIP: "10.0.0.3",
				Count: "4", FirstUsable: "10.0.0.1", LastUsable: "10.0.0.2",
			},
		},
		{
			name:  "/31 point to point no broadcast",
			input: "10.0.0.0/31",
			want: &Result{
				Version: IPv4,
				Input:   "10.0.0.0/31", Binary: "00001010000000000000000000000000",
				Netmask: "255.255.255.254", BaseIP: "10.0.0.0", BroadcastIP: "None",
				Count: "2", FirstUsable: "10.0.0.0", LastUsable: "10.0.0.1",
			},
		},
		{
			name:  "/32 single host",
			input: "10.0.0.5/32",
			want: &Result{
				Version: IPv4,
				Input:   "10.0.0.5/32", Binary: "00001010000000000000000000000101",
				Netmask: "255.255.255.255", BaseIP: "10.0.0.5", BroadcastIP: "None",
				Count: "1", FirstUsable: "10.0.0.5", LastUsable: "10.0.0.5",
			},
		},
		{
			name:  "/0 entire v4 space grouping",
			input: "0.0.0.0/0",
			want: &Result{
				Version: IPv4,
				Input:   "0.0.0.0/0", Binary: "00000000000000000000000000000000",
				Netmask: "0.0.0.0", BaseIP: "0.0.0.0", BroadcastIP: "255.255.255.255",
				Count: "4,294,967,296", FirstUsable: "0.0.0.1", LastUsable: "255.255.255.254",
			},
		},
		// IPv6 cases: the v4 model generalized to 128 bits. Expected values are
		// derived from the same formulas (size=2^(128-prefix), base=ip&mask,
		// /127,/128 take the prefix>126 branch) and rendered via net.IP.String.
		{
			name:  "v6 documentation prefix /32",
			input: "2001:db8::/32",
			want: &Result{
				Version: IPv6,
				Input:   "2001:db8::/32",
				Binary:  "00100000000000010000110110111000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
				Netmask: "ffff:ffff::", BaseIP: "2001:db8::", BroadcastIP: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
				Count: "79,228,162,514,264,337,593,543,950,336", FirstUsable: "2001:db8::1", LastUsable: "2001:db8:ffff:ffff:ffff:ffff:ffff:fffe",
			},
		},
		{
			name:  "v6 /64 grouping past uint64",
			input: "2001:db8::/64",
			want: &Result{
				Version: IPv6,
				Input:   "2001:db8::/64",
				Binary:  "00100000000000010000110110111000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
				Netmask: "ffff:ffff:ffff:ffff::", BaseIP: "2001:db8::", BroadcastIP: "2001:db8::ffff:ffff:ffff:ffff",
				Count: "18,446,744,073,709,551,616", FirstUsable: "2001:db8::1", LastUsable: "2001:db8::ffff:ffff:ffff:fffe",
			},
		},
		{
			name:  "v6 /127 point to point no broadcast",
			input: "2001:db8::/127",
			want: &Result{
				Version: IPv6,
				Input:   "2001:db8::/127",
				Binary:  "00100000000000010000110110111000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
				Netmask: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", BaseIP: "2001:db8::", BroadcastIP: "None",
				Count: "2", FirstUsable: "2001:db8::", LastUsable: "2001:db8::1",
			},
		},
		{
			name:  "v6 /128 single host",
			input: "2001:db8::1/128",
			want: &Result{
				Version: IPv6,
				Input:   "2001:db8::1/128",
				Binary:  "00100000000000010000110110111000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
				Netmask: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", BaseIP: "2001:db8::1", BroadcastIP: "None",
				Count: "1", FirstUsable: "2001:db8::1", LastUsable: "2001:db8::1",
			},
		},
		{
			name:  "v6 /0 entire v6 space grouping",
			input: "::/0",
			want: &Result{
				Version: IPv6,
				Input:   "::/0",
				Binary:  "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
				Netmask: "::", BaseIP: "::", BroadcastIP: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
				Count: "340,282,366,920,938,463,463,374,607,431,768,211,456", FirstUsable: "::1", LastUsable: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe",
			},
		},
		{
			name:  "v6 link-local /10 host bits masked",
			input: "fe80::1/10",
			want: &Result{
				Version: IPv6,
				Input:   "fe80::1/10",
				Binary:  "11111110100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
				Netmask: "ffc0::", BaseIP: "fe80::", BroadcastIP: "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
				Count: "332,306,998,946,228,968,225,951,765,070,086,144", FirstUsable: "fe80::1", LastUsable: "febf:ffff:ffff:ffff:ffff:ffff:ffff:fffe",
			},
		},
		{name: "empty input", input: "", wantErr: ErrEmptyInput},
		{name: "missing prefix", input: "10.0.0.0", wantErr: ErrMissingPrefix},
		{name: "prefix out of range high", input: "10.0.0.0/33", wantErr: ErrInvalidPrefix},
		{name: "prefix negative", input: "10.0.0.0/-1", wantErr: ErrInvalidPrefix},
		{name: "prefix non-numeric", input: "10.0.0.0/abc", wantErr: ErrInvalidPrefix},
		{name: "three octets", input: "10.0.0/24", wantErr: ErrInvalidIP},
		{name: "octet over 255", input: "10.0.0.300/24", wantErr: ErrInvalidIP},
		{name: "non-numeric octet", input: "10.0.0.a/24", wantErr: ErrInvalidIP},
		{name: "v6 missing prefix", input: "2001:db8::", wantErr: ErrMissingPrefix},
		{name: "v6 prefix out of range", input: "2001:db8::/129", wantErr: ErrInvalidPrefix},
		{name: "v6 prefix negative", input: "2001:db8::/-1", wantErr: ErrInvalidPrefix},
		{name: "v6 prefix non-numeric", input: "2001:db8::/abc", wantErr: ErrInvalidPrefix},
		{name: "v6 invalid address", input: "2001:db8:::1/64", wantErr: ErrInvalidIP},
		{name: "v6 v4-mapped rejected", input: "::ffff:10.0.0.1/126", wantErr: ErrInvalidIP},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse(tt.input)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Parse(%q) err = %v, want %v", tt.input, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse(%q) unexpected err: %v", tt.input, err)
			}
			// Compare field-by-field (Result has no unexported fields) so a
			// failure pinpoints the differing field rather than dumping both.
			if got.Version != tt.want.Version {
				t.Errorf("Version = %v, want %v", got.Version, tt.want.Version)
			}
			if got.Input != tt.want.Input {
				t.Errorf("Input = %q, want %q", got.Input, tt.want.Input)
			}
			if got.Binary != tt.want.Binary {
				t.Errorf("Binary = %q, want %q", got.Binary, tt.want.Binary)
			}
			if got.Netmask != tt.want.Netmask {
				t.Errorf("Netmask = %q, want %q", got.Netmask, tt.want.Netmask)
			}
			if got.BaseIP != tt.want.BaseIP {
				t.Errorf("BaseIP = %q, want %q", got.BaseIP, tt.want.BaseIP)
			}
			if got.BroadcastIP != tt.want.BroadcastIP {
				t.Errorf("BroadcastIP = %q, want %q", got.BroadcastIP, tt.want.BroadcastIP)
			}
			if got.Count != tt.want.Count {
				t.Errorf("Count = %q, want %q", got.Count, tt.want.Count)
			}
			if got.FirstUsable != tt.want.FirstUsable {
				t.Errorf("FirstUsable = %q, want %q", got.FirstUsable, tt.want.FirstUsable)
			}
			if got.LastUsable != tt.want.LastUsable {
				t.Errorf("LastUsable = %q, want %q", got.LastUsable, tt.want.LastUsable)
			}
		})
	}
}

func TestGroupDecimal(t *testing.T) {
	tests := []struct {
		in   uint64
		want string
	}{
		{0, "0"},
		{1, "1"},
		{256, "256"},
		{1000, "1,000"},
		{65536, "65,536"},
		{16777216, "16,777,216"},
		{4294967296, "4,294,967,296"},
	}
	for _, tt := range tests {
		if got := groupDecimal(tt.in); got != tt.want {
			t.Errorf("groupDecimal(%d) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestToBinary(t *testing.T) {
	if got := toBinary(0, 32); got != "00000000000000000000000000000000" {
		t.Errorf("toBinary(0) = %q", got)
	}
	if got := toBinary(0xFFFFFFFF, 32); got != "11111111111111111111111111111111" {
		t.Errorf("toBinary(max) = %q", got)
	}
	// 10.88.135.144 per cidr.xyz homepage.
	if got := toBinary((10<<24)|(88<<16)|(135<<8)|144, 32); got != "00001010010110001000011110010000" {
		t.Errorf("toBinary(10.88.135.144) = %q", got)
	}
}

// ExampleParse doubles as executable documentation and a regression test for
// the documented behavior.
func ExampleParse() {
	r, _ := Parse("10.0.0.0/24")
	fmt.Println(r.Netmask, r.BaseIP, r.BroadcastIP, r.Count, r.FirstUsable, r.LastUsable)
	// Output: 255.255.255.0 10.0.0.0 10.0.0.255 256 10.0.0.1 10.0.0.254
}

func ExampleParse_pointToPoint() {
	r, _ := Parse("10.0.0.0/31")
	fmt.Println(r.BroadcastIP, r.FirstUsable, r.LastUsable, r.Count)
	// Output: None 10.0.0.0 10.0.0.1 2
}

func ExampleFormat() {
	r, _ := Parse("10.0.0.0/24")
	fmt.Print(Format(r))
	// Output:
	// CIDR    10.0.0.0/24
	// Binary  00001010000000000000000000000000
	// +-----------------+---------------------+
	// | Netmask         | 255.255.255.0       |
	// | CIDR Base IP    | 10.0.0.0            |
	// | Broadcast IP    | 10.0.0.255          |
	// | Count           | 256                 |
	// | First Usable IP | 10.0.0.1            |
	// | Last Usable IP  | 10.0.0.254          |
	// +-----------------+---------------------+
}

// ExampleParse_ipv6 documents the IPv6 path and the /127,/128 edge case
// (broadcast=None, first=base, last=base+1 — the 128-bit analog of v4 /31).
func ExampleParse_ipv6() {
	r, _ := Parse("2001:db8::/127")
	fmt.Println(r.Version, r.Netmask, r.BaseIP, r.BroadcastIP, r.Count, r.FirstUsable, r.LastUsable)
	// Output: 6 ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe 2001:db8:: None 2 2001:db8:: 2001:db8::1
}

// ExampleFormat_ipv6 documents the widened value column for IPv6 addresses.
func ExampleFormat_ipv6() {
	r, _ := Parse("2001:db8::/127")
	fmt.Print(Format(r))
	// Output:
	// CIDR    2001:db8::/127
	// Binary  00100000000000010000110110111000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
	// +-----------------+-----------------------------------------+
	// | Netmask         | ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe |
	// | CIDR Base IP    | 2001:db8::                              |
	// | Broadcast IP    | None                                    |
	// | Count           | 2                                       |
	// | First Usable IP | 2001:db8::                              |
	// | Last Usable IP  | 2001:db8::1                             |
	// +-----------------+-----------------------------------------+
}

// unused import guard kept fmt reachable for Examples.
var _ = fmt.Sprintf
