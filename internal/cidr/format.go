package cidr

import (
	"fmt"
	"strings"
)

// Format renders a Result as an aligned two-column table plus the binary bit
// map, mirroring the information cidr.xyz shows for a CIDR.
//
// IPv4 layout (identical to cidr.xyz):
//
//	CIDR  10.0.0.0/24
//	Binary  00001010000000000000000000000000
//	+------------------+---------------------+
//	| Netmask          | 255.255.255.0       |
//	| CIDR Base IP     | 10.0.0.0            |
//	| Broadcast IP     | 10.0.0.255          |
//	| Count            | 256                 |
//	| First Usable IP  | 10.0.0.1            |
//	| Last Usable IP   | 10.0.0.254          |
//	+------------------+---------------------+
//
// IPv6 widens the value column to fit the longest value (netmasks up to 39
// chars, the /0 count 42 chars); the label column and row order are unchanged.
func Format(r *Result) string {
	// Order and labels match cidr.xyz's detail grid exactly.
	rows := [][2]string{
		{"Netmask", r.Netmask},
		{"CIDR Base IP", r.BaseIP},
		{"Broadcast IP", r.BroadcastIP},
		{"Count", r.Count},
		{"First Usable IP", r.FirstUsable},
		{"Last Usable IP", r.LastUsable},
	}

	const labelCol = 17             // width of the longest label ("First Usable IP"=15, +2 pad)
	valueCol := valueWidth(r, rows) // inner width; 19 for v4 keeps cidr.xyz layout

	var b strings.Builder
	b.Grow(256 + len(r.Binary))
	fmt.Fprintf(&b, "CIDR    %s\n", r.Input)
	fmt.Fprintf(&b, "Binary  %s\n", r.Binary)

	sep := "+" + strings.Repeat("-", labelCol) + "+" + strings.Repeat("-", valueCol) + "+"
	b.WriteString(sep)
	b.WriteByte('\n')
	for _, row := range rows {
		fmt.Fprintf(&b, "| %-15s | %-*s |\n", row[0], valueCol-2, row[1])
	}
	b.WriteString(sep)
	b.WriteByte('\n')
	return b.String()
}

// valueWidth returns the inner value-column width. For IPv4 it is fixed at 21
// (matching cidr.xyz, which fits "4,294,967,296"). For IPv6 it grows to fit the
// longest value plus the 2-char surrounding padding, so long netmasks and the
// /0 count never overflow the box.
func valueWidth(r *Result, rows [][2]string) int {
	if r.Version == IPv4 {
		return 21
	}
	max := len("4,294,967,296") // v4 floor; v6 always exceeds this
	for _, row := range rows {
		if l := len(row[1]); l > max {
			max = l
		}
	}
	return max + 2 // 1-char pad on each side, same convention as the v4 column
}
