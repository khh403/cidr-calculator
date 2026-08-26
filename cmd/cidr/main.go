// Command cidr prints CIDR block properties for a given IPv4 or IPv6 CIDR,
// reproducing the output of the https://cidr.xyz calculator as an aligned
// table. The address family is auto-detected from the input — a host
// containing ':' is treated as IPv6, otherwise IPv4 — so the CLI form is the
// same for both.
//
// Usage:
//
//	cidr <host/prefix>
//
// Examples:
//
//	cidr 10.0.0.0/24
//	cidr 10.88.135.144/28
//	cidr 2001:db8::/32
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/gocratsman/cidr-calculator/internal/cidr"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "cidr: %v\n", err)
		fmt.Fprintln(os.Stderr, "usage: cidr <host/prefix>  (ipv4 a.b.c.d/n or ipv6 ::/n)")
		os.Exit(1)
	}
}

// run parses the single CIDR argument and writes the formatted table to w.
// Accepting io.Writer keeps the command testable without touching the real
// filesystem or stdout.
func run(args []string, w io.Writer) error {
	if len(args) != 1 {
		return fmt.Errorf("expected exactly one CIDR argument, got %d", len(args))
	}
	r, err := cidr.Parse(args[0])
	if err != nil {
		return err
	}
	fmt.Fprint(w, cidr.Format(r))
	return nil
}
