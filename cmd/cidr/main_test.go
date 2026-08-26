package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	var buf bytes.Buffer
	if err := run([]string{"10.0.0.0/24"}, &buf); err != nil {
		t.Fatalf("run: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"10.0.0.0/24",
		"255.255.255.0",
		"10.0.0.0",
		"10.0.0.255",
		"256",
		"10.0.0.1",
		"10.0.0.254",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestRunIPv6(t *testing.T) {
	var buf bytes.Buffer
	if err := run([]string{"2001:db8::/32"}, &buf); err != nil {
		t.Fatalf("run: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"2001:db8::/32",
		"ffff:ffff::",
		"2001:db8::",
		"2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
		"79,228,162,514,264,337,593,543,950,336",
		"2001:db8::1",
		"2001:db8:ffff:ffff:ffff:ffff:ffff:fffe",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestRunErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"no args", nil},
		{"too many args", []string{"10.0.0.0/24", "extra"}},
		{"invalid cidr", []string{"notacidr"}},
		{"invalid v6 prefix", []string{"2001:db8::/200"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := run(tt.args, &bytes.Buffer{}); err == nil {
				t.Fatalf("run(%v) expected error, got nil", tt.args)
			}
		})
	}
}
