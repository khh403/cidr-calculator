# cidr-calculator

A local Go implementation of the [cidr.xyz](https://cidr.xyz) CIDR calculator.
Given a single IPv4 **or** IPv6 CIDR, it prints an aligned table with the same
fields cidr.xyz shows — netmask, base/broadcast IP, address count, usable host
range, plus the binary bit map. The address family is auto-detected from the
input, so the CLI form is identical for both:

```sh
go run ./cmd/cidr 10.0.0.0/24      # IPv4
go run ./cmd/cidr 2001:db8::/32    # IPv6
```

IPv4 output (identical to cidr.xyz):

```
CIDR    10.0.0.0/24
Binary  00001010000000000000000000000000
+-----------------+---------------------+
| Netmask         | 255.255.255.0       |
| CIDR Base IP    | 10.0.0.0            |
| Broadcast IP    | 10.0.0.255          |
| Count           | 256                 |
| First Usable IP | 10.0.0.1            |
| Last Usable IP  | 10.0.0.254          |
+-----------------+---------------------+
```

IPv6 output (the value column widens to fit the longer addresses/counts):

```
CIDR    2001:db8::/32
Binary  00100000000000010000110110111000...0000000000000000
+-----------------+----------------------------------------+
| Netmask         | ffff:ffff::                            |
| CIDR Base IP    | 2001:db8::                             |
| Broadcast IP    | 2001:db8:ffff:ffff:ffff:ffff:ffff:ffff |
| Count           | 79,228,162,514,264,337,593,543,950,336 |
| First Usable IP | 2001:db8::1                            |
| Last Usable IP  | 2001:db8:ffff:ffff:ffff:ffff:ffff:fffe |
+-----------------+----------------------------------------+
```

Build a binary:

```sh
go build -o cidr ./cmd/cidr
./cidr 10.88.135.144/28
./cidr 2001:db8::/64
```

## How detection works

A host containing `:` is parsed as IPv6 (via `net.ParseIP`, so `::` compression,
embedded IPv4, and full/hex forms all work); otherwise it is IPv4. IPv6
addresses are rendered in canonical RFC 5952 compressed form. v4-mapped IPv6
text (e.g. `::ffff:10.0.0.1`) is rejected — it exposes a v4 view and would
misrender.

## Computation model

Both families share one model, generalized from the cidr.xyz Netmask library:

```
size      = 2^(hostBits - prefix)          // 32 for v4, 128 for v6
base      = ip & mask
first     = prefix <= max-2 ? base + 1        : base              // /31,/32 ; /127,/128
last      = prefix <= max-2 ? base + size - 2 : base + size - 1
broadcast = prefix <= max-2 ? base + size - 1 : none
```

IPv4 arithmetic uses `uint64` (so the `/0` size of 2^32 and the `/31`,`/32`
edges match cidr.xyz exactly). IPv6 uses `math/big.Int` because 2^128 overflows
`uint64`.

> **Note on "Broadcast IP" for IPv6:** IPv6 has no broadcast (RFC 4291). To keep
> a single consistent model across both families, the field reports the block's
> last address (`base+size-1`) for prefix ≤ 126 and `None` for `/127`,`/128` —
> the direct 128-bit analog of the v4 `/31`,`/32` rule. cidr.xyz itself ships
> only an IPv4 calculator, so there is no IPv6 reference to match
> field-for-field; the IPv6 fields are the faithful generalization of the
> verified IPv4 computation.

## Edge cases

| CIDR (v4) | CIDR (v6) | Broadcast IP    | First / Last Usable     | Count           |
|-----------|-----------|-----------------|-------------------------|-----------------|
| /31       | /127      | None            | base / base+1           | 2               |
| /32       | /128      | None            | base / base             | 1               |
| /0        | /0 (v6)   | last addr       | first / last-1          | 2^32 / 2^128    |

`Count` is formatted with thousands grouping, reproducing the site's
`toLocaleString()` rendering (up to 2^128 ≈ 3.4×10^38 for IPv6 `/0`).

## Layout

- `internal/cidr` — pure computation (`Parse`, `Format`, grouping), no
  third-party deps (stdlib `net` + `math/big` only).
- `cmd/cidr` — CLI entrypoint.

## Verify

```sh
gofmt -l . && goimports -l . && go vet ./... && go test -race ./...
```

> On toolchains where the cgo-backed `net` package conflicts with the race
> runtime's linker (seen on macOS 26 / Xcode 21 + Go 1.22), use the pure-Go
> resolver: `go test -race -tags netgo ./...`. The package is single-threaded
> with no shared state, so the race detector is a guard rail, not a correctness
> dependency.
