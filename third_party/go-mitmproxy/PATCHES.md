# go-mitmproxy (patched copy)

Upstream: github.com/lqqyt2423/go-mitmproxy v1.9.2 (MIT, see LICENSE). Only the
packages ARTEX builds are kept: `proxy`, `cert`, `internal/helper`. `go.mod`
points here with a `replace` directive.

## Patch: raw request-targets (ARTEX)

`net/http` rejects a request-target with an invalid percent escape (for example
CVE-2021-42013's `/cgi-bin/.%%32%65/...`) with its own plain-text
`400 Bad Request` before any handler runs. The request never reached the target
and was never recorded, so a CVE check through the recording proxy could not
send the payload at all.

- `proxy/rawtarget.go` (new): `rawTargetConn` wraps the client connection,
  frames HTTP/1.x requests (Content-Length / chunked; pass-through after
  CONNECT, Upgrade or anything it does not understand), rewrites each `%` that
  does not start a valid escape to `%25`, and carries the original target in
  `X-Artex-Raw-Target` (a client-sent header of that name is always dropped).
- `proxy/entry.go`: plain client connections are wrapped; the `*net.TCPConn`
  assertion for `CloseRead` became an interface check.
- `proxy/helper.go`: same `CloseRead` change.
- `proxy/attacker.go`: decrypted HTTP/1 connections are wrapped; `attack` moves
  the header into `Request.RawURI` and, unless an addon changed host or scheme,
  sends the original bytes as the upstream request-target (`URL.Opaque`).
- `proxy/flow.go`: `Request.RawURI`.

Not covered: HTTP/2 (`:path` is validated inside `x/net/http2`). Clients that
need such payloads over HTTPS should use HTTP/1.1 (`curl --http1.1`).

To update upstream: copy the new release's `proxy`, `cert`, `internal`,
`LICENSE`, `go.mod`, `go.sum` here and re-apply the changes marked
`ARTEX patch`.
