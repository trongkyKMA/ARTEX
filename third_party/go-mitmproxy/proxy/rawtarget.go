package proxy

// ARTEX patch (see third_party/go-mitmproxy/PATCHES.md).
//
// net/http parses the request-target with url.ParseRequestURI and answers a
// target with an invalid percent escape (e.g. CVE-2021-42013's ".%%32%65") with
// its own plain-text "400 Bad Request" before any handler runs, so such a request
// never reached the target and was never recorded. rawTargetConn sits between the
// client connection and the http.Server: for each HTTP/1.x request it rewrites
// every '%' that does not start a valid escape to "%25" (which net/http accepts)
// and passes the original target in rawTargetHeader. attack() strips the header
// and sends the original bytes upstream (Request.RawURI).
//
// It frames requests itself (request line + headers, then Content-Length or
// chunked body) so it only ever touches request heads. After CONNECT or an
// Upgrade request, or on anything it does not understand, it stops rewriting and
// passes bytes through unchanged: the server then behaves exactly as before.

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
)

const rawTargetHeader = "X-Artex-Raw-Target"

// maxRawHead bounds one request head; larger heads are passed through untouched
// (net/http applies its own limit to them).
const maxRawHead = 64 << 10

type rawTargetConn struct {
	net.Conn
	src *bufio.Reader

	out     []byte // bytes ready for the reader
	body    int64  // bytes of the current fixed-length body (or chunk data + CRLF) left
	chunked bool   // inside a chunked body
	trailer bool   // inside the trailer section of a chunked body
	pass    bool   // stop rewriting: pass everything through
}

func newRawTargetConn(c net.Conn) *rawTargetConn {
	return &rawTargetConn{Conn: c, src: bufio.NewReader(c)}
}

// CloseRead lets callers that half-close the client's TCP connection keep working.
func (c *rawTargetConn) CloseRead() error {
	if cr, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return nil
}

func (c *rawTargetConn) Read(p []byte) (int, error) {
	for {
		if len(c.out) > 0 {
			n := copy(p, c.out)
			c.out = c.out[n:]
			return n, nil
		}
		switch {
		case c.pass:
			return c.src.Read(p)
		case c.body > 0:
			if int64(len(p)) > c.body {
				p = p[:c.body]
			}
			n, err := c.src.Read(p)
			c.body -= int64(n)
			return n, err
		case c.chunked:
			if err := c.nextChunkLine(); err != nil {
				return 0, err
			}
		default:
			if err := c.nextHead(); err != nil {
				return 0, err
			}
		}
	}
}

// readLine returns one line including its terminator. A line longer than limit
// switches the connection to pass-through and returns what was read.
func (c *rawTargetConn) readLine(limit int) ([]byte, bool, error) {
	var line []byte
	for {
		frag, err := c.src.ReadSlice('\n')
		line = append(line, frag...)
		if err == nil {
			return line, true, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, false, err
		}
		if len(line) > limit {
			return line, false, nil
		}
	}
}

func (c *rawTargetConn) nextChunkLine() error {
	line, ok, err := c.readLine(maxRawHead)
	c.out = line
	if err != nil && len(line) == 0 {
		return err
	}
	if !ok {
		c.pass = true
		return nil
	}
	if c.trailer {
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			c.chunked, c.trailer = false, false // end of this request
		}
		return nil
	}
	sizeField := strings.TrimSpace(string(line))
	if i := strings.IndexByte(sizeField, ';'); i >= 0 {
		sizeField = strings.TrimSpace(sizeField[:i])
	}
	size, perr := strconv.ParseInt(sizeField, 16, 64)
	if perr != nil || size < 0 {
		c.pass = true
		return nil
	}
	if size == 0 {
		c.trailer = true
		return nil
	}
	c.body = size + 2 // data + CRLF
	return nil
}

func (c *rawTargetConn) nextHead() error {
	// A request line starts with a method token. Anything else (a TLS
	// ClientHello, HTTP/2 preface noise...) is not ours: never wait for a '\n'
	// that may not come.
	first, err := c.src.Peek(1)
	if err != nil {
		return err
	}
	if first[0] < 'A' || first[0] > 'Z' {
		if first[0] != '\r' && first[0] != '\n' {
			c.pass = true
			return nil
		}
	}
	var lines [][]byte
	total := 0
	for {
		line, ok, err := c.readLine(maxRawHead)
		total += len(line)
		if !ok || total > maxRawHead {
			// Too long, cut short or unreadable: hand over what we have untouched.
			c.out = append(bytes.Join(lines, nil), line...)
			c.pass = true
			if len(c.out) == 0 {
				return err
			}
			return nil
		}
		if len(lines) == 0 && len(bytes.TrimRight(line, "\r\n")) == 0 {
			c.out = line // tolerated empty line between requests
			return nil
		}
		lines = append(lines, line)
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			break
		}
	}
	c.out = c.rewriteHead(lines)
	return nil
}

// rewriteHead fixes the request line if needed, drops any client-sent
// rawTargetHeader, and sets up body framing for what follows.
func (c *rawTargetConn) rewriteHead(lines [][]byte) []byte {
	join := func() []byte { return bytes.Join(lines, nil) }
	reqLine := strings.TrimRight(string(lines[0]), "\r\n")
	parts := strings.Split(reqLine, " ")
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/1.") {
		c.pass = true
		return join()
	}
	method, target := parts[0], parts[1]

	var (
		cl       []string
		chunked  bool
		upgrade  bool
		headers  [][]byte
		rawCount int
	)
	for _, l := range lines[1:] {
		s := string(l)
		name, value, found := strings.Cut(s, ":")
		if found {
			value = strings.TrimSpace(value)
			switch http.CanonicalHeaderKey(strings.TrimSpace(name)) {
			case rawTargetHeader:
				rawCount++
				continue // never trust a client-supplied value
			case "Content-Length":
				cl = append(cl, value)
			case "Transfer-Encoding":
				if strings.Contains(strings.ToLower(value), "chunked") {
					chunked = true
				}
			case "Upgrade":
				upgrade = true
			}
		}
		headers = append(headers, l)
	}

	switch {
	case method == http.MethodConnect || upgrade:
		c.pass = true // the rest of the stream is not HTTP/1 requests
	case chunked:
		c.chunked = true
	case len(cl) == 1:
		n, err := strconv.ParseInt(cl[0], 10, 64)
		if err != nil || n < 0 {
			c.pass = true // let net/http reject it as before
		} else {
			c.body = n
		}
	case len(cl) > 1:
		c.pass = true
	}

	fixed, changed := fixPercentEscapes(target)
	if !changed && rawCount == 0 {
		return join()
	}
	var b bytes.Buffer
	if changed {
		b.WriteString(method + " " + fixed + " " + parts[2] + "\r\n")
		b.WriteString(rawTargetHeader + ": " + target + "\r\n")
	} else {
		b.Write(lines[0])
	}
	for _, h := range headers {
		b.Write(h)
	}
	return b.Bytes()
}

// fixPercentEscapes replaces each '%' that does not start a %XX escape with "%25".
func fixPercentEscapes(s string) (string, bool) {
	if !strings.Contains(s, "%") {
		return s, false
	}
	var b strings.Builder
	changed := false
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && !(i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2])) {
			b.WriteString("%25")
			changed = true
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String(), changed
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// originalTarget turns the raw request-target into what goes on the upstream
// request line: origin-form ("/path?query") when possible, so the target server
// sees exactly the bytes the client sent.
func originalTarget(raw string) (opaque string, ok bool) {
	rest := raw
	for _, scheme := range []string{"http://", "https://"} {
		if len(rest) >= len(scheme) && strings.EqualFold(rest[:len(scheme)], scheme) {
			rest = rest[len(scheme):]
			i := strings.IndexByte(rest, '/')
			if i < 0 {
				return "", false
			}
			rest = rest[i:]
			break
		}
	}
	// A path starting with "//" would be read as an authority by url.RequestURI.
	if !strings.HasPrefix(rest, "/") || strings.HasPrefix(rest, "//") {
		return "", false
	}
	return rest, true
}
