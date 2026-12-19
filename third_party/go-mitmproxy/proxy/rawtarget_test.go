package proxy

import (
	"io"
	"net"
	"strings"
	"testing"
)

// rewriteStream pushes raw client bytes through rawTargetConn and returns what
// the http.Server would read.
func rewriteStream(t *testing.T, in string) string {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		_, _ = client.Write([]byte(in))
		client.Close()
	}()
	out, err := io.ReadAll(newRawTargetConn(server))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return string(out)
}

func TestRawTargetRewritesInvalidEscapes(t *testing.T) {
	got := rewriteStream(t, "GET /cgi-bin/.%%32%65/.%%32%65/etc/passwd HTTP/1.1\r\nHost: x\r\n\r\n")
	want := "GET /cgi-bin/.%25%32%65/.%25%32%65/etc/passwd HTTP/1.1\r\n" +
		rawTargetHeader + ": /cgi-bin/.%%32%65/.%%32%65/etc/passwd\r\nHost: x\r\n\r\n"
	if got != want {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
}

func TestRawTargetLeavesValidRequestsAlone(t *testing.T) {
	in := "GET /a%2e%2E/b?q=%41 HTTP/1.1\r\nHost: x\r\n\r\n"
	if got := rewriteStream(t, in); got != in {
		t.Fatalf("valid request changed: %q", got)
	}
}

func TestRawTargetBodiesAreNotTouched(t *testing.T) {
	// Content-Length body, then a chunked body, then a request to rewrite: the
	// '%' inside bodies must stay, and framing must find the third request line.
	in := "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 7\r\n\r\nGET /%%\n" +
		"POST /b HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\n%%zz\r\n0\r\nX-T: %%\r\n\r\n" +
		"GET /c%% HTTP/1.1\r\nHost: x\r\n\r\n"
	want := "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 7\r\n\r\nGET /%%\n" +
		"POST /b HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\n%%zz\r\n0\r\nX-T: %%\r\n\r\n" +
		"GET /c%25%25 HTTP/1.1\r\n" + rawTargetHeader + ": /c%%\r\nHost: x\r\n\r\n"
	if got := rewriteStream(t, in); got != want {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
}

func TestRawTargetDropsSpoofedHeader(t *testing.T) {
	got := rewriteStream(t, "GET /ok HTTP/1.1\r\nx-artex-raw-target: /evil\r\nHost: x\r\n\r\n")
	if strings.Contains(strings.ToLower(got), "raw-target") {
		t.Fatalf("client-supplied raw-target header kept: %q", got)
	}
}

func TestRawTargetPassesThroughAfterConnectAndForNonHTTP(t *testing.T) {
	in := "CONNECT x:443 HTTP/1.1\r\nHost: x:443\r\n\r\nGET /%% HTTP/1.1\r\n\r\n"
	if got := rewriteStream(t, in); got != in {
		t.Fatalf("bytes after CONNECT were rewritten: %q", got)
	}
	tls := "\x16\x03\x01\x00\x05hello"
	if got := rewriteStream(t, tls); got != tls {
		t.Fatalf("non-HTTP bytes changed: %q", got)
	}
}

func TestOriginalTarget(t *testing.T) {
	cases := map[string]string{
		"/cgi-bin/.%%32%65/x?a=%%": "/cgi-bin/.%%32%65/x?a=%%",
		"http://h:80/p%%":          "/p%%",
		"HTTPS://h/p%%":            "/p%%",
	}
	for in, want := range cases {
		if got, ok := originalTarget(in); !ok || got != want {
			t.Errorf("originalTarget(%q) = %q,%v want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"//etc/passwd%%", "http://h", "*"} {
		if got, ok := originalTarget(in); ok {
			t.Errorf("originalTarget(%q) = %q, want not ok", in, got)
		}
	}
}
