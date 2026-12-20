package traffic

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// TestProxyForwardsInvalidPercentEscapes is the CVE-2021-42013 case: the payload
// ".%%32%65" used to get net/http's own "400 Bad Request" from the recording
// proxy and never reach the target. It must now arrive byte for byte and be
// recorded as sent.
func TestProxyForwardsInvalidPercentEscapes(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	gotLine := make(chan string, 1)
	go func() {
		c, err := backend.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		line, _ := br.ReadString('\n')
		for { // drain the head
			l, err := br.ReadString('\n')
			if err != nil || l == "\r\n" {
				break
			}
		}
		gotLine <- strings.TrimRight(line, "\r\n")
		io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	}()

	proxyAddr := freeAddr(t)
	tr, err := Open(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	go tr.Start()

	var conn net.Conn
	for i := 0; i < 50; i++ {
		if conn, err = net.Dial("tcp", proxyAddr); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if conn == nil {
		t.Fatalf("proxy did not start: %v", err)
	}
	defer conn.Close()

	path := "/cgi-bin/.%%32%65/.%%32%65/etc/passwd"
	be := backend.Addr().String()
	fmt.Fprintf(conn, "GET http://%s%s HTTP/1.1\r\nHost: %s\r\n\r\n", be, path, be)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, _ := io.ReadAll(conn)
	if !strings.HasPrefix(string(resp), "HTTP/1.1 200") || !strings.HasSuffix(string(resp), "ok") {
		t.Fatalf("proxy response: %q", resp)
	}

	select {
	case line := <-gotLine:
		if want := "GET " + path + " HTTP/1.1"; line != want {
			t.Fatalf("target got %q, want %q", line, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("request never reached the target")
	}

	var reqHead, url string
	for i := 0; i < 50; i++ {
		row := tr.db.QueryRow(`SELECT b.req_head, e.url FROM exchange_bodies b JOIN exchanges e ON e.id=b.id`)
		if row.Scan(&reqHead, &url) == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.HasPrefix(reqHead, "GET "+path+" ") || url != "http://"+be+path {
		t.Fatalf("recorded req_head=%q url=%q, want the raw path %q", reqHead, url, path)
	}
	if strings.Contains(strings.ToLower(reqHead), "raw-target") {
		t.Fatalf("internal header leaked into the record: %q", reqHead)
	}
}

func TestRawRequestURI(t *testing.T) {
	cases := map[string]string{
		"":                       "",
		"/a%%":                   "/a%%",
		"http://h:1/a%%?q=%%":    "/a%%?q=%%",
		"http://h":               "",
		"/x?next=http://e.com/%": "/x?next=http://e.com/%",
	}
	for in, want := range cases {
		if got := rawRequestURI(in); got != want {
			t.Errorf("rawRequestURI(%q) = %q, want %q", in, got, want)
		}
	}
}
