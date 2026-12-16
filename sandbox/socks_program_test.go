package sandbox

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLooksLikeHTTPRequest(t *testing.T) {
	for in, want := range map[string]bool{
		"GET / HTTP/1.1": true, "POST /x": true, "OPTIONS": true, "\x16\x03\x01\x02\x00": false,
		"SSH-2.0-OpenSSH": false, "\x00\x00\x00": false, "": false, "GETX": false,
	} {
		if got := looksLikeHTTPRequest([]byte(in)); got != want {
			t.Errorf("looksLikeHTTPRequest(%q) = %v, want %v", in, got, want)
		}
	}
}

// clientHello returns the first bytes a real TLS client sends, with alpn.
func clientHello(t *testing.T, alpn []string) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		_ = tls.Client(a, &tls.Config{ServerName: "app.target.test", NextProtos: alpn, InsecureSkipVerify: true}).Handshake()
	}()
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(b, hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(b, body); err != nil {
		t.Fatal(err)
	}
	return append(hdr, body...)
}

func TestClientHelloALPN(t *testing.T) {
	for _, c := range []struct {
		alpn []string
		http bool
	}{
		{[]string{"h2", "http/1.1"}, true},
		{[]string{"http/1.1"}, true},
		{nil, false},
		{[]string{"imap"}, false},
	} {
		rec := clientHello(t, c.alpn)
		got, ok := clientHelloALPN(rec)
		if !ok || strings.Join(got, ",") != strings.Join(c.alpn, ",") {
			t.Errorf("ALPN of a hello offering %v = %v ok=%v", c.alpn, got, ok)
		}
		// clientSpeaksHTTP on a socket carrying the hello.
		a, b := net.Pipe()
		go func() { _, _ = a.Write(rec) }()
		if got := clientSpeaksHTTP(b, bufio.NewReaderSize(b, socksPeekBuffer)); got != c.http {
			t.Errorf("clientSpeaksHTTP(hello %v) = %v, want %v", c.alpn, got, c.http)
		}
		a.Close()
		b.Close()
	}
	if _, ok := clientHelloALPN([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00}); ok {
		t.Error("truncated hello parsed")
	}
}

// socksConnect opens a SOCKS5 CONNECT to host:port through addr and returns
// the connection after a success reply, or the reply code.
func socksConnect(t *testing.T, addr, host string, port int) (net.Conn, byte) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte{0x05, 0x01, 0x00})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil {
		t.Fatal(err)
	}
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	_, _ = c.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatal(err)
	}
	if rep[1] != 0 {
		c.Close()
		return nil, rep[1]
	}
	return c, 0
}

// In programme mode every SOCKS5 connection takes a pace slot; one speaking
// HTTP is re-routed through the recording proxy (CONNECT with the capture
// marker); a server-first protocol stays raw; an excluded host is refused.
func TestProgramSOCKSPacesAndRoutesHTTPThroughCapture(t *testing.T) {
	// Target: answers HTTP, or sends a banner first when the client is quiet.
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				br := bufio.NewReader(c)
				if line, err := br.ReadString('\n'); err == nil && strings.HasPrefix(line, "GET") {
					_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndirect")
					return
				}
				_, _ = io.WriteString(c, "SSH-2.0-test\r\n")
			}(c)
		}
	}()
	_, tport, _ := net.SplitHostPort(target.Addr().String())
	port, _ := strconv.Atoi(tport)

	// Fake recording proxy: accepts the CONNECT, answers the HTTP request
	// itself so the test can tell the route.
	var connects sync.Map
	rec, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	go func() {
		for {
			c, err := rec.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect || !strings.HasPrefix(req.Header.Get("Proxy-Authorization"), "Basic ") {
					return
				}
				connects.Store(req.Host, true)
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				if _, err := http.ReadRequest(br); err == nil {
					_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nrecorded")
				}
			}(c)
		}
	}()

	var paced atomic.Int32
	pace := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(capturePaceHeader) != "tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("host") == "excluded.target.test" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		paced.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})}
	paceLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer paceLn.Close()
	go func() { _ = pace.Serve(paceLn) }()

	pol, err := NewEgressPolicy("t1", []string{"target.test"}, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	ep := NewEgressProxy(pol)
	ep.Capture = &CaptureChain{Upstream: rec.Addr().String(), DirectPort: 3129, Token: "tok", PaceAddr: paceLn.Addr().String()}
	ep.ProgramSOCKS = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socksLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer socksLn.Close()
	go func() { _ = ep.ServeSOCKS5(ctx, socksLn) }()

	// HTTP over SOCKS5 goes through the recording proxy.
	c, code := socksConnect(t, socksLn.Addr().String(), "app.target.test", port)
	if c == nil {
		t.Fatalf("HTTP connect refused: %x", code)
	}
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: app.target.test\r\n\r\n")
	body, _ := io.ReadAll(c)
	c.Close()
	if !strings.HasSuffix(string(body), "recorded") {
		t.Fatalf("HTTP over SOCKS5 answered %q, want the recording proxy", body)
	}
	if _, ok := connects.Load("app.target.test:" + tport); !ok {
		t.Fatal("recording proxy saw no CONNECT for the target")
	}

	// A server-first protocol stays raw and gets the banner.
	c, code = socksConnect(t, socksLn.Addr().String(), "ssh.target.test", port)
	if c == nil {
		t.Fatalf("raw connect refused: %x", code)
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	banner, _ := bufio.NewReader(c).ReadString('\n')
	c.Close()
	if !strings.HasPrefix(banner, "SSH-2.0-test") {
		t.Fatalf("raw banner = %q", banner)
	}

	// An excluded host is refused before any dial.
	if c, code = socksConnect(t, socksLn.Addr().String(), "excluded.target.test", port); c != nil || code != 0x02 {
		t.Fatalf("excluded host: conn=%v code=%x, want refused 0x02", c, code)
	}
	if got := paced.Load(); got != 2 {
		t.Fatalf("pace slots taken = %d, want 2 (one per allowed connection)", got)
	}
}
