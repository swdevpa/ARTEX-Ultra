package sandbox

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// EgressProxy serves both an HTTP/HTTPS CONNECT proxy and a SOCKS5 TCP proxy
// backed by the same EgressPolicy (allowlist + DNS pinning + JSONL audit log).
type EgressProxy struct {
	Policy *EgressPolicy
	// Capture, when set, sends every HTTP request and CONNECT tunnel the policy
	// allows through the traffic recording proxy instead of dialling the target
	// (see CaptureChain). SOCKS5 is never chained.
	Capture *CaptureChain
	// LogPrefix is put before the protocol of every audit entry; the direct
	// leg of a chained proxy logs "capture-https-connect" and "capture-http".
	LogPrefix string
	// ProgramSOCKS applies a programme profile's rules to SOCKS5 (with
	// Capture): every connection first takes a slot of the shared programme
	// rate, and one that turns out to speak HTTP or TLS is re-routed through
	// the recording proxy, where headers, User-Agent and path rules apply.
	// Other protocols (SSH, databases, nmap probes) stay raw.
	ProgramSOCKS bool
	httpServer   *http.Server
	httpLn       net.Listener
	socksLn      net.Listener
}

// CaptureChain chains an egress proxy to the traffic recording proxy. The
// egress proxy checks each request against its policy and logs it as before,
// then hands an allowed one to the recording proxy at Upstream, with the
// Proxy-Authorization marker CaptureMarkerUser:DirectPort:Token. The recording
// proxy opens the chain only for a marker with its token, on the first request
// of a connection. It has no destination check: for a marked connection it
// dials no target itself
// but sends the request back through the egress proxy's direct leg on
// DirectPort (the peer address of the marked connection), where the policy
// checks, pins and dials the target again. Every connection to a target is
// still opened by the egress proxy under its policy.
type CaptureChain struct {
	Upstream   string // host:port of the recording proxy on the capture network
	DirectPort int    // port of this proxy's direct leg
	Token      string // the recording proxy's capture token
	// TaskID, when valid, rides in the marker as a fourth field and lets the
	// recording proxy attribute the exchanges to this task.
	TaskID string
	// Dial opens the connection to Upstream; nil uses a net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// PaceAddr is the recording side's pace service (host:port), asked for
	// one slot of the programme rate per raw SOCKS5 connection; "" skips it.
	PaceAddr string
}

// Pace service protocol, shared with traffic.PacePath and PaceTokenHeader
// (this package does not import traffic).
const (
	capturePacePath   = "/v1/pace"
	capturePaceHeader = "X-Artex-Capture-Token"
)

// pace waits until the programme rate admits one connection to host.
func (c *CaptureChain) pace(ctx context.Context, host string) error {
	if c.PaceAddr == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+c.PaceAddr+capturePacePath+"?host="+url.QueryEscape(host), nil)
	if err != nil {
		return err
	}
	req.Header.Set(capturePaceHeader, c.Token)
	tr := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		if c.Dial != nil {
			return c.Dial(ctx, network, c.PaceAddr)
		}
		d := &net.Dialer{Timeout: 15 * time.Second}
		return d.DialContext(ctx, network, c.PaceAddr)
	}, Proxy: nil, DisableKeepAlives: true}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return fmt.Errorf("programme pace service: %w", err)
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent, http.StatusOK:
		return nil
	case http.StatusForbidden:
		return fmt.Errorf("programme policy excludes %s", host)
	default:
		return fmt.Errorf("programme pace service answered %s", resp.Status)
	}
}

func (c *CaptureChain) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	if c.Dial != nil {
		return c.Dial(ctx, "tcp", c.Upstream)
	}
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	return d.DialContext(ctx, "tcp", c.Upstream)
}

// markerPassword is the password of the capture marker:
// <direct port>:<token>[:<task id>]. The task id is attribution only; the
// token is what authenticates the chain.
func (c *CaptureChain) markerPassword() string {
	p := strconv.Itoa(c.DirectPort) + ":" + c.Token
	if id := strings.TrimSpace(c.TaskID); isValidTaskID(id) {
		p += ":" + id
	}
	return p
}

// proxyURL is the recording proxy with the marker as its userinfo, which
// net/http sends as Proxy-Authorization on a plain-HTTP request.
func (c *CaptureChain) proxyURL() *url.URL {
	return &url.URL{Scheme: "http", Host: c.Upstream, User: url.UserPassword(CaptureMarkerUser, c.markerPassword())}
}

// connect opens a CONNECT tunnel to target through the recording proxy.
func (c *CaptureChain) connect(ctx context.Context, target string) (net.Conn, error) {
	conn, err := c.dial(ctx, "tcp", c.Upstream)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	auth := base64.StdEncoding.EncodeToString([]byte(CaptureMarkerUser + ":" + c.markerPassword()))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, auth); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("recording proxy answered CONNECT with %s", resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: conn, r: br}, nil
}

// bufferedConn reads what a bufio.Reader kept past the CONNECT response first.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// CloseWrite half-closes the underlying TCP connection, as relayBidirectional
// does for a direct upstream.
func (c *bufferedConn) CloseWrite() error {
	if tc, ok := c.Conn.(*net.TCPConn); ok {
		return tc.CloseWrite()
	}
	return nil
}

func (p *EgressProxy) proto(name string) string { return p.LogPrefix + name }

// NewEgressProxy creates an EgressProxy bound to Policy.
func NewEgressProxy(policy *EgressPolicy) *EgressProxy {
	ep := &EgressProxy{Policy: policy}
	ep.httpServer = &http.Server{
		Handler:           ep,
		ReadHeaderTimeout: 15 * time.Second,
	}
	return ep
}

// ServeHTTP handles both HTTP CONNECT tunnels and plain HTTP proxy requests.
func (p *EgressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handlePlainHTTP(w, r)
}

func splitHostPortDefault(raw string, defaultPort int) (string, int, error) {
	if strings.Contains(raw, ":") {
		h, ps, err := net.SplitHostPort(raw)
		if err == nil {
			port, perr := strconv.Atoi(ps)
			if perr != nil {
				return "", 0, perr
			}
			return h, port, nil
		}
	}
	return strings.TrimPrefix(strings.TrimSuffix(raw, "]"), "["), defaultPort, nil
}

func (p *EgressProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := splitHostPortDefault(r.Host, 443)
	if err != nil {
		http.Error(w, "bad CONNECT host", http.StatusBadRequest)
		return
	}
	pol, err := p.Policy.current(r.Context())
	if err != nil {
		p.Policy.logDecision(host, port, "", p.proto("https-connect"), "deny", 0)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	addr, err := pol.Check(r.Context(), host, port, p.proto("https-connect"))
	if err != nil {
		http.Error(w, err.Error(), egressErrorStatus(err))
		return
	}
	if pol.IsADBEndpoint(addr, port) {
		pol.logDecision(host, port, addr.String(), p.proto("https-connect"), "deny_adb", 0)
		http.Error(w, "egress denied: ADB endpoints are only reachable over filtered SOCKS5", http.StatusForbidden)
		return
	}
	var up net.Conn
	if p.Capture != nil {
		// The policy decides first, exactly as for a direct tunnel; only an
		// allowed target is handed to the recording proxy.
		if up, err = p.Capture.connect(r.Context(), net.JoinHostPort(host, strconv.Itoa(port))); err != nil {
			pol.logDecision(host, port, addr.String(), p.proto("https-connect"), EgressDecisionError, 0)
			http.Error(w, "traffic capture upstream unavailable: "+err.Error(), http.StatusBadGateway)
			return
		}
	} else if up, err = pol.dialPinnedAddr(r.Context(), host, port, addr, p.proto("https-connect")); err != nil {
		http.Error(w, err.Error(), egressErrorStatus(err))
		return
	}
	defer up.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	n := relayBidirectional(clientConn, buf, up)
	pol.logDecision(host, port, addr.String(), p.proto("https-connect"), "allow", n)
}

func (p *EgressProxy) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || r.URL.Host == "" {
		http.Error(w, "absolute URL required for proxy", http.StatusBadRequest)
		return
	}
	defaultPort := 80
	if strings.EqualFold(r.URL.Scheme, "https") {
		defaultPort = 443
	}
	host, port, err := splitHostPortDefault(r.URL.Host, defaultPort)
	if err != nil {
		http.Error(w, "bad target host", http.StatusBadRequest)
		return
	}
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Header.Del("Proxy-Connection")
	outReq.Header.Del("Proxy-Authorization")

	var tr *http.Transport
	var addr netip.Addr
	if p.Capture != nil && strings.EqualFold(r.URL.Scheme, "http") {
		// The policy decides first; an allowed request goes to the recording
		// proxy, which sends it back through the direct leg.
		if addr, err = p.Policy.Check(r.Context(), host, port, p.proto("http")); err != nil {
			http.Error(w, err.Error(), egressErrorStatus(err))
			return
		}
		tr = &http.Transport{
			Proxy:             http.ProxyURL(p.Capture.proxyURL()),
			DialContext:       p.Capture.dial,
			DisableKeepAlives: true,
		}
	} else {
		var up net.Conn
		if up, addr, err = p.Policy.DialPinned(r.Context(), host, port, p.proto("http")); err != nil {
			http.Error(w, err.Error(), egressErrorStatus(err))
			return
		}
		defer up.Close()
		tr = &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return up, nil
			},
			DisableKeepAlives: true,
		}
	}
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		p.Policy.logDecision(host, port, addr.String(), p.proto("http"), EgressDecisionError, 0)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	n, _ := io.Copy(w, resp.Body)
	p.Policy.logDecision(host, port, addr.String(), p.proto("http"), "allow", n)
}

// ServeSOCKS5 accepts RFC 1928 SOCKS5 TCP CONNECT connections on ln using the same Policy.
func (p *EgressProxy) ServeSOCKS5(ctx context.Context, ln net.Listener) error {
	p.socksLn = ln
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go p.handleSOCKS5Conn(ctx, conn)
	}
}

func (p *EgressProxy) handleSOCKS5Conn(ctx context.Context, c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	// Large enough to peek at a whole TLS ClientHello record (programme mode).
	br := bufio.NewReaderSize(c, socksPeekBuffer)

	// 1) Greeting: VER, NMETHODS, METHODS...
	ver, err := br.ReadByte()
	if err != nil || ver != 0x05 {
		return
	}
	nMethods, err := br.ReadByte()
	if err != nil {
		return
	}
	methods := make([]byte, int(nMethods))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// Select NO AUTHENTICATION REQUIRED (0x00)
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// 2) Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	if hdr[1] != 0x01 { // Only CONNECT (0x01); refuse BIND / UDP ASSOCIATE
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch hdr[3] {
	case 0x01: // IPv4
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		ip, _ := netip.AddrFromSlice(buf)
		host = ip.String()
	case 0x03: // Domain name
		l, err := br.ReadByte()
		if err != nil {
			return
		}
		buf := make([]byte, int(l))
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		host = string(buf)
	case 0x04: // IPv6
		buf := make([]byte, 16)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		ip, _ := netip.AddrFromSlice(buf)
		host = ip.String()
	default:
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf))

	pol, err := p.Policy.current(ctx)
	if err != nil {
		p.Policy.logDecision(host, port, "", p.proto("socks5"), "deny", 0)
		_, _ = c.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	program := p.ProgramSOCKS && p.Capture != nil
	if program {
		if err := p.Capture.pace(ctx, host); err != nil {
			pol.logDecision(host, port, "", p.proto("socks5"), "deny", 0)
			_, _ = c.Write([]byte{0x05, socksReplyCode(err), 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
	}
	up, addr, err := pol.DialPinned(ctx, host, port, p.proto("socks5"))
	if err != nil {
		_, _ = c.Write([]byte{0x05, socksReplyCode(err), 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()

	if pol.IsADBEndpoint(addr, port) {
		deadline := time.Now().Add(adbControlTimeout)
		_ = c.SetDeadline(deadline)
		_ = up.SetDeadline(deadline)
		if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
		n, refused := relayADBFiltered(c, br, up, pol.ADBSerial)
		decision := "allow_adb"
		if refused {
			decision = "deny_adb"
		}
		pol.logDecision(host, port, addr.String(), p.proto("socks5"), decision, n)
		return
	}

	_ = c.SetDeadline(time.Time{})
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	if program && clientSpeaksHTTP(c, br) {
		// The target answered (the reply above keeps a port scan's
		// open/closed result true); the client speaks HTTP, in clear or in
		// TLS announced by ALPN, so the stream goes through the recording
		// proxy instead, which applies the programme's headers and paths and
		// dials the target again through this proxy's direct leg.
		up.Close()
		cup, err := p.Capture.connect(ctx, net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			pol.logDecision(host, port, addr.String(), p.proto("socks5-capture"), EgressDecisionError, 0)
			return
		}
		defer cup.Close()
		n := relayBidirectional(c, br, cup)
		pol.logDecision(host, port, addr.String(), p.proto("socks5-capture"), "allow", n)
		return
	}
	n := relayBidirectional(c, br, up)
	pol.logDecision(host, port, addr.String(), p.proto("socks5"), "allow", n)
}

// socksSniffWait is how long a SOCKS5 client may take to send its first bytes
// before the stream is treated as raw (a server-speaks-first protocol such as
// SSH or SMTP sends nothing until the server's banner).
const socksSniffWait = 300 * time.Millisecond

// socksPeekBuffer holds a TLS record header and the largest record.
const socksPeekBuffer = 5 + 16384 + 64

// clientSpeaksHTTP peeks at the client's first bytes and reports whether the
// stream is HTTP: a clear-text request line, or a TLS ClientHello whose ALPN
// offers an HTTP protocol (http/1.1, h2, http/1.0). TLS without such an offer
// stays raw: TLS scanners (nmap ssl-*, testssl, sslscan, tlsx) then see the
// target's own TLS, and TLS-wrapped protocols (SMTPS, IMAPS, LDAPS, MQTT, mTLS)
// keep working. Nothing is consumed.
func clientSpeaksHTTP(c net.Conn, br *bufio.Reader) bool {
	_ = c.SetReadDeadline(time.Now().Add(socksSniffWait))
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	head, _ := br.Peek(8)
	if isTLSHandshake(head) {
		if len(head) < 5 {
			return false
		}
		n := 5 + int(binary.BigEndian.Uint16(head[3:5]))
		rec, err := br.Peek(n)
		if err != nil {
			return false
		}
		alpn, ok := clientHelloALPN(rec)
		return ok && offersHTTP(alpn)
	}
	return looksLikeHTTPRequest(head)
}

func isTLSHandshake(head []byte) bool {
	return len(head) >= 2 && head[0] == 0x16 && head[1] == 0x03
}

func offersHTTP(alpn []string) bool {
	for _, p := range alpn {
		switch p {
		case "http/1.1", "h2", "http/1.0":
			return true
		}
	}
	return false
}

// clientHelloALPN returns the ALPN protocols of a TLS record that holds a
// whole ClientHello; ok is false for anything else (a ClientHello split over
// several records included, which then counts as raw).
func clientHelloALPN(rec []byte) (alpn []string, ok bool) {
	if len(rec) < 5 || rec[0] != 0x16 {
		return nil, false
	}
	b := rec[5:]
	if len(b) < 4 || b[0] != 0x01 {
		return nil, false
	}
	hl := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if 4+hl > len(b) {
		return nil, false
	}
	b = b[4 : 4+hl]
	skip := func(n int) bool {
		if n > len(b) {
			return false
		}
		b = b[n:]
		return true
	}
	vec := func(lenBytes int) bool {
		if len(b) < lenBytes {
			return false
		}
		n := 0
		for i := 0; i < lenBytes; i++ {
			n = n<<8 | int(b[i])
		}
		return skip(lenBytes + n)
	}
	// version, random, session id, cipher suites, compression methods
	if !skip(2+32) || !vec(1) || !vec(2) || !vec(1) {
		return nil, false
	}
	if len(b) == 0 {
		return nil, true // no extensions
	}
	if len(b) < 2 {
		return nil, false
	}
	el := int(binary.BigEndian.Uint16(b))
	b = b[2:]
	if el > len(b) {
		return nil, false
	}
	b = b[:el]
	for len(b) >= 4 {
		typ := binary.BigEndian.Uint16(b)
		l := int(binary.BigEndian.Uint16(b[2:]))
		if 4+l > len(b) {
			return nil, false
		}
		data := b[4 : 4+l]
		b = b[4+l:]
		if typ != 0x0010 { // application_layer_protocol_negotiation
			continue
		}
		if len(data) < 2 {
			return nil, false
		}
		ll := int(binary.BigEndian.Uint16(data))
		data = data[2:]
		if ll > len(data) {
			return nil, false
		}
		data = data[:ll]
		for len(data) > 0 {
			n := int(data[0])
			if 1+n > len(data) {
				return nil, false
			}
			alpn = append(alpn, string(data[1:1+n]))
			data = data[1+n:]
		}
	}
	return alpn, true
}

var httpMethodPrefixes = []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "TRACE ", "CONNECT ", "PROPFIND"}

func looksLikeHTTPRequest(head []byte) bool {
	s := string(head)
	for _, m := range httpMethodPrefixes {
		if strings.HasPrefix(s, m) || (len(s) < len(m) && len(s) >= 3 && strings.HasPrefix(m, s)) {
			return true
		}
	}
	return false
}

func relayBidirectional(client net.Conn, clientBuf io.Reader, upstream net.Conn) int64 {
	var wg sync.WaitGroup
	var c2u, u2c int64
	wg.Add(2)
	go func() {
		defer wg.Done()
		c2u, _ = io.Copy(upstream, clientBuf)
		if tc, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		u2c, _ = io.Copy(client, upstream)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
	return c2u + u2c
}

// ListenAndServe starts both the HTTP proxy and SOCKS5 proxy until ctx is cancelled.
func (p *EgressProxy) ListenAndServe(ctx context.Context, httpAddr, socksAddr string) error {
	hln, err := net.Listen("tcp", httpAddr)
	if err != nil {
		return fmt.Errorf("listen http proxy %s: %w", httpAddr, err)
	}
	p.httpLn = hln
	errCh := make(chan error, 2)
	go func() {
		if err := p.httpServer.Serve(hln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	if socksAddr != "" {
		sln, err := net.Listen("tcp", socksAddr)
		if err != nil {
			_ = p.Close()
			return fmt.Errorf("listen socks5 proxy %s: %w", socksAddr, err)
		}
		p.socksLn = sln
		go func() {
			if err := p.ServeSOCKS5(ctx, sln); err != nil {
				errCh <- err
			}
		}()
	}
	select {
	case <-ctx.Done():
		_ = p.Close()
		return nil
	case err := <-errCh:
		_ = p.Close()
		return err
	}
}

// Close shuts down both listeners.
func (p *EgressProxy) Close() error {
	if p.httpServer != nil {
		_ = p.httpServer.Close()
	}
	if p.socksLn != nil {
		_ = p.socksLn.Close()
	}
	return nil
}

// egressErrorStatus maps a Check or DialPinned error to the proxy's HTTP status:
// 403 only for a policy refusal; a scope host that does not resolve, or an
// upstream that cannot be reached, is a 502 so the client does not read it as
// a missing approval.
func egressErrorStatus(err error) int {
	if errors.Is(err, ErrEgressDNS) || errors.Is(err, ErrEgressUpstream) {
		return http.StatusBadGateway
	}
	return http.StatusForbidden
}

// socksReplyCode is egressErrorStatus for SOCKS5 (RFC 1928): 0x04 host
// unreachable for a name without addresses, 0x05 connection refused for an
// upstream failure, 0x02 not allowed by ruleset otherwise.
func socksReplyCode(err error) byte {
	switch {
	case errors.Is(err, ErrEgressDNS):
		return 0x04
	case errors.Is(err, ErrEgressUpstream):
		return 0x05
	}
	return 0x02
}
