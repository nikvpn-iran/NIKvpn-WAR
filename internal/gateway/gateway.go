// Package gateway exposes a loopback-only SOCKS5/HTTP proxy backed by the
// currently selected upstream. It never falls back to a direct Internet dial.
package gateway

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nikvpn-iran/nikvpn-war/internal/probe"
)

type Resolve func() (string, error)

type Gateway struct {
	listener    net.Listener
	resolve     Resolve
	ctx         context.Context
	cancel      context.CancelFunc
	mu          sync.Mutex
	connections map[net.Conn]struct{}
	closed      bool
	wg          sync.WaitGroup
	slots       chan struct{}
	accepted    atomic.Int64
	rejected    atomic.Int64
	up          atomic.Int64
	down        atomic.Int64
}

type Stats struct {
	Connections int64 `json:"connections"`
	Rejected    int64 `json:"rejected"`
	BytesUp     int64 `json:"bytesUp"`
	BytesDown   int64 `json:"bytesDown"`
}

func Listen(parent context.Context, address string, resolve Resolve) (*Gateway, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, errors.New("application proxy must bind to a loopback address")
	}
	if resolve == nil {
		return nil, errors.New("upstream resolver is required")
	}
	ln, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	g := &Gateway{listener: ln, resolve: resolve, ctx: ctx, cancel: cancel, connections: make(map[net.Conn]struct{}), slots: make(chan struct{}, 128)}
	g.wg.Add(1)
	go g.serve()
	go func() { <-ctx.Done(); g.closeConnections() }()
	return g, nil
}

func (g *Gateway) Address() string { return g.listener.Addr().String() }
func (g *Gateway) Stats() Stats {
	return Stats{g.accepted.Load(), g.rejected.Load(), g.up.Load(), g.down.Load()}
}

func (g *Gateway) Close() {
	g.cancel()
	g.closeConnections()
	g.wg.Wait()
}

func (g *Gateway) closeConnections() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return
	}
	g.closed = true
	_ = g.listener.Close()
	for conn := range g.connections {
		_ = conn.Close()
	}
}

func (g *Gateway) track(c net.Conn) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		_ = c.Close()
		return false
	}
	g.connections[c] = struct{}{}
	return true
}
func (g *Gateway) untrack(c net.Conn) {
	g.mu.Lock()
	delete(g.connections, c)
	g.mu.Unlock()
	_ = c.Close()
}

func (g *Gateway) serve() {
	defer g.wg.Done()
	for {
		conn, err := g.listener.Accept()
		if err != nil {
			return
		}
		select {
		case g.slots <- struct{}{}:
			if !g.track(conn) {
				<-g.slots
				return
			}
			g.wg.Add(1)
			go func() { defer g.wg.Done(); defer func() { <-g.slots }(); defer g.untrack(conn); g.handle(conn) }()
		default:
			g.rejected.Add(1)
			_ = conn.Close()
		}
	}
}

func (g *Gateway) handle(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
	r := bufio.NewReaderSize(conn, 16<<10)
	first, err := r.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 5 {
		g.socks(conn, r)
	} else {
		g.http(conn, r)
	}
}

func (g *Gateway) dial(target string) (net.Conn, error) {
	if err := validateTarget(target); err != nil {
		return nil, err
	}
	upstream, err := g.resolve()
	if err != nil {
		return nil, err
	}
	parsed, err := url.Parse(upstream)
	if err != nil || (parsed.Scheme != "socks5" && parsed.Scheme != "socks5h" && parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, errors.New("selected profile has no supported proxy")
	}
	_, ownPort, _ := net.SplitHostPort(g.Address())
	proxyIP := net.ParseIP(parsed.Hostname())
	if parsed.Port() == ownPort && (parsed.Hostname() == "localhost" || (proxyIP != nil && proxyIP.IsLoopback())) {
		return nil, errors.New("selected upstream would route into itself")
	}
	ctx, cancel := context.WithTimeout(g.ctx, 10*time.Second)
	defer cancel()
	conn, err := probe.DialProxy(ctx, upstream, target)
	if err != nil {
		return nil, errors.New("selected upstream is unavailable")
	}
	if !g.track(conn) {
		return nil, net.ErrClosed
	}
	return conn, nil
}

func validateTarget(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || strings.ContainsAny(host, "\r\n\x00 \t") {
		return errors.New("invalid target")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return errors.New("invalid target port")
	}
	return nil
}

func (g *Gateway) socks(conn net.Conn, r *bufio.Reader) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(r, header); err != nil || header[0] != 5 || header[1] == 0 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(r, methods); err != nil {
		return
	}
	noAuth := false
	for _, method := range methods {
		if method == 0 {
			noAuth = true
		}
	}
	if !noAuth {
		_, _ = conn.Write([]byte{5, 255})
		return
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(r, req); err != nil || req[0] != 5 || req[2] != 0 {
		return
	}
	if req[1] != 1 {
		socksReply(conn, 7)
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		length, err := r.ReadByte()
		if err != nil || length == 0 {
			socksReply(conn, 8)
			return
		}
		b := make([]byte, int(length))
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		host = string(b)
	default:
		socksReply(conn, 8)
		return
	}
	b := make([]byte, 2)
	if _, err := io.ReadFull(r, b); err != nil {
		return
	}
	upstream, err := g.dial(net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(b)))))
	if err != nil {
		g.rejected.Add(1)
		socksReply(conn, 5)
		return
	}
	defer g.untrack(upstream)
	socksReply(conn, 0)
	_ = conn.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})
	g.accepted.Add(1)
	g.pipe(conn, r, upstream)
}

func socksReply(conn net.Conn, code byte) { _, _ = conn.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }

func (g *Gateway) http(conn net.Conn, r *bufio.Reader) {
	var header strings.Builder
	for {
		line, err := r.ReadSlice('\n')
		if err != nil {
			return
		}
		if header.Len()+len(line) > 16<<10 {
			_, _ = io.WriteString(conn, "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}
		header.Write(line)
		if string(line) == "\r\n" || string(line) == "\n" {
			break
		}
	}
	parsedReader := bufio.NewReader(io.MultiReader(strings.NewReader(header.String()), r))
	req, err := http.ReadRequest(parsedReader)
	if err != nil {
		return
	}
	defer req.Body.Close()
	target := req.Host
	if req.Method != http.MethodConnect {
		if req.URL.Scheme != "http" || req.URL.Host == "" {
			httpFailure(conn, 400)
			return
		}
		target = req.URL.Host
		if _, _, err := net.SplitHostPort(target); err != nil {
			target = net.JoinHostPort(req.URL.Hostname(), "80")
		}
	}
	upstream, err := g.dial(target)
	if err != nil {
		g.rejected.Add(1)
		httpFailure(conn, 502)
		return
	}
	defer g.untrack(upstream)
	_ = conn.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})
	if req.Method == http.MethodConnect {
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		g.accepted.Add(1)
		g.pipe(conn, parsedReader, upstream)
		return
	}
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req.Close = true
	if err := req.Write(upstream); err != nil {
		httpFailure(conn, 502)
		return
	}
	g.accepted.Add(1)
	n, _ := io.Copy(conn, upstream)
	g.down.Add(n)
}

func httpFailure(conn net.Conn, status int) {
	text := http.StatusText(status)
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", status, text)
}

func (g *Gateway) pipe(client net.Conn, reader io.Reader, upstream net.Conn) {
	done := make(chan struct{})
	go func() {
		n, _ := io.Copy(client, upstream)
		g.down.Add(n)
		if half, ok := client.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		} else {
			_ = client.Close()
		}
		close(done)
	}()
	n, _ := io.Copy(upstream, reader)
	g.up.Add(n)
	if half, ok := upstream.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
	} else {
		_ = upstream.Close()
	}
	<-done
}
