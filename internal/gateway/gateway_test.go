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
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func echoServer(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var count atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			count.Add(1)
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String(), &count
}

func connectProxy(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" {
			w.WriteHeader(405)
			return
		}
		up, err := net.DialTimeout("tcp", r.Host, time.Second)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		defer up.Close()
		client, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = rw.Flush()
		done := make(chan struct{})
		go func() { _, _ = io.Copy(client, up); close(done) }()
		_, _ = io.Copy(up, rw)
		if half, ok := up.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		} else {
			_ = up.Close()
		}
		<-done
	}))
	t.Cleanup(s.Close)
	return s
}

func socksConnect(t *testing.T, address, target string) (net.Conn, byte) {
	t.Helper()
	c, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write([]byte{5, 1, 0})
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != 0 {
		t.Fatal("gateway rejected no-auth loopback SOCKS")
	}
	host, port, _ := net.SplitHostPort(target)
	p, _ := strconv.Atoi(port)
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, []byte(host)...)
	end := make([]byte, 2)
	binary.BigEndian.PutUint16(end, uint16(p))
	req = append(req, end...)
	_, _ = c.Write(req)
	reply = make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	return c, reply[1]
}

func TestSOCKSUsesSelectedProxyForRealTraffic(t *testing.T) {
	target, count := echoServer(t)
	up := connectProxy(t)
	g, err := Listen(context.Background(), "127.0.0.1:0", func() (string, error) { return up.URL, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	c, status := socksConnect(t, g.Address(), target)
	defer c.Close()
	if status != 0 {
		t.Fatalf("SOCKS status %d", status)
	}
	message := "a real payload through the selected upstream"
	_, _ = c.Write([]byte(message))
	b := make([]byte, len(message))
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatal(err)
	}
	if string(b) != message || count.Load() != 1 {
		t.Fatal("end-to-end echo was not delivered")
	}
	_ = c.Close()
}

func TestUnavailableSelectionNeverDialsDirect(t *testing.T) {
	target, count := echoServer(t)
	g, err := Listen(context.Background(), "127.0.0.1:0", func() (string, error) { return "", errors.New("no selected profile") })
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	c, status := socksConnect(t, g.Address(), target)
	_ = c.Close()
	if status == 0 {
		t.Fatal("empty selection must fail closed")
	}
	if count.Load() != 0 {
		t.Fatal("destination was dialed despite no upstream")
	}
}

func TestHTTPConnectPreservesBufferedFirstPayload(t *testing.T) {
	target, _ := echoServer(t)
	up := connectProxy(t)
	g, err := Listen(context.Background(), "127.0.0.1:0", func() (string, error) { return up.URL, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	c, err := net.DialTimeout("tcp", g.Address(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\nfirst-payload", target, target)
	r := bufio.NewReader(c)
	response, err := http.ReadResponse(r, &http.Request{Method: "CONNECT"})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != 200 {
		t.Fatalf("HTTP %d", response.StatusCode)
	}
	b := make([]byte, len("first-payload"))
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatal(err)
	}
	if string(b) != "first-payload" {
		t.Fatal("lost data coalesced with proxy handshake")
	}
}

func TestHTTPForwardAndProxyCredentialRemoval(t *testing.T) {
	var leaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			leaked.Store(true)
		}
		_, _ = io.WriteString(w, "forwarded through selected proxy")
	}))
	defer target.Close()
	up := connectProxy(t)
	g, err := Listen(context.Background(), "127.0.0.1:0", func() (string, error) { return up.URL, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	c, err := net.DialTimeout("tcp", g.Address(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprintf(c, "GET %s/ HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic private\r\nConnection: close\r\n\r\n", target.URL, strings.TrimPrefix(target.URL, "http://"))
	response, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	b, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != 200 || string(b) != "forwarded through selected proxy" || leaked.Load() {
		t.Fatal("invalid forwarded response or leaked proxy credentials")
	}
}

func TestSelfUpstreamDoesNotRecurse(t *testing.T) {
	var selected string
	g, err := Listen(context.Background(), "127.0.0.1:0", func() (string, error) { return selected, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	_, port, _ := net.SplitHostPort(g.Address())
	selected = "socks5://localhost:" + port
	c, status := socksConnect(t, g.Address(), "example.com:443")
	_ = c.Close()
	if status == 0 {
		t.Fatal("recursive proxy accepted")
	}
	if g.Stats().Rejected != 1 {
		t.Fatal("unexpected recursive requests")
	}
}

func TestRejectsPublicProxyListener(t *testing.T) {
	if _, err := Listen(context.Background(), "0.0.0.0:0", func() (string, error) { return "", nil }); err == nil {
		t.Fatal("public no-auth proxy listener must be refused")
	}
}

func TestRequestHalfCloseStillReceivesCompleteResponse(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	response := strings.Repeat("response-after-request-eof-", 2048)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		request, err := io.ReadAll(io.LimitReader(c, 4096))
		if err == nil && string(request) == "complete-request" {
			_, _ = io.WriteString(c, response)
		}
	}()
	up := connectProxy(t)
	g, err := Listen(context.Background(), "127.0.0.1:0", func() (string, error) { return up.URL, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	c, status := socksConnect(t, g.Address(), listener.Addr().String())
	defer c.Close()
	if status != 0 {
		t.Fatalf("SOCKS status %d", status)
	}
	if _, err := io.WriteString(c, "complete-request"); err != nil {
		t.Fatal(err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != response {
		t.Fatalf("response truncated after half-close: received %d of %d bytes", len(body), len(response))
	}
}
