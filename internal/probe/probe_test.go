package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func connectProxy(t *testing.T, auth string, destination string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodConnect {
			w.WriteHeader(405)
			return
		}
		if request.Header.Get("Proxy-Authorization") != auth {
			w.WriteHeader(407)
			return
		}
		upstream, err := net.DialTimeout("tcp", destination, time.Second)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		defer upstream.Close()
		conn, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		buffered.Flush()
		go io.Copy(upstream, buffered)
		io.Copy(conn, upstream)
	}))
	t.Cleanup(server.Close)
	return server
}

func TestHTTPSRequiresVerifiedTLSAndAnExplicitProxy(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:p@ss:word"))
	proxy := connectProxy(t, auth, u.Host)
	pu, _ := url.Parse(proxy.URL)
	pu.User = url.UserPassword("alice", "p@ss:word")
	roots := x509.NewCertPool()
	roots.AddCert(target.Certificate())
	trusted := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	request := Request{Kind: "profile", ProfileID: "profile-1", URL: target.URL, ProxyURL: pu.String(), Timeout: 2 * time.Second}
	result := run(context.Background(), request, trusted)
	if result.Status != "healthy" || result.Vantage != "tunnel" || result.Bytes == 0 {
		t.Fatalf("verified proxy response was not measured: %+v", result)
	}
	result = Run(context.Background(), request)
	if result.Status != "failed" || !strings.Contains(result.Message, "TLS") {
		t.Fatalf("untrusted TLS was accepted: %+v", result)
	}
	request.Kind, request.ProxyURL = "https", ""
	result = run(context.Background(), request, trusted)
	if result.Status != "reachable" || result.Vantage != "direct" || !strings.Contains(result.Message, "not tunnel health") {
		t.Fatalf("direct HTTPS was reported as tunnel health: %+v", result)
	}
	request.Kind = "profile"
	result = Run(context.Background(), request)
	if result.Status != "failed" {
		t.Fatalf("profile silently fell back to direct access: %+v", result)
	}
}

func TestProxyAuthenticationFailureDoesNotExposeSecrets(t *testing.T) {
	proxy := connectProxy(t, "Basic correct", "127.0.0.1:1")
	u, _ := url.Parse(proxy.URL)
	u.User = url.UserPassword("private-user", "private-password")
	result := Run(context.Background(), Request{Kind: "https", URL: "https://example.invalid/?secret=target-secret", ProxyURL: u.String(), Timeout: time.Second})
	if result.Status != "failed" || !strings.Contains(result.Message, "authentication") {
		t.Fatalf("wrong proxy credentials were accepted: %+v", result)
	}
	for _, secret := range []string{"private-user", "private-password", "target-secret"} {
		if strings.Contains(result.Message, secret) {
			t.Fatalf("probe error exposed credentials: %s", result.Message)
		}
	}
}

func TestHTTPAndTCPOnlyReportReachability(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "small response") }))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	proxy := connectProxy(t, "", u.Host)
	result := Run(context.Background(), Request{Kind: "https", URL: target.URL, ProxyURL: proxy.URL, Timeout: time.Second})
	if result.Status != "reachable" || result.Vantage != "tunnel" || result.Bytes <= int64(len("small response")) {
		t.Fatalf("HTTP reachability/transfer accounting is wrong: %+v", result)
	}
	address := target.Listener.Addr().(*net.TCPAddr)
	result = Run(context.Background(), Request{Kind: "tcp", Host: "127.0.0.1", Port: address.Port, Timeout: time.Second})
	if result.Status != "reachable" || result.Vantage != "direct" || result.Bytes != 0 {
		t.Fatalf("TCP was incorrectly promoted to healthy: %+v", result)
	}
}

func TestHTTPResponseLimitAndStatusFailure(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/error" {
			w.WriteHeader(503)
			return
		}
		io.WriteString(w, strings.Repeat("x", maxResponseBytes+1))
	}))
	defer target.Close()
	for _, path := range []string{"/large", "/error"} {
		result := Run(context.Background(), Request{Kind: "https", URL: target.URL + path, Timeout: time.Second})
		if result.Status != "failed" {
			t.Fatalf("bad endpoint accepted: %+v", result)
		}
	}
}

func TestDialProxyRequiresProxyAndHonorsHandshakeCancellation(t *testing.T) {
	if conn, err := DialProxy(context.Background(), "", "example.com:443"); err == nil {
		conn.Close()
		t.Fatal("empty proxy enabled direct fallback")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err == nil {
			defer conn.Close()
			io.Copy(io.Discard, conn) // Never send a CONNECT response.
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err = DialProxy(ctx, "http://"+listener.Addr().String(), "remote.invalid:443")
	if err == nil || time.Since(started) > 2*time.Second {
		t.Fatal("CONNECT handshake ignored context cancellation")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("canceled proxy handshake left the connection open")
	}
}

func TestDialProxyCONNECTTransportsApplicationBytes(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "through-connect") }))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	proxy := connectProxy(t, "", u.Host)
	conn, err := DialProxy(context.Background(), proxy.URL, "unresolvable.invalid:80")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: unresolvable.invalid\r\nConnection: close\r\n\r\n")
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if string(body) != "through-connect" {
		t.Fatalf("CONNECT did not transport the application response: %q", body)
	}
}

func TestCONNECTHalfCloseStillReceivesResponse(t *testing.T) {
	upstreamListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamListener.Close()
	upstreamDone := make(chan string, 1)
	go func() {
		conn, err := upstreamListener.Accept()
		if err != nil {
			upstreamDone <- "accept failed"
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		request, err := io.ReadAll(conn)
		if err != nil {
			upstreamDone <- err.Error()
			return
		}
		upstreamDone <- string(request)
		io.WriteString(conn, "response after request EOF")
	}()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		upstream, err := net.Dial("tcp", upstreamListener.Addr().String())
		if err != nil {
			w.WriteHeader(502)
			return
		}
		defer upstream.Close()
		client, buffer, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		buffer.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		buffer.Flush()
		go func() {
			io.Copy(upstream, buffer)
			upstream.(*net.TCPConn).CloseWrite()
		}()
		io.Copy(client, upstream)
	}))
	defer proxy.Close()
	conn, err := DialProxy(context.Background(), proxy.URL, "remote.invalid:80")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, "complete request"); err != nil {
		t.Fatal(err)
	}
	half, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("proxy connection hides write half-close")
	}
	if err := half.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(conn)
	if err != nil || string(response) != "response after request EOF" {
		t.Fatalf("half-close truncated response: %q, %v", response, err)
	}
	if request := <-upstreamDone; request != "complete request" {
		t.Fatalf("half-close did not reach the upstream: %q", request)
	}
}
