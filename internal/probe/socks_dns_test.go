package probe

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSOCKS5AuthenticatesAndSendsRemoteDomain(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "remote DNS succeeded") }))
	defer target.Close()
	targetURL, _ := url.Parse(target.URL)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	observed := make(chan string, 1)
	errors := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			errors <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		greeting := make([]byte, 3)
		if _, err = io.ReadFull(conn, greeting); err != nil || string(greeting) != string([]byte{5, 1, 2}) {
			observed <- "bad greeting"
			return
		}
		conn.Write([]byte{5}) // Fragmented replies exercise io.ReadFull.
		conn.Write([]byte{2})
		header := make([]byte, 2)
		io.ReadFull(conn, header)
		user := make([]byte, int(header[1]))
		io.ReadFull(conn, user)
		io.ReadFull(conn, header[:1])
		pass := make([]byte, int(header[0]))
		io.ReadFull(conn, pass)
		if string(user) != "test-user" || string(pass) != "p@ss:word" {
			observed <- "bad credentials"
			return
		}
		conn.Write([]byte{1, 0})
		request := make([]byte, 5)
		io.ReadFull(conn, request)
		if request[0] != 5 || request[1] != 1 || request[2] != 0 || request[3] != 3 {
			observed <- "domain was resolved locally"
			return
		}
		domain := make([]byte, int(request[4]))
		io.ReadFull(conn, domain)
		port := make([]byte, 2)
		io.ReadFull(conn, port)
		observed <- string(domain)
		upstream, err := net.DialTimeout("tcp", targetURL.Host, time.Second)
		if err != nil {
			errors <- err
			return
		}
		defer upstream.Close()
		conn.Write([]byte{5, 0, 0, 3, 1, 'x', 0, 0})
		go io.Copy(upstream, conn)
		io.Copy(conn, upstream)
	}()
	proxy := &url.URL{Scheme: "socks5h", Host: listener.Addr().String(), User: url.UserPassword("test-user", "p@ss:word")}
	result := Run(context.Background(), Request{Kind: "https", URL: "http://must-not-resolve.invalid/", ProxyURL: proxy.String(), Timeout: 2 * time.Second})
	if result.Status != "reachable" || result.Vantage != "tunnel" || result.Bytes == 0 {
		t.Fatalf("SOCKS application probe failed: %+v", result)
	}
	select {
	case host := <-observed:
		if host != "must-not-resolve.invalid" {
			t.Fatal(host)
		}
	case err := <-errors:
		t.Fatal(err)
	case <-time.After(time.Second):
		t.Fatal("SOCKS did not receive the remote domain")
	}
}

func TestSOCKSAuthenticationCannotDowngrade(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			defer conn.Close()
			io.ReadFull(conn, make([]byte, 3))
			conn.Write([]byte{5, 0}) // Ignores the required username/password method.
		}
	}()
	_, err = DialProxy(context.Background(), "socks5://alice:private-password@"+listener.Addr().String(), "target.invalid:443")
	if err == nil || strings.Contains(err.Error(), "private-password") {
		t.Fatal("SOCKS accepted an authentication downgrade or exposed credentials")
	}
}

func TestDNSChecksTransactionQuestionAndFlags(t *testing.T) {
	query := []byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	if _, err := validateDNS(query, 0x1234, "example.com"); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func([]byte) []byte{
		"ID":       func(p []byte) []byte { p[0] ^= 1; return p },
		"QR":       func(p []byte) []byte { p[2] &^= 0x80; return p },
		"TC":       func(p []byte) []byte { p[2] |= 2; return p },
		"question": func(p []byte) []byte { p[13] = 'z'; return p },
		"qtype":    func(p []byte) []byte { p[len(p)-3] = 28; return p },
		"cycle":    func(p []byte) []byte { return append(p[:12], 0xc0, 12, 0, 1, 0, 1) },
		"record":   func(p []byte) []byte { p[7] = 1; return append(p, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 127) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := validateDNS(mutate(append([]byte{}, query...)), 0x1234, "example.com"); err == nil {
				t.Fatal("malformed DNS response accepted")
			}
		})
	}
}

func TestDNSRunIsBoundedResolverReachability(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	observed := make(chan []byte, 1)
	go func() {
		buffer := make([]byte, 512)
		n, address, err := listener.ReadFrom(buffer)
		if err != nil {
			return
		}
		observed <- append([]byte{}, buffer[:n]...)
		buffer[2], buffer[3] = 0x81, 0x80
		listener.WriteTo(buffer[:n], address)
	}()
	result := Run(context.Background(), Request{Kind: "dns", Domain: "example.com", Resolver: listener.LocalAddr().String(), Timeout: time.Second})
	if result.Status != "reachable" || result.Vantage != "direct" || result.Bytes == 0 || !strings.Contains(result.Message, "not tunnel health") {
		t.Fatalf("DNS was incorrectly treated as tunnel health: %+v", result)
	}
	query := <-observed
	if len(query) > 280 || binary.BigEndian.Uint16(query[4:6]) != 1 || binary.BigEndian.Uint16(query[10:12]) != 0 {
		t.Fatal("DNS probe requested amplified/extra data")
	}
	result = Run(context.Background(), Request{Kind: "dns", Domain: "bad\r\ndomain", Resolver: listener.LocalAddr().String(), Timeout: time.Second})
	if result.Status != "failed" {
		t.Fatal("DNS accepted an unsafe question")
	}
}
