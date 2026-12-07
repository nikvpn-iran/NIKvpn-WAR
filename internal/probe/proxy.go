package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// DialProxy opens targetAddr through an explicit HTTP(S) CONNECT or SOCKS5
// proxy. It never falls back to direct access. Domain targets are sent to the
// proxy without a local DNS lookup. The caller owns the returned connection.
func DialProxy(ctx context.Context, proxyURL string, targetAddr string) (net.Conn, error) {
	proxy, err := parseProxy(proxyURL)
	if err != nil {
		return nil, err
	}
	if proxy == nil {
		return nil, problem("proxy URL is required; direct fallback is disabled")
	}
	host, portText, err := net.SplitHostPort(targetAddr)
	port, portErr := strconv.Atoi(portText)
	if err != nil || portErr != nil || !validHost(host) || port < 1 || port > 65535 {
		return nil, problem("invalid proxy target address")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var counter atomic.Int64
	conn, err := dialThrough(ctx, targetAddr, proxy, &counter, nil)
	if err != nil {
		return nil, &probeError{safeError(err, ctx)}
	}
	return conn, nil
}

func parseProxy(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 2048 || strings.ContainsAny(raw, "\r\n\x00") {
		return nil, problem("invalid proxy URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || !validHost(u.Hostname()) || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return nil, problem("invalid proxy URL")
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, problem("proxy scheme must be http, https, socks5 or socks5h")
	}
	if u.Port() != "" {
		port, err := strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, problem("invalid proxy port")
		}
	}
	if u.User != nil {
		pass, _ := u.User.Password()
		if len(u.User.Username()) > 255 || len(pass) > 255 || strings.ContainsAny(u.User.Username()+pass, "\r\n\x00") {
			return nil, problem("invalid proxy credentials")
		}
	}
	return u, nil
}

type countedConn struct {
	net.Conn
	bytes *atomic.Int64
}

func (c *countedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.bytes.Add(int64(n))
	return n, err
}

func (c *countedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.bytes.Add(int64(n))
	return n, err
}

func (c *countedConn) CloseWrite() error {
	if connection, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return connection.CloseWrite()
	}
	return problem("proxy connection does not support write half-close")
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func (c *bufferedConn) CloseWrite() error {
	if connection, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return connection.CloseWrite()
	}
	return problem("proxy connection does not support write half-close")
}

func dialThrough(ctx context.Context, target string, proxyURL *url.URL, counter *atomic.Int64, tlsBase *tls.Config) (net.Conn, error) {
	dialAddress := target
	if proxyURL != nil {
		port := proxyURL.Port()
		if port == "" {
			port = "1080"
			if proxyURL.Scheme == "http" {
				port = "80"
			} else if proxyURL.Scheme == "https" {
				port = "443"
			}
		}
		dialAddress = net.JoinHostPort(proxyURL.Hostname(), port)
	}
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", dialAddress)
	if err != nil {
		return nil, err
	}
	var conn net.Conn = &countedConn{Conn: raw, bytes: counter}
	stopCancel := context.AfterFunc(ctx, func() { raw.Close() })
	defer stopCancel()
	succeeded := false
	defer func() {
		if !succeeded {
			raw.Close()
		}
	}()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	if proxyURL != nil {
		if proxyURL.Scheme == "https" {
			secure := tls.Client(conn, verifiedTLS(tlsBase, proxyURL.Hostname()))
			if err = secure.HandshakeContext(ctx); err != nil {
				return nil, err
			}
			conn = secure
		}
		if proxyURL.Scheme == "socks5" || proxyURL.Scheme == "socks5h" {
			err = socksConnect(conn, target, proxyURL.User)
		} else {
			conn, err = httpConnect(conn, target, proxyURL.User)
		}
		if err != nil {
			return nil, err
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	conn.SetDeadline(time.Time{})
	succeeded = true
	return conn, nil
}

func httpConnect(conn net.Conn, target string, credentials *url.Userinfo) (net.Conn, error) {
	request := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if credentials != nil {
		password, _ := credentials.Password()
		encoded := base64.StdEncoding.EncodeToString([]byte(credentials.Username() + ":" + password))
		request += "Proxy-Authorization: Basic " + encoded + "\r\n"
	}
	if _, err := io.WriteString(conn, request+"\r\n"); err != nil {
		return nil, err
	}
	reader := bufio.NewReaderSize(conn, 4096)
	total := 0
	lineBytes, err := reader.ReadSlice('\n')
	line := string(lineBytes)
	total += len(line)
	if err != nil || total > 8192 {
		return nil, problem("proxy CONNECT response was invalid or too large")
	}
	fields := strings.Fields(line)
	if len(fields) < 2 || (fields[0] != "HTTP/1.0" && fields[0] != "HTTP/1.1") {
		return nil, problem("proxy CONNECT response was invalid")
	}
	if fields[1] == "407" {
		return nil, problem("proxy authentication failed")
	}
	if fields[1] != "200" {
		return nil, problem("proxy refused CONNECT")
	}
	for {
		// ReadSlice is bounded by the reader's fixed buffer, including a peer
		// that never terminates a header line.
		header, e := reader.ReadSlice('\n')
		total += len(header)
		if e != nil || total > 8192 {
			return nil, problem("proxy CONNECT headers were invalid or too large")
		}
		if string(header) == "\r\n" || string(header) == "\n" {
			break
		}
		if !strings.Contains(string(header), ":") {
			return nil, problem("proxy CONNECT headers were invalid")
		}
	}
	return &bufferedConn{Conn: conn, reader: reader}, nil
}

func socksConnect(conn net.Conn, target string, credentials *url.Userinfo) error {
	method := byte(0)
	if credentials != nil {
		method = 2
	}
	if _, err := conn.Write([]byte{5, 1, method}); err != nil {
		return err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if reply[0] != 5 || reply[1] != method {
		return problem("proxy rejected the requested SOCKS5 authentication method")
	}
	if method == 2 {
		user := credentials.Username()
		password, _ := credentials.Password()
		if len(user) == 0 || len(password) == 0 {
			return problem("proxy SOCKS5 username and password must be nonempty")
		}
		packet := append([]byte{1, byte(len(user))}, []byte(user)...)
		packet = append(packet, byte(len(password)))
		packet = append(packet, []byte(password)...)
		if _, err := conn.Write(packet); err != nil {
			return err
		}
		if _, err := io.ReadFull(conn, reply); err != nil {
			return err
		}
		if reply[0] != 1 || reply[1] != 0 {
			return problem("proxy SOCKS5 authentication failed")
		}
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil || !validHost(host) {
		return problem("invalid SOCKS5 destination")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return problem("invalid SOCKS5 destination port")
	}
	packet := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			packet = append(packet, 1)
			packet = append(packet, ip4...)
		} else {
			packet = append(packet, 4)
			packet = append(packet, ip.To16()...)
		}
	} else {
		// Deliberately transmit the domain; never call net.LookupHost here.
		packet = append(packet, 3, byte(len(host)))
		packet = append(packet, host...)
	}
	packet = binary.BigEndian.AppendUint16(packet, uint16(port))
	if _, err := conn.Write(packet); err != nil {
		return err
	}
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return err
	}
	if header[0] != 5 || header[1] != 0 || header[2] != 0 {
		return problem("proxy SOCKS5 CONNECT failed")
	}
	length := 0
	switch header[3] {
	case 1:
		length = 4
	case 4:
		length = 16
	case 3:
		b := []byte{0}
		if _, err := io.ReadFull(conn, b); err != nil {
			return err
		}
		length = int(b[0])
		if length == 0 {
			return problem("proxy SOCKS5 returned an invalid bound address")
		}
	default:
		return problem("proxy SOCKS5 returned an invalid address type")
	}
	_, err = io.ReadFull(conn, make([]byte, length+2))
	return err
}
