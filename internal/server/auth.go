package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const cookieName = "nikvpn_session"
const sessionDuration = 12 * time.Hour
const passwordIterations = 600000

type loginWindow struct {
	start    time.Time
	attempts int
}
type authenticator struct {
	mu               sync.Mutex
	sessions         map[[32]byte]time.Time
	attempts         map[string]loginWindow
	salt             []byte
	passwordKey      []byte
	passwordRequired bool
}

func newAuthenticator(password string, remote bool) (*authenticator, error) {
	a := &authenticator{sessions: map[[32]byte]time.Time{}, attempts: map[string]loginWindow{}, passwordRequired: remote || password != ""}
	if !a.passwordRequired {
		return a, nil
	}
	if !utf8.ValidString(password) || utf8.RuneCountInString(password) < 12 || len(password) > 1024 {
		return a, errors.New("authenticated access requires an admin password of at least 12 characters")
	}
	a.salt = make([]byte, 32)
	if _, err := rand.Read(a.salt); err != nil {
		return a, errors.New("cannot initialize authentication")
	}
	a.passwordKey = passwordKey(password, a.salt)
	return a, nil
}

func passwordKey(password string, salt []byte) []byte {
	m := hmac.New(sha256.New, []byte(password))
	m.Write(salt)
	m.Write([]byte{0, 0, 0, 1})
	u := m.Sum(nil)
	out := append([]byte{}, u...)
	for i := 1; i < passwordIterations; i++ {
		m.Reset()
		m.Write(u)
		u = m.Sum(u[:0])
		for j := range out {
			out[j] ^= u[j]
		}
	}
	for i := range u {
		u[i] = 0
	}
	return out
}

func (a *authenticator) valid(r *http.Request) bool {
	cookie, err := r.Cookie(cookieName)
	if err != nil || len(cookie.Value) != 43 {
		return false
	}
	token, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil || len(token) != 32 {
		return false
	}
	key := sha256.Sum256(token)
	a.mu.Lock()
	defer a.mu.Unlock()
	expires, found := a.sessions[key]
	if found && time.Now().Before(expires) {
		return true
	}
	delete(a.sessions, key)
	return false
}

func (a *authenticator) issue(w http.ResponseWriter, r *http.Request, secure bool) error {
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return err
	}
	key := sha256.Sum256(token)
	now := time.Now()
	a.mu.Lock()
	for k, expiration := range a.sessions {
		if now.After(expiration) {
			delete(a.sessions, k)
		}
	}
	if len(a.sessions) >= 256 {
		a.mu.Unlock()
		return errors.New("too many active sessions")
	}
	a.sessions[key] = now.Add(sessionDuration)
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: base64.RawURLEncoding.EncodeToString(token), Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode, MaxAge: int(sessionDuration.Seconds())})
	return nil
}

func (a *api) login(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Password string `json:"password"`
	}
	if !decode(w, r, &body) {
		return
	}
	if len(body.Password) > 1024 {
		fail(w, http.StatusBadRequest, "password exceeds size limit")
		return
	}
	if a.auth.passwordRequired {
		if !a.auth.allowAttempt(r.RemoteAddr) {
			w.Header().Set("Retry-After", "60")
			fail(w, http.StatusTooManyRequests, "too many login attempts; retry in one minute")
			return
		}
		key := passwordKey(body.Password, a.auth.salt)
		match := subtle.ConstantTimeCompare(key, a.auth.passwordKey)
		for i := range key {
			key[i] = 0
		}
		if match != 1 {
			fail(w, http.StatusUnauthorized, "invalid password")
			return
		}
	}
	if err := a.auth.issue(w, r, a.secureRequest(r)); err != nil {
		fail(w, http.StatusServiceUnavailable, "cannot create session")
		return
	}
	ok(w)
}

func (a *api) logout(w http.ResponseWriter, r *http.Request) {
	if !emptyBody(w, r) {
		return
	}
	if cookie, err := r.Cookie(cookieName); err == nil {
		if token, err := base64.RawURLEncoding.DecodeString(cookie.Value); err == nil {
			key := sha256.Sum256(token)
			a.auth.mu.Lock()
			delete(a.auth.sessions, key)
			a.auth.mu.Unlock()
		}
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, HttpOnly: true, Secure: a.secureRequest(r), SameSite: http.SameSiteStrictMode})
	ok(w)
}

func (a *authenticator) allowAttempt(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for key, entry := range a.attempts {
		if now.Sub(entry.start) >= time.Minute {
			delete(a.attempts, key)
		}
	}
	entry, found := a.attempts[host]
	if !found {
		if len(a.attempts) >= 512 {
			return false
		}
		entry.start = now
	}
	if entry.attempts >= 5 {
		return false
	}
	entry.attempts++
	a.attempts[host] = entry
	return true
}

func (a *api) allowedHost(authority string) bool {
	if len(authority) > 512 || strings.ContainsAny(authority, "@/\\?#\x00\r\n\t ") {
		return false
	}
	if a.publicOrigin != nil && strings.EqualFold(authority, a.publicOrigin.Host) {
		return true
	}
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		if strings.Contains(authority, ":") || (a.listenPort != "80" && a.listenPort != "443") {
			return false
		}
		host, port = authority, a.listenPort
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 || port != a.listenPort {
		return false
	}
	host = strings.ToLower(host)
	if a.localOnly {
		return host == "localhost" || host == "127.0.0.1" || host == "::1" || strings.EqualFold(host, a.listenHost)
	}
	ip := net.ParseIP(host)
	listenIP := net.ParseIP(a.listenHost)
	if a.listenHost == "" || (listenIP != nil && listenIP.IsUnspecified()) {
		return host == "localhost" || (ip != nil && !ip.IsUnspecified())
	}
	if ip != nil && listenIP != nil {
		return ip.Equal(listenIP)
	}
	return strings.EqualFold(host, a.listenHost)
}

func (a *api) sameOrigin(r *http.Request) bool {
	site := r.Header.Get("Sec-Fetch-Site")
	if site != "" && site != "same-origin" && site != "none" {
		return false
	}
	scheme := "http"
	if a.secureRequest(r) {
		scheme = "https"
	}
	check := func(value string, origin bool) bool {
		u, err := url.Parse(value)
		if err != nil || u.Opaque != "" || u.User != nil || u.Scheme != scheme || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
		if origin && (u.Path != "" || u.RawQuery != "" || u.Fragment != "") {
			return false
		}
		return true
	}
	if values := r.Header.Values("Origin"); len(values) != 0 {
		return len(values) == 1 && check(values[0], true)
	}
	if referrer := r.Header.Get("Referer"); referrer != "" {
		return check(referrer, false)
	}
	return true
}

func (a *api) secureRequest(r *http.Request) bool {
	return r.TLS != nil || (a.publicOrigin != nil && strings.EqualFold(r.Host, a.publicOrigin.Host))
}

func parsePublicOrigin(value string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || len(value) > 2048 || strings.ContainsAny(value, "\r\n\t\\ ") || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("public origin must be an exact HTTPS origin without a path, credentials, query or fragment")
	}
	if u.Port() != "" {
		port, err := strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, errors.New("invalid public origin port")
		}
		if port == 443 {
			host := u.Hostname()
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
			u.Host = host
		}
	}
	u.Path = ""
	return u, nil
}

func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("cryptographic randomness is unavailable")
	}
	return hex.EncodeToString(b)
}

func timestamp() string { return time.Now().UTC().Format(time.RFC3339Nano) }
