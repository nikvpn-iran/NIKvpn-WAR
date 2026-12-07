package engine

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/nikvpn-iran/nikvpn-war/internal/model"
)

var credentialPattern = regexp.MustCompile(`(?i)(password|passwd|secret|token|private[_-]?key|encryption[_-]?key|tunnel[_-]?key|authorization)(["'\s:=]+)[^\s,;}]+`)
var linkPattern = regexp.MustCompile(`(?i)(?:vless|vmess|trojan|ss|https?|socks5h?)://[^\s]+`)

type redactingLog struct {
	mu       sync.Mutex
	secrets  []string
	lines    []string
	pending  []byte
	dropping bool
}

func newRedactingLog(p model.Profile, config string) *redactingLog {
	secrets := []string{p.Secret, p.URI, p.PublicKey, p.ProxyURL}
	for _, raw := range []string{p.URI, p.ProxyURL} {
		if parsed, err := url.Parse(raw); err == nil && parsed.User != nil {
			secrets = append(secrets, parsed.User.Username())
			password, _ := parsed.User.Password()
			secrets = append(secrets, password)
		}
	}
	// Include every native JSON string leaf, rather than trying to enumerate
	// every upstream spelling of a credential field.
	var value any
	if json.Unmarshal([]byte(config), &value) == nil {
		var walk func(any)
		walk = func(value any) {
			switch value := value.(type) {
			case string:
				if value != "" {
					secrets = append(secrets, value)
				}
			case map[string]any:
				for _, child := range value {
					walk(child)
				}
			case []any:
				for _, child := range value {
					walk(child)
				}
			}
		}
		walk(value)
	}
	filtered := []string{}
	for _, value := range secrets {
		if value != "" {
			filtered = append(filtered, value)
		}
	}
	sort.Slice(filtered, func(i, j int) bool { return len(filtered[i]) > len(filtered[j]) })
	return &redactingLog{secrets: filtered, lines: []string{}}
}

func (log *redactingLog) Write(data []byte) (int, error) {
	log.mu.Lock()
	defer log.mu.Unlock()
	for _, value := range data {
		if value == '\n' {
			if log.dropping {
				log.append("[oversized engine log line discarded]")
			} else {
				log.append(string(log.pending))
			}
			log.pending, log.dropping = log.pending[:0], false
			continue
		}
		if !log.dropping {
			if len(log.pending) == 4096 {
				log.pending, log.dropping = log.pending[:0], true
			} else {
				log.pending = append(log.pending, value)
			}
		}
	}
	return len(data), nil
}

func (log *redactingLog) append(text string) {
	for _, secret := range log.secrets {
		text = strings.ReplaceAll(text, secret, "[redacted]")
	}
	text = credentialPattern.ReplaceAllString(text, "${1}${2}[redacted]")
	text = linkPattern.ReplaceAllString(text, "[redacted link]")
	text = strings.Map(func(value rune) rune {
		if unicode.IsControl(value) {
			return -1
		}
		return value
	}, text)
	log.lines = append(log.lines, text)
	if len(log.lines) > 64 {
		log.lines = append([]string{}, log.lines[len(log.lines)-64:]...)
	}
}

func (log *redactingLog) finish() {
	log.mu.Lock()
	defer log.mu.Unlock()
	if log.dropping {
		log.append("[oversized engine log line discarded]")
	} else if len(log.pending) > 0 {
		log.append(string(log.pending))
	}
	log.pending = nil
}

func (log *redactingLog) snapshot() []string {
	log.mu.Lock()
	defer log.mu.Unlock()
	return append([]string{}, log.lines...)
}
