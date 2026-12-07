package model

type Profile struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Engine     string   `json:"engine"`
	Role       string   `json:"role"`
	Host       string   `json:"host"`
	Port       int      `json:"port"`
	LocalPort  int      `json:"localPort"`
	Domain     string   `json:"domain"`
	Resolvers  []string `json:"resolvers"`
	PublicKey  string   `json:"publicKey"`
	Secret     string   `json:"secret,omitempty"`
	URI        string   `json:"uri,omitempty"`
	Config     string   `json:"config,omitempty"`
	BinaryPath string   `json:"binaryPath,omitempty"`
	ProxyURL   string   `json:"proxyUrl,omitempty"`
	TargetURL  string   `json:"targetUrl,omitempty"`
	Enabled    bool     `json:"enabled"`
	CreatedAt  string   `json:"createdAt"`
}

type Node struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Host  string `json:"host"`
	Port  int    `json:"port"`
	User  string `json:"user"`
	Role  string `json:"role"`
	Notes string `json:"notes"`
}

type Settings struct {
	Theme           string `json:"theme"`
	Language        string `json:"language"`
	ProbeURL        string `json:"probeUrl"`
	TimeoutSeconds  int    `json:"timeoutSeconds"`
	Concurrency     int    `json:"concurrency"`
	AutoFailover    bool   `json:"autoFailover"`
	ActiveProfileID string `json:"activeProfileId"`
}

type Event struct {
	ID        string `json:"id"`
	Time      string `json:"time"`
	Level     string `json:"level"`
	Message   string `json:"message"`
	ProfileID string `json:"profileId,omitempty"`
}

type ProbeResult struct {
	ID        string `json:"id"`
	ProfileID string `json:"profileId"`
	Kind      string `json:"kind"`
	Status    string `json:"status"`
	LatencyMS int64  `json:"latencyMs"`
	Bytes     int64  `json:"bytes"`
	Message   string `json:"message"`
	TestedAt  string `json:"testedAt"`
	Vantage   string `json:"vantage"`
}

type Engine struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Category     string   `json:"category"`
	Description  string   `json:"description"`
	Repository   string   `json:"repository"`
	License      string   `json:"license"`
	Support      string   `json:"support"`
	Platforms    []string `json:"platforms"`
	Capabilities []string `json:"capabilities"`
	Requirements []string `json:"requirements"`
	Binary       string   `json:"binary"`
	Installed    bool     `json:"installed"`
	BinaryPath   string   `json:"binaryPath,omitempty"`
}

type Runtime struct {
	ProfileID string `json:"profileId"`
	State     string `json:"state"`
	PID       int    `json:"pid,omitempty"`
	StartedAt string `json:"startedAt,omitempty"`
	Message   string `json:"message,omitempty"`
}

type State struct {
	Version  int           `json:"version"`
	Profiles []Profile     `json:"profiles"`
	Nodes    []Node        `json:"nodes"`
	Settings Settings      `json:"settings"`
	Events   []Event       `json:"events"`
	Results  []ProbeResult `json:"results"`
}
