package config

import (
	"bytes"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"
)

// Path returns the config file in use: the --config flag if given, else the
// file the loader found, else the default location.
func Path(cfgFile string) string {
	if cfgFile != "" {
		return cfgFile
	}
	if used := viper.ConfigFileUsed(); used != "" {
		return used
	}
	return filepath.Join(DefaultDataDir(), "config.yaml")
}

var hostnamePattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)

// ParsePCEAddress turns what a person types as the PCE address into a host and
// port. It accepts a bare hostname or IP, host:port, and a pasted URL
// (https://pce.example.com:8443/). A port inside the address wins over port.
func ParsePCEAddress(input string, port int) (string, int, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return "", 0, fmt.Errorf("PCE host is required")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return "", 0, fmt.Errorf("PCE host %q is not a hostname or URL", input)
		}
		s = u.Host
	} else if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	host := s
	if h, p, err := net.SplitHostPort(s); err == nil {
		n, convErr := strconv.Atoi(p)
		if convErr != nil {
			return "", 0, fmt.Errorf("PCE port %q is not a number", p)
		}
		host, port = h, n
	}
	host = strings.Trim(host, "[]")
	if net.ParseIP(host) == nil && !hostnamePattern.MatchString(host) {
		return "", 0, fmt.Errorf("PCE host %q is not a hostname or IP address", host)
	}
	if port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("PCE port must be between 1 and 65535")
	}
	return host, port, nil
}

// UpdatePCE writes the PCE connection (host, port, orgId, apiKey, apiSecret)
// into the config file and leaves every other setting and comment as it is.
// The file is created with defaults if it does not exist.
func UpdatePCE(path string, pce PCEConfig) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return fmt.Errorf("creating config directory: %w", err)
		}
		if err := WriteDefault(path); err != nil {
			return fmt.Errorf("creating config file: %w", err)
		}
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return fmt.Errorf("reading config: %w", err)
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parsing %s: %w", path, err)
	}
	if doc.Kind == 0 { // empty file
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("%s is not a YAML mapping", path)
	}
	root := doc.Content[0]

	section := mappingValue(root, "pce")
	if section == nil || section.Kind != yaml.MappingNode {
		section = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setMappingValue(root, "pce", section)
	}
	setMappingValue(section, "host", stringNode(pce.Host))
	setMappingValue(section, "port", intNode(pce.Port))
	setMappingValue(section, "orgId", intNode(pce.OrgID))
	setMappingValue(section, "apiKey", stringNode(pce.APIKey))
	setMappingValue(section, "apiSecret", stringNode(pce.APISecret))

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return fmt.Errorf("encoding config: %w", err)
	}
	if err := enc.Close(); err != nil {
		return fmt.Errorf("encoding config: %w", err)
	}

	// Write beside the file and rename: a crash must not leave half a config.
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0600); err != nil {
		return fmt.Errorf("writing config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("writing config: %w", err)
	}
	return nil
}

func mappingValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// setMappingValue replaces the value of key, keeping a comment that sits on its
// line, or appends the key.
func setMappingValue(m *yaml.Node, key string, value *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			value.LineComment = m.Content[i+1].LineComment
			m.Content[i+1] = value
			return
		}
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func stringNode(v string) *yaml.Node {
	// Quoted, so a value like "true" or "0123" stays a string.
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v, Style: yaml.DoubleQuotedStyle}
}

func intNode(v int) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(v)}
}
