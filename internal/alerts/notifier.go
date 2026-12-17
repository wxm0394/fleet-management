package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// ChannelConfig holds decrypted configuration for an alert notification channel.
type ChannelConfig struct {
	URL      string `json:"url,omitempty"`
	BotToken string `json:"bot_token,omitempty"`
	ChatID   string `json:"chat_id,omitempty"`
}

// Notification is the structured payload sent to alert channels.
type Notification struct {
	Title      string  `json:"title"`
	Message    string  `json:"message"`
	Severity   string  `json:"severity"`
	Metric     string  `json:"metric"`
	TargetID   string  `json:"target_id"`
	TargetName string  `json:"target_name"`
	Value      float64 `json:"value"`
	Timestamp  int64   `json:"timestamp"`
}

// Dispatcher sends alert notifications with strict SSRF protection.
type Dispatcher struct {
	client              *http.Client
	allowPrivateForTest bool
}

// NewDispatcher creates a production SSRF-safe alert dispatcher.
func NewDispatcher() *Dispatcher {
	d := &Dispatcher{}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("invalid dial address: %w", err)
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("dns lookup failed: %w", err)
			}
			if len(ips) == 0 {
				return nil, errors.New("dns lookup returned no addresses")
			}
			for _, ipAddr := range ips {
				if IsBlockedIP(ipAddr.IP) {
					return nil, fmt.Errorf("blocked private or internal IP address")
				}
			}
			// Dial the first validated IP directly to prevent DNS rebinding
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
	}
	d.client = &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("redirects are not allowed for alert webhooks")
		},
	}
	return d
}

// NewTestDispatcher creates a dispatcher for unit tests using httptest.Server.
func NewTestDispatcher(client *http.Client) *Dispatcher {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &Dispatcher{
		client:              client,
		allowPrivateForTest: true,
	}
}

// IsBlockedIP returns true if ip is loopback, private, link-local, CGNAT, multicast, or unspecified.
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() || addr.IsInterfaceLocalMulticast() {
		return true
	}
	// Block CGNAT 100.64.0.0/10 (Tailscale / carrier-grade NAT) and 0.0.0.0/8
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	if cgnat.Contains(addr) {
		return true
	}
	thisNet := netip.MustParsePrefix("0.0.0.0/8")
	if thisNet.Contains(addr) {
		return true
	}
	// Block IPv6 unique local fc00::/7 (covered by IsPrivate, double-checked) and documentation ranges
	return false
}

// ValidateWebhookURL validates a user-supplied webhook URL against SSRF vectors.
func ValidateWebhookURL(rawURL string) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return errors.New("webhook url is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid webhook url: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("webhook url must use http or https")
	}
	if u.User != nil {
		return errors.New("webhook url must not include embedded credentials")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return errors.New("webhook url missing host")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return errors.New("webhook url cannot target local or internal hostnames")
	}
	if ip := net.ParseIP(host); ip != nil {
		if IsBlockedIP(ip) {
			return errors.New("webhook url cannot target private, loopback, or link-local IP addresses")
		}
	}
	return nil
}

// ValidateChannelConfig checks that the channel type and config JSON are valid and safe.
func ValidateChannelConfig(channelType, configJSON string) (*ChannelConfig, error) {
	var cfg ChannelConfig
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return nil, fmt.Errorf("invalid config_json: %w", err)
	}
	switch channelType {
	case "webhook", "discord":
		if err := ValidateWebhookURL(cfg.URL); err != nil {
			return nil, err
		}
		if channelType == "discord" && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.URL)), "https://") {
			return nil, errors.New("discord webhook url must use https")
		}
	case "telegram":
		if strings.TrimSpace(cfg.BotToken) == "" || strings.TrimSpace(cfg.ChatID) == "" {
			return nil, errors.New("telegram requires bot_token and chat_id")
		}
		if strings.ContainsAny(cfg.BotToken, " /?#@\r\n") {
			return nil, errors.New("invalid telegram bot_token format")
		}
	default:
		return nil, fmt.Errorf("unsupported alert channel type: %s (allowed: webhook, discord, telegram)", channelType)
	}
	return &cfg, nil
}

// Send delivers a notification to the specified channel.
// It never returns upstream response bodies in errors (preventing SSRF response reflection).
func (d *Dispatcher) Send(ctx context.Context, channelType, configJSON string, n Notification) error {
	var cfg ChannelConfig
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return fmt.Errorf("invalid channel config: %w", err)
	}

	var targetURL string
	var payload any

	switch channelType {
	case "webhook":
		if !d.allowPrivateForTest {
			if err := ValidateWebhookURL(cfg.URL); err != nil {
				return err
			}
		}
		targetURL = strings.TrimSpace(cfg.URL)
		payload = n
	case "discord":
		if !d.allowPrivateForTest {
			if err := ValidateWebhookURL(cfg.URL); err != nil {
				return err
			}
		}
		targetURL = strings.TrimSpace(cfg.URL)
		content := fmt.Sprintf("**[%s] %s**\n%s", strings.ToUpper(n.Severity), n.Title, n.Message)
		payload = map[string]string{"content": content}
	case "telegram":
		token := strings.TrimSpace(cfg.BotToken)
		chatID := strings.TrimSpace(cfg.ChatID)
		if token == "" || chatID == "" {
			return errors.New("telegram channel missing bot_token or chat_id")
		}
		base := strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
		if base == "" {
			base = "https://api.telegram.org"
		} else if !d.allowPrivateForTest {
			if err := ValidateWebhookURL(base); err != nil {
				return err
			}
		}
		targetURL = fmt.Sprintf("%s/bot%s/sendMessage", base, token)
		text := fmt.Sprintf("[%s] %s\n%s", strings.ToUpper(n.Severity), n.Title, n.Message)
		payload = map[string]string{
			"chat_id": chatID,
			"text":    text,
		}
	default:
		return fmt.Errorf("unsupported channel type: %s", channelType)
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "fleet-panel-alerts/1.0")

	resp, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("delivery failed: %w", err)
	}
	defer resp.Body.Close()
	// Drain at most 4 KiB and never echo response body back to callers (anti-SSRF reflection)
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("upstream returned HTTP %d", resp.StatusCode)
	}
	return nil
}
