package alerts

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidateWebhookURLBlocksSSRF(t *testing.T) {
	blocked := []string{
		"",
		"ftp://example.com/hook",
		"file:///etc/passwd",
		"http://127.0.0.1:8080/hook",
		"https://[::1]/hook",
		"http://localhost/hook",
		"https://foo.localhost/hook",
		"https://printer.local/hook",
		"https://metadata.google.internal/computeMetadata/v1/",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/internal",
		"http://172.16.0.5/internal",
		"http://192.168.1.100/internal",
		"http://100.64.0.1/tailscale",
		"http://0.0.0.0/hook",
		"https://user:pass@hooks.example.com/hook",
	}
	for _, u := range blocked {
		if err := ValidateWebhookURL(u); err == nil {
			t.Errorf("expected ValidateWebhookURL(%q) to fail, got nil", u)
		}
	}

	allowed := []string{
		"https://hooks.slack.com/services/T000/B000/XXX",
		"https://discord.com/api/webhooks/12345/abcdef",
		"http://8.8.8.8/webhook",
	}
	for _, u := range allowed {
		if err := ValidateWebhookURL(u); err != nil {
			t.Errorf("expected ValidateWebhookURL(%q) to succeed, got %v", u, err)
		}
	}
}

func TestDispatcherSendAndNoResponseReflection(t *testing.T) {
	var gotWebhook Notification
	var gotDiscord map[string]string
	var gotTelegram map[string]string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/webhook":
			_ = json.NewDecoder(r.Body).Decode(&gotWebhook)
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/discord":
			_ = json.NewDecoder(r.Body).Decode(&gotDiscord)
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(r.URL.Path, "/botTOKEN123/sendMessage"):
			_ = json.NewDecoder(r.Body).Decode(&gotTelegram)
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/secret-error":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("SUPER_SECRET_INTERNAL_RESPONSE_BODY"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	d := NewTestDispatcher(srv.Client())
	n := Notification{
		Title:      "High CPU",
		Message:    "Node edge-1 CPU at 96%",
		Severity:   "critical",
		Metric:     "cpu_percent",
		TargetID:   "node-1",
		TargetName: "edge-1",
		Value:      96,
		Timestamp:  1700000000,
	}

	if err := d.Send(context.Background(), "webhook", `{"url":"`+srv.URL+`/webhook"}`, n); err != nil {
		t.Fatalf("webhook send failed: %v", err)
	}
	if gotWebhook.TargetName != "edge-1" || gotWebhook.Value != 96 {
		t.Fatalf("unexpected webhook payload: %+v", gotWebhook)
	}

	if err := d.Send(context.Background(), "discord", `{"url":"`+srv.URL+`/discord"}`, n); err != nil {
		t.Fatalf("discord send failed: %v", err)
	}
	if !strings.Contains(gotDiscord["content"], "High CPU") {
		t.Fatalf("unexpected discord payload: %+v", gotDiscord)
	}

	if err := d.Send(context.Background(), "telegram", `{"url":"`+srv.URL+`","bot_token":"TOKEN123","chat_id":"99999"}`, n); err != nil {
		t.Fatalf("telegram send failed: %v", err)
	}
	if gotTelegram["chat_id"] != "99999" || !strings.Contains(gotTelegram["text"], "edge-1") {
		t.Fatalf("unexpected telegram payload: %+v", gotTelegram)
	}

	// Verify response body is NEVER reflected in error message (anti-SSRF reflection)
	err := d.Send(context.Background(), "webhook", `{"url":"`+srv.URL+`/secret-error"}`, n)
	if err == nil {
		t.Fatal("expected error for HTTP 500")
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("expected HTTP 500 in error, got %q", err.Error())
	}
	if strings.Contains(err.Error(), "SUPER_SECRET_INTERNAL_RESPONSE_BODY") {
		t.Fatalf("response body leaked into error string: %q", err.Error())
	}
}

func TestProductionDispatcherBlocksLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDispatcher()
	err := d.Send(context.Background(), "webhook", `{"url":"`+srv.URL+`"}`, Notification{Title: "x"})
	if err == nil {
		t.Fatal("expected production dispatcher to block loopback httptest server")
	}
}
