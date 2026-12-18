package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseComposePSJSONArrayAndNDJSON(t *testing.T) {
	ndjson := `{"Name":"myapp-web-1","Service":"web","State":"running","Status":"Up 2 hours","Health":"healthy","Publishers":[{"PublishedPort":8080,"TargetPort":80,"Protocol":"tcp"}]}
{"Name":"myapp-db-1","Service":"db","State":"exited","Status":"Exited (0) 5 minutes ago"}`

	got := parseComposePSJSON([]byte(ndjson))
	if len(got) != 2 {
		t.Fatalf("expected 2 services from NDJSON, got %d", len(got))
	}
	if got[0].Service != "web" || got[0].Publishers != "8080->80/tcp" || got[0].Health != "healthy" {
		t.Fatalf("unexpected service[0]: %+v", got[0])
	}
	if got[1].Service != "db" || got[1].State != "exited" {
		t.Fatalf("unexpected service[1]: %+v", got[1])
	}

	arr := `[{"Name":"s-1","Service":"api","State":"running","Status":"Up 1m"}]`
	gotArr := parseComposePSJSON([]byte(arr))
	if len(gotArr) != 1 || gotArr[0].Service != "api" {
		t.Fatalf("unexpected array parse result: %+v", gotArr)
	}
}

func TestBuildComposeDownArgsPreservesVolumesByDefault(t *testing.T) {
	if got := buildComposeDownArgs(false); !reflect.DeepEqual(got, []string{"down", "--remove-orphans"}) {
		t.Fatalf("expected volumes preserved by default, got %v", got)
	}
	if got := buildComposeDownArgs(true); !reflect.DeepEqual(got, []string{"down", "--remove-orphans", "-v"}) {
		t.Fatalf("expected -v when removeVolumes=true, got %v", got)
	}
}

func TestComposeLifecycleHandlersRejectInvalidNames(t *testing.T) {
	for _, bad := range []string{"", "../escape", "a;rm -rf /", "has space"} {
		rec1 := httptest.NewRecorder()
		handleComposeStatus(rec1, httptest.NewRequest(http.MethodGet, "/rpc/compose/status?name="+url.QueryEscape(bad), nil))
		if rec1.Code != http.StatusBadRequest {
			t.Errorf("status: expected 400 for %q, got %d", bad, rec1.Code)
		}

		rec2 := httptest.NewRecorder()
		handleComposeLogs(rec2, httptest.NewRequest(http.MethodGet, "/rpc/compose/logs?name="+url.QueryEscape(bad), nil))
		if rec2.Code != http.StatusBadRequest {
			t.Errorf("logs: expected 400 for %q, got %d", bad, rec2.Code)
		}

		rec3 := httptest.NewRecorder()
		handleComposeDown(rec3, httptest.NewRequest(http.MethodPost, "/rpc/compose/down", bytes.NewBufferString(`{"name":"`+bad+`"}`)))
		if rec3.Code != http.StatusBadRequest {
			t.Errorf("down: expected 400 for %q, got %d", bad, rec3.Code)
		}
	}
}

func TestWriteComposeStackFilesEnvPermissions0600(t *testing.T) {
	base := t.TempDir()
	// Pre-create a legacy 0644 .env file to verify os.Chmod tightens existing file permissions to 0600
	preDir := filepath.Join(base, "my-app")
	if err := os.MkdirAll(preDir, 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(preDir, ".env"), []byte("OLD=1\n"), 0644); err != nil {
		t.Fatalf("seed 0644 .env: %v", err)
	}
	composePath, err := writeComposeStackFiles(base, "my-app", "services: {}\n", "SECRET=123\n", false)
	if err != nil {
		t.Fatalf("writeComposeStackFiles: %v", err)
	}
	if filepath.Base(composePath) != "docker-compose.yml" {
		t.Fatalf("unexpected composePath: %s", composePath)
	}
	envPath := filepath.Join(base, "my-app", ".env")
	info, err := os.Stat(envPath)
	if err != nil {
		t.Fatalf("stat .env: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("expected .env mode 0600, got %04o", perm)
	}
	// clearEnv=true removes .env
	if _, err := writeComposeStackFiles(base, "my-app", "services: {}\n", "", true); err != nil {
		t.Fatalf("clearEnv writeComposeStackFiles: %v", err)
	}
	if _, err := os.Stat(envPath); !os.IsNotExist(err) {
		t.Fatalf("expected .env to be removed when clearEnv=true, got err=%v", err)
	}
}
