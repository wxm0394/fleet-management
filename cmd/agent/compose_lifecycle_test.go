package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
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
