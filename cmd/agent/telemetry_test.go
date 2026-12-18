package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestParseCgroupV2Limits(t *testing.T) {
	if got := parseCgroupV2CPUMax("250000 100000\n"); got != 2.5 {
		t.Fatalf("expected 2.5 cores, got %v", got)
	}
	if got := parseCgroupV2CPUMax("max 100000\n"); got != 0 {
		t.Fatalf("expected 0 for max, got %v", got)
	}
	used, limit := parseCgroupV2Memory("536870912\n", "2147483648\n")
	if used != 512 || limit != 2048 {
		t.Fatalf("expected 512/2048 MB, got %d/%d", used, limit)
	}
	used2, limit2 := parseCgroupV2Memory("536870912", "max")
	if used2 != 0 || limit2 != 0 {
		t.Fatalf("expected 0/0 for max memory, got %d/%d", used2, limit2)
	}
}

func TestParseDockerPsAndStats(t *testing.T) {
	psOut := `{"ID":"abc123","Names":"caddy","Image":"caddy:2-alpine","State":"running","Status":"Up 3 days"}
{"ID":"def456","Names":"redis","Image":"redis:7","State":"exited","Status":"Exited (0) 2 hours ago"}`
	statsOut := `{"ID":"abc123","Name":"caddy","CPUPerc":"1.25%","MemUsage":"42.5MiB / 2GiB","NetIO":"12MB / 8MB"}`

	got := parseDockerPsAndStats(psOut, statsOut)
	if len(got) != 2 {
		t.Fatalf("expected 2 containers, got %d", len(got))
	}
	if got[0].Name != "caddy" || got[0].CPUPercent != 1.25 || got[0].MemUsage != "42.5MiB / 2GiB" {
		t.Fatalf("unexpected container[0]: %+v", got[0])
	}
	if got[1].Name != "redis" || got[1].State != "exited" {
		t.Fatalf("unexpected container[1]: %+v", got[1])
	}
}

func TestParseSystemdUnitsPrioritizesFailedAndKey(t *testing.T) {
	raw := `[
		{"unit":"cron.service","load":"loaded","active":"active","sub":"running","description":"Regular background program processing daemon"},
		{"unit":"pveproxy.service","load":"loaded","active":"active","sub":"running","description":"PVE API Proxy Server"},
		{"unit":"broken.service","load":"loaded","active":"failed","sub":"failed","description":"Broken App"}
	]`
	got := parseSystemdUnitsJSON([]byte(raw))
	if len(got) != 3 {
		t.Fatalf("expected 3 units, got %d", len(got))
	}
	if got[0].Name != "broken.service" || got[0].ActiveState != "failed" {
		t.Fatalf("expected failed unit first, got %+v", got[0])
	}
	if got[1].Name != "pveproxy.service" {
		t.Fatalf("expected key infra unit second, got %+v", got[1])
	}
}

func TestParseSmartctlJSONNVMeAndSATA(t *testing.T) {
	nvmeJSON := `{
		"device": {"name": "/dev/nvme0", "protocol": "NVMe"},
		"model_name": "Samsung SSD 980 PRO 1TB",
		"serial_number": "S5GX0001",
		"smart_status": {"passed": true},
		"nvme_smart_health_information_log": {
			"temperature": 41,
			"percentage_used": 7,
			"power_on_hours": 12345
		}
	}`
	d, ok := parseSmartctlJSON("/dev/nvme0", []byte(nvmeJSON))
	if !ok {
		t.Fatal("expected NVMe SMART JSON to parse")
	}
	if !d.Healthy || d.HealthStatus != "PASSED" || d.TempC != 41 || d.WearPercent != 7 || d.PowerOnHours != 12345 {
		t.Fatalf("unexpected NVMe disk: %+v", d)
	}

	sataJSON := `{
		"device": {"name": "/dev/sda", "protocol": "ATA"},
		"model_name": "Crucial MX500",
		"smart_status": {"passed": false},
		"temperature": {"current": 36},
		"power_on_time": {"hours": 9000},
		"ata_smart_attributes": {
			"table": [{"name": "Media_Wearout_Indicator", "value": 88}]
		}
	}`
	d2, ok := parseSmartctlJSON("/dev/sda", []byte(sataJSON))
	if !ok {
		t.Fatal("expected SATA SMART JSON to parse")
	}
	if d2.Healthy || d2.HealthStatus != "FAILED" || d2.WearPercent != 12 || d2.TempC != 36 {
		t.Fatalf("unexpected SATA disk: %+v", d2)
	}
}

func TestParseZpoolListAndStatus(t *testing.T) {
	listOut := "rpool\t1000000000000\t250000000000\t750000000000\t25%\t8%\tONLINE\n"
	statusOut := `  pool: rpool
 state: ONLINE
  scan: scrub repaired 0B in 00:12:34 with 0 errors on Sun Dec 13 00:36:35 2026
`
	pools := parseZpoolListOutput(listOut, statusOut)
	if len(pools) != 1 {
		t.Fatalf("expected 1 pool, got %d", len(pools))
	}
	p := pools[0]
	if p.Name != "rpool" || p.CapacityPct != 25 || p.Health != "ONLINE" || p.Fragmentation != "8%" {
		t.Fatalf("unexpected pool: %+v", p)
	}
	if p.ScanStatus == "" {
		t.Fatal("expected scrub scan status to be parsed")
	}
}

func TestHandleServiceLogsRejectsInvalidUnit(t *testing.T) {
	badUnits := []string{"", "--all", ";rm -rf /", "../etc/passwd", "caddy.service;id"}
	for _, u := range badUnits {
		req := httptest.NewRequest(http.MethodGet, "/rpc/service-logs?unit="+url.QueryEscape(u), nil)
		rec := httptest.NewRecorder()
		handleServiceLogs(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("expected 400 for unit %q, got %d", u, rec.Code)
		}
	}
}
