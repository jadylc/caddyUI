package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestObservabilityEventsAreGated 观测类事件必须标记受总开关控制，
// 否则前端无法在开关关闭时置灰。
func TestObservabilityEventsAreGated(t *testing.T) {
	gated := []string{
		notificationEventUpstreamUnhealthy,
		notificationEventUpstreamRecovered,
		notificationEventHealthCheckMisconfig,
		notificationEventReloadFailed,
		notificationEventLogSizeExceeded,
		notificationEventErrorRateSpike,
		notificationEventLatencySpike,
	}
	for _, id := range gated {
		spec, ok := notificationEventSpecByID(id)
		if !ok {
			t.Fatalf("缺少事件 %s", id)
		}
		if spec.GatedBy != notificationGateObservability {
			t.Fatalf("%s 的 GatedBy = %q, want %q", id, spec.GatedBy, notificationGateObservability)
		}
	}

	// 非观测类事件不应被 gate，否则用户会误以为它们也依赖观测开关。
	ungated := []string{
		notificationEventDomainExpiring,
		notificationEventSSLExpiring,
		notificationEventDNSCheckFailed,
		notificationEventMonitorFailed,
		notificationEventTest,
	}
	for _, id := range ungated {
		spec, ok := notificationEventSpecByID(id)
		if !ok {
			t.Fatalf("缺少事件 %s", id)
		}
		if spec.GatedBy != "" {
			t.Fatalf("%s 不应被 gate，实际 GatedBy = %q", id, spec.GatedBy)
		}
	}
}

// TestNotificationGateStatesReflectSetting gate 状态必须随总开关变化。
func TestNotificationGateStatesReflectSetting(t *testing.T) {
	tmp := t.TempDir()
	withTempPaths(t, tmp)

	// 默认开启。
	if err := saveJSONFile(settingsPath, SystemSettings{
		ACMEContactEmail:    "a@b.c",
		ObservabilityAlerts: defaultAlertThresholds(),
	}); err != nil {
		t.Fatalf("seed settings = %v", err)
	}
	if _, err := loadSystemSettings(); err != nil {
		t.Fatalf("load = %v", err)
	}
	states := notificationGateStates()
	obs, ok := states[notificationGateObservability]
	if !ok {
		t.Fatal("缺少 observability gate")
	}
	if obs["enabled"] != true {
		t.Fatalf("默认应 enabled=true，实际 %#v", obs)
	}
	if obs["label"] == "" || obs["hint"] == "" {
		t.Fatalf("gate 应带可读提示: %#v", obs)
	}

	// 关闭总开关。
	cfg := defaultAlertThresholds()
	cfg.Enabled = false
	if err := saveJSONFile(settingsPath, SystemSettings{
		ACMEContactEmail:    "a@b.c",
		ObservabilityAlerts: cfg,
	}); err != nil {
		t.Fatalf("seed disabled settings = %v", err)
	}
	if _, err := loadSystemSettings(); err != nil {
		t.Fatalf("load disabled = %v", err)
	}
	if got := notificationGateStates()[notificationGateObservability]["enabled"]; got != false {
		t.Fatalf("关闭后应 enabled=false，实际 %#v", got)
	}
}

// TestNotificationChannelsAPIExposesGates 渠道接口应同时返回 events/categories/gates。
func TestNotificationChannelsAPIExposesGates(t *testing.T) {
	tmp := t.TempDir()
	withTempPaths(t, tmp)

	req := httptest.NewRequest(http.MethodGet, "/caddy/notifications/channels", nil)
	rec := httptest.NewRecorder()
	notificationChannelsHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}

	var payload struct {
		Events []struct {
			ID       string `json:"id"`
			Category string `json:"category"`
			Severity string `json:"severity"`
			GatedBy  string `json:"gated_by"`
		} `json:"events"`
		Categories []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"categories"`
		Gates map[string]struct {
			Enabled bool   `json:"enabled"`
			Label   string `json:"label"`
			Hint    string `json:"hint"`
		} `json:"gates"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal = %v", err)
	}
	if len(payload.Events) == 0 || len(payload.Categories) == 0 {
		t.Fatal("events/categories 不应为空")
	}
	if _, ok := payload.Gates[notificationGateObservability]; !ok {
		t.Fatalf("缺少 gates.observability: %#v", payload.Gates)
	}
	for _, event := range payload.Events {
		if event.Category == "" || event.Severity == "" {
			t.Fatalf("事件 %s 缺少分类或级别", event.ID)
		}
	}
}
