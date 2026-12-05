package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestOnlyOptionalRulesAreGated 只有「默认关闭的可选规则」需要 gate。
//
// 设计意图：上游/健康检查/重载/日志体积是常开规则，检测一直在跑，
// 不应该因为任何开关而让用户以为它们不生效；只有需要配阈值的
// 错误率与延迟两条可选规则，未启用时勾选没有意义。
func TestOnlyOptionalRulesAreGated(t *testing.T) {
	optional := map[string]string{
		notificationEventErrorRateSpike: notificationGateErrorRate,
		notificationEventLatencySpike:   notificationGateLatency,
	}
	for id, wantGate := range optional {
		spec, ok := notificationEventSpecByID(id)
		if !ok {
			t.Fatalf("缺少事件 %s", id)
		}
		if spec.GatedBy != wantGate {
			t.Fatalf("%s 的 GatedBy = %q, want %q", id, spec.GatedBy, wantGate)
		}
	}

	// 常开规则不应被 gate，否则会误导用户以为需要额外开启。
	alwaysOn := []string{
		notificationEventUpstreamUnhealthy,
		notificationEventUpstreamRecovered,
		notificationEventHealthCheckMisconfig,
		notificationEventReloadFailed,
		notificationEventLogSizeExceeded,
		notificationEventDomainExpiring,
		notificationEventSSLExpiring,
		notificationEventDNSCheckFailed,
		notificationEventMonitorFailed,
		notificationEventTest,
	}
	for _, id := range alwaysOn {
		spec, ok := notificationEventSpecByID(id)
		if !ok {
			t.Fatalf("缺少事件 %s", id)
		}
		if spec.GatedBy != "" {
			t.Fatalf("%s 不应被 gate，实际 GatedBy = %q", id, spec.GatedBy)
		}
	}
}

// TestGateStatesFollowRuleSwitches gate 状态跟随规则开关，而非总开关。
func TestGateStatesFollowRuleSwitches(t *testing.T) {
	tmp := t.TempDir()
	withTempPaths(t, tmp)

	// 默认：可选规则关闭 → gate 关闭。
	cfg := defaultAlertThresholds()
	if err := saveJSONFile(settingsPath, SystemSettings{
		ACMEContactEmail:    "a@b.c",
		ObservabilityAlerts: cfg,
	}); err != nil {
		t.Fatalf("seed = %v", err)
	}
	if _, err := loadSystemSettings(); err != nil {
		t.Fatalf("load = %v", err)
	}
	states := notificationGateStates()
	if states[notificationGateErrorRate]["enabled"] != false {
		t.Fatalf("错误率规则默认关闭，gate 应为 false: %#v", states[notificationGateErrorRate])
	}
	if states[notificationGateLatency]["enabled"] != false {
		t.Fatalf("延迟规则默认关闭，gate 应为 false: %#v", states[notificationGateLatency])
	}
	// 推送总开关默认开启。
	if states["observability_push"]["enabled"] != true {
		t.Fatalf("推送默认应开启: %#v", states["observability_push"])
	}

	// 启用错误率规则 → 对应 gate 打开，延迟仍然关闭。
	cfg.ErrorRateEnabled = true
	if err := saveJSONFile(settingsPath, SystemSettings{
		ACMEContactEmail:    "a@b.c",
		ObservabilityAlerts: cfg,
	}); err != nil {
		t.Fatalf("seed2 = %v", err)
	}
	if _, err := loadSystemSettings(); err != nil {
		t.Fatalf("load2 = %v", err)
	}
	states = notificationGateStates()
	if states[notificationGateErrorRate]["enabled"] != true {
		t.Fatalf("启用后 gate 应为 true: %#v", states[notificationGateErrorRate])
	}
	if states[notificationGateLatency]["enabled"] != false {
		t.Fatalf("延迟规则仍应为 false: %#v", states[notificationGateLatency])
	}
}

// TestPushPauseDoesNotDisableDetection 关闭推送不应让 gate 认为规则失效，
// 只是提示「推送已暂停」——检测仍在跑。
func TestPushPauseDoesNotDisableDetection(t *testing.T) {
	tmp := t.TempDir()
	withTempPaths(t, tmp)

	cfg := defaultAlertThresholds()
	cfg.Enabled = false // 暂停推送，但规则仍在跑
	cfg.ErrorRateEnabled = true
	if err := saveJSONFile(settingsPath, SystemSettings{
		ACMEContactEmail:    "a@b.c",
		ObservabilityAlerts: cfg,
	}); err != nil {
		t.Fatalf("seed = %v", err)
	}
	if _, err := loadSystemSettings(); err != nil {
		t.Fatalf("load = %v", err)
	}

	states := notificationGateStates()
	if states["observability_push"]["enabled"] != false {
		t.Fatalf("推送应标记为暂停: %#v", states["observability_push"])
	}
	// 规则已启用，但推送暂停 → gate 反映「当前收不到」。
	if states[notificationGateErrorRate]["enabled"] != false {
		t.Fatalf("推送暂停时 gate 应为 false: %#v", states[notificationGateErrorRate])
	}
	if hint, _ := states["observability_push"]["hint"].(string); !strings.Contains(hint, "运行观测") {
		t.Fatalf("提示应说明异常仍会被记录: %q", hint)
	}
}

// TestNotificationChannelsAPIExposesGates 渠道接口应返回 events/categories/gates。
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
	for _, key := range []string{notificationGateErrorRate, notificationGateLatency, "observability_push"} {
		if _, ok := payload.Gates[key]; !ok {
			t.Fatalf("缺少 gates.%s: %#v", key, payload.Gates)
		}
	}
	for _, event := range payload.Events {
		if event.Category == "" || event.Severity == "" {
			t.Fatalf("事件 %s 缺少分类或级别", event.ID)
		}
	}
}

// TestAlertThresholdsHandlerRoundTrip 阈值读写接口只影响阈值字段。
func TestAlertThresholdsHandlerRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	withTempPaths(t, tmp)

	// 先写入带邮箱的设置。
	if err := saveJSONFile(settingsPath, SystemSettings{
		ACMEContactEmail:    "keep@example.com",
		ObservabilityAlerts: defaultAlertThresholds(),
	}); err != nil {
		t.Fatalf("seed = %v", err)
	}

	// 通过接口更新阈值。
	body := `{"enabled":true,"check_interval":"2m","upstream_confirm_samples":3,
		"health_check_min_count":4,"log_size_warn_mb":128,
		"error_rate_enabled":true,"error_rate_threshold":0.2,"error_rate_min_requests":50,
		"latency_enabled":true,"latency_threshold_ms":3000,
		"quiet_hours_enabled":false,"quiet_hours_start":"23:00","quiet_hours_end":"08:00"}`
	req := httptest.NewRequest(http.MethodPut, "/caddy/observability/alerts", strings.NewReader(body))
	rec := httptest.NewRecorder()
	alertThresholdsHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// 读取校验。
	req = httptest.NewRequest(http.MethodGet, "/caddy/observability/alerts", nil)
	rec = httptest.NewRecorder()
	alertThresholdsHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d", rec.Code)
	}
	var got AlertThresholds
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal = %v", err)
	}
	if got.LogSizeWarnMB != 128 || !got.ErrorRateEnabled || got.LatencyThresholdMS != 3000 {
		t.Fatalf("阈值未正确保存: %#v", got)
	}

	// 关键：ACME 邮箱不能被阈值接口覆盖。
	settings, err := loadSystemSettings()
	if err != nil {
		t.Fatalf("reload settings = %v", err)
	}
	if settings.ACMEContactEmail != "keep@example.com" {
		t.Fatalf("阈值接口覆盖了其它字段: %q", settings.ACMEContactEmail)
	}
}

// TestAlertThresholdsHandlerRejectsInvalid 非法阈值返回 400。
func TestAlertThresholdsHandlerRejectsInvalid(t *testing.T) {
	tmp := t.TempDir()
	withTempPaths(t, tmp)

	body := `{"check_interval":"abc"}`
	req := httptest.NewRequest(http.MethodPut, "/caddy/observability/alerts", strings.NewReader(body))
	rec := httptest.NewRecorder()
	alertThresholdsHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}
