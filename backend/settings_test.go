package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestDefaultAlertThresholds 默认值必须是一套「开箱可用且低噪声」的配置。
func TestDefaultAlertThresholds(t *testing.T) {
	cfg := defaultAlertThresholds()
	if !cfg.Enabled {
		t.Fatal("观测告警默认应开启基础规则")
	}
	if cfg.CheckInterval != "1m0s" && cfg.CheckInterval != "60s" {
		t.Fatalf("CheckInterval = %q, want 60s", cfg.CheckInterval)
	}
	if cfg.UpstreamConfirmSamples != 2 || cfg.HealthCheckMinCount != 3 {
		t.Fatalf("采样阈值异常: %#v", cfg)
	}
	if cfg.LogSizeWarnMB != 64 {
		t.Fatalf("LogSizeWarnMB = %d, want 64", cfg.LogSizeWarnMB)
	}
	// 高级规则默认关闭，避免升级后噪声。
	if cfg.ErrorRateEnabled || cfg.LatencyEnabled || cfg.QuietHoursEnabled {
		t.Fatalf("高级规则应默认关闭: %#v", cfg)
	}
}

// TestNormalizeAlertThresholdsFillsDefaults 旧配置（全零值）应被补成默认值。
func TestNormalizeAlertThresholdsFillsDefaults(t *testing.T) {
	got := normalizeAlertThresholds(AlertThresholds{})
	def := defaultAlertThresholds()
	if got.CheckInterval != def.CheckInterval ||
		got.UpstreamConfirmSamples != def.UpstreamConfirmSamples ||
		got.HealthCheckMinCount != def.HealthCheckMinCount ||
		got.LogSizeWarnMB != def.LogSizeWarnMB ||
		got.ErrorRateMinRequests != def.ErrorRateMinRequests ||
		got.LatencyThresholdMS != def.LatencyThresholdMS ||
		got.QuietHoursStart != def.QuietHoursStart ||
		got.QuietHoursEnd != def.QuietHoursEnd {
		t.Fatalf("normalize 未补齐默认值: %#v", got)
	}
}

// TestNormalizeAlertThresholdsClamps normalize 对越界值做钳制而非报错，
// 保证历史/异常配置仍可加载。
func TestNormalizeAlertThresholdsClamps(t *testing.T) {
	got := normalizeAlertThresholds(AlertThresholds{
		CheckInterval:          "1s",    // 低于下限
		UpstreamConfirmSamples: 999,     // 高于上限
		HealthCheckMinCount:    -5,      // 负数
		LogSizeWarnMB:          99999,   // 高于上限
		ErrorRateThreshold:     5,       // >1
		ErrorRateMinRequests:   0,       // 零值
		LatencyThresholdMS:     1,       // 低于下限
		QuietHoursStart:        "25:99", // 非法时间
		QuietHoursEnd:          "",      // 空
	})
	if got.CheckInterval != minAlertCheckInterval.String() {
		t.Fatalf("CheckInterval = %q, want %s", got.CheckInterval, minAlertCheckInterval)
	}
	if got.UpstreamConfirmSamples != maxUpstreamConfirmSamples {
		t.Fatalf("UpstreamConfirmSamples = %d", got.UpstreamConfirmSamples)
	}
	if got.HealthCheckMinCount != minConfirmSamples {
		t.Fatalf("HealthCheckMinCount = %d, want %d", got.HealthCheckMinCount, minConfirmSamples)
	}
	if got.LogSizeWarnMB != maxLogSizeWarnMB {
		t.Fatalf("LogSizeWarnMB = %d", got.LogSizeWarnMB)
	}
	if got.ErrorRateThreshold != 1 {
		t.Fatalf("ErrorRateThreshold = %v, want 1", got.ErrorRateThreshold)
	}
	if got.ErrorRateMinRequests != defaultErrorRateMinRequests {
		t.Fatalf("ErrorRateMinRequests = %d", got.ErrorRateMinRequests)
	}
	if got.LatencyThresholdMS != minLatencyThresholdMS {
		t.Fatalf("LatencyThresholdMS = %d", got.LatencyThresholdMS)
	}
	if got.QuietHoursStart != defaultQuietHoursStart || got.QuietHoursEnd != defaultQuietHoursEnd {
		t.Fatalf("非法时间应回退默认: %q / %q", got.QuietHoursStart, got.QuietHoursEnd)
	}
}

// TestValidateAlertThresholdsRejectsInvalid validate 严格拒绝非法输入。
func TestValidateAlertThresholdsRejectsInvalid(t *testing.T) {
	base := defaultAlertThresholds()

	cases := []struct {
		name   string
		mutate func(*AlertThresholds)
		want   string
	}{
		{"空周期", func(c *AlertThresholds) { c.CheckInterval = "" }, "不能为空"},
		{"非法周期", func(c *AlertThresholds) { c.CheckInterval = "abc" }, "有效时长"},
		{"周期过短", func(c *AlertThresholds) { c.CheckInterval = "1s" }, "之间"},
		{"周期过长", func(c *AlertThresholds) { c.CheckInterval = "1h" }, "之间"},
		{"采样为0", func(c *AlertThresholds) { c.UpstreamConfirmSamples = 0 }, "之间"},
		{"采样过大", func(c *AlertThresholds) { c.UpstreamConfirmSamples = 100 }, "之间"},
		{"健康次数过大", func(c *AlertThresholds) { c.HealthCheckMinCount = 100 }, "之间"},
		{"日志阈值为0", func(c *AlertThresholds) { c.LogSizeWarnMB = 0 }, "之间"},
		{"日志阈值过大", func(c *AlertThresholds) { c.LogSizeWarnMB = 99999 }, "之间"},
		{
			"错误率开启但阈值越界",
			func(c *AlertThresholds) { c.ErrorRateEnabled = true; c.ErrorRateThreshold = 1.5 },
			"0 到 1",
		},
		{
			"延迟开启但阈值过小",
			func(c *AlertThresholds) { c.LatencyEnabled = true; c.LatencyThresholdMS = 1 },
			"毫秒之间",
		},
		{
			"免打扰开启但时间非法",
			func(c *AlertThresholds) { c.QuietHoursEnabled = true; c.QuietHoursStart = "24:00" },
			"HH:MM",
		},
	}
	for _, item := range cases {
		cfg := base
		item.mutate(&cfg)
		err := validateAlertThresholds(cfg)
		if err == nil || !strings.Contains(err.Error(), item.want) {
			t.Fatalf("%s: err = %v, want 包含 %q", item.name, err, item.want)
		}
	}

	// 合法配置必须通过。
	if err := validateAlertThresholds(base); err != nil {
		t.Fatalf("默认配置应通过校验，得到 %v", err)
	}
}

// TestFillAlertThresholdsZeroValuesKeepsInvalid fill 只补零值，不改写非法值，
// 否则越界输入会被悄悄修正而用户毫无感知。
func TestFillAlertThresholdsZeroValuesKeepsInvalid(t *testing.T) {
	got := fillAlertThresholdsZeroValues(AlertThresholds{
		LogSizeWarnMB:       99999, // 非法，必须原样保留
		CheckInterval:       "abc", // 非法，必须原样保留
		HealthCheckMinCount: 0,     // 零值，应补默认
	})
	if got.LogSizeWarnMB != 99999 {
		t.Fatalf("非法值被改写: %d", got.LogSizeWarnMB)
	}
	if got.CheckInterval != "abc" {
		t.Fatalf("非法周期被改写: %q", got.CheckInterval)
	}
	if got.HealthCheckMinCount != defaultHealthCheckMinCount {
		t.Fatalf("零值未补默认: %d", got.HealthCheckMinCount)
	}
	// 补完之后校验必须能拦住。
	if err := validateAlertThresholds(got); err == nil {
		t.Fatal("非法配置应在校验阶段被拒绝")
	}
}

// TestWithinQuietHours 免打扰时段判定，含跨零点。
func TestWithinQuietHours(t *testing.T) {
	build := func(start, end string) AlertThresholds {
		return AlertThresholds{QuietHoursEnabled: true, QuietHoursStart: start, QuietHoursEnd: end}
	}
	at := func(hour, minute int) time.Time {
		return time.Date(2026, 12, 5, hour, minute, 0, 0, time.Local)
	}

	// 同一天区间 23:00-08:00（跨零点）
	night := build("23:00", "08:00")
	cases := []struct {
		label string
		now   time.Time
		want  bool
	}{
		{"22:59 不在区间", at(22, 59), false},
		{"23:00 进入", at(23, 0), true},
		{"凌晨 3 点在内", at(3, 0), true},
		{"07:59 仍在内", at(7, 59), true},
		{"08:00 已退出", at(8, 0), false},
		{"中午在外", at(12, 0), false},
	}
	for _, c := range cases {
		if got := withinQuietHours(night, c.now); got != c.want {
			t.Fatalf("%s: withinQuietHours = %v, want %v", c.label, got, c.want)
		}
	}

	// 未启用时永远为 false。
	if withinQuietHours(AlertThresholds{QuietHoursStart: "00:00", QuietHoursEnd: "23:59"}, at(12, 0)) {
		t.Fatal("未启用免打扰时不应生效")
	}
	// 起止相同视为无区间。
	if withinQuietHours(build("12:00", "12:00"), at(12, 0)) {
		t.Fatal("起止相同不应生效")
	}
}

// TestSettingsHandlerValidatesThresholds PUT 非法阈值必须返回 400。
func TestSettingsHandlerValidatesThresholds(t *testing.T) {
	tmp := t.TempDir()
	withTempPaths(t, tmp)

	body := `{"acme_contact_email":"a@b.c","observability_alerts":{"check_interval":"abc"}}`
	req := httptest.NewRequest(http.MethodPut, "/caddy/settings", strings.NewReader(body))
	rec := httptest.NewRecorder()
	settingsHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "巡检周期") {
		t.Fatalf("错误提示应说明字段，body = %s", rec.Body.String())
	}
}

// TestSettingsHandlerRoundTripThresholds 合法阈值保存后可原样读回
// （未填项补默认值）。
func TestSettingsHandlerRoundTripThresholds(t *testing.T) {
	tmp := t.TempDir()
	withTempPaths(t, tmp)

	body := `{"acme_contact_email":"a@b.c","observability_alerts":{
		"enabled":true,"check_interval":"2m",
		"upstream_confirm_samples":4,"health_check_min_count":5,"log_size_warn_mb":128,
		"error_rate_enabled":true,"error_rate_threshold":0.2,"error_rate_min_requests":50,
		"latency_enabled":true,"latency_threshold_ms":3000,
		"quiet_hours_enabled":true,"quiet_hours_start":"22:00","quiet_hours_end":"07:00"}}`
	req := httptest.NewRequest(http.MethodPut, "/caddy/settings", strings.NewReader(body))
	rec := httptest.NewRecorder()
	settingsHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT status = %d, body = %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/caddy/settings", nil)
	rec = httptest.NewRecorder()
	settingsHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d", rec.Code)
	}
	var got SystemSettings
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal = %v", err)
	}
	alerts := got.ObservabilityAlerts
	if alerts.CheckInterval != "2m" ||
		alerts.UpstreamConfirmSamples != 4 ||
		alerts.HealthCheckMinCount != 5 ||
		alerts.LogSizeWarnMB != 128 ||
		!alerts.ErrorRateEnabled ||
		alerts.ErrorRateThreshold != 0.2 ||
		alerts.ErrorRateMinRequests != 50 ||
		!alerts.LatencyEnabled ||
		alerts.LatencyThresholdMS != 3000 ||
		!alerts.QuietHoursEnabled ||
		alerts.QuietHoursStart != "22:00" ||
		alerts.QuietHoursEnd != "07:00" {
		t.Fatalf("阈值未按提交值保存: %#v", alerts)
	}

	// 保存后应立即影响运行期阈值（缓存刷新）。
	if logSizeWarnBytes() != 128<<20 {
		t.Fatalf("日志阈值未生效: %d", logSizeWarnBytes())
	}
}

// TestLoadSystemSettingsFillsLegacyConfig 旧 settings.json 只有 acme 邮箱，
// 加载后必须补齐阈值默认值。
func TestLoadSystemSettingsFillsLegacyConfig(t *testing.T) {
	tmp := t.TempDir()
	withTempPaths(t, tmp)

	legacy := `{"acme_contact_email":"legacy@example.com"}`
	if err := saveJSONFile(settingsPath, json.RawMessage(legacy)); err != nil {
		t.Fatalf("write legacy settings = %v", err)
	}

	cfg, err := loadSystemSettings()
	if err != nil {
		t.Fatalf("loadSystemSettings = %v", err)
	}
	if cfg.ACMEContactEmail != "legacy@example.com" {
		t.Fatalf("原有字段被破坏: %q", cfg.ACMEContactEmail)
	}
	def := defaultAlertThresholds()
	if cfg.ObservabilityAlerts.LogSizeWarnMB != def.LogSizeWarnMB ||
		cfg.ObservabilityAlerts.HealthCheckMinCount != def.HealthCheckMinCount {
		t.Fatalf("旧配置未补齐阈值默认值: %#v", cfg.ObservabilityAlerts)
	}
}
