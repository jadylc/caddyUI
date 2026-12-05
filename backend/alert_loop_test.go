package main

import (
	"strings"
	"testing"
	"time"
)

// TestEvaluateAlertSignalsUpstream 上游不健康应产出信号。
func TestEvaluateAlertSignalsUpstream(t *testing.T) {
	overview := observabilityOverview{
		Available: true,
		Reload:    observabilityReload{Successful: true},
		Upstreams: []observabilityUpstream{
			{Address: "10.0.0.1:8080", Status: "unhealthy"},
			{Address: "10.0.0.2:8080", Status: "healthy"},
		},
	}
	signals := evaluateAlertSignals(overview, defaultAlertThresholds())
	if len(signals) != 1 {
		t.Fatalf("应只对不健康上游产出信号，实际 %#v", signals)
	}
	if signals[0].Rule != alertRuleUpstream || signals[0].Target != "10.0.0.1:8080" {
		t.Fatalf("信号内容异常: %#v", signals[0])
	}
	if signals[0].Event != notificationEventUpstreamUnhealthy {
		t.Fatalf("事件类型 = %q", signals[0].Event)
	}
}

// TestEvaluateAlertSignalsHealthMisconfig 健康检查告警应转成信号。
func TestEvaluateAlertSignalsHealthMisconfig(t *testing.T) {
	overview := observabilityOverview{
		Reload: observabilityReload{Successful: true},
		HealthAlerts: []observabilityHealthAlert{
			{Target: "10.0.0.9:9292", Count: 12, Hint: "路径可能配错"},
		},
	}
	signals := evaluateAlertSignals(overview, defaultAlertThresholds())
	if len(signals) != 1 || signals[0].Rule != alertRuleHealthMisconfig {
		t.Fatalf("信号异常: %#v", signals)
	}
	if !strings.Contains(signals[0].Message, "12") {
		t.Fatalf("消息应包含失败次数，实际 %q", signals[0].Message)
	}
}

// TestEvaluateAlertSignalsReloadFailed 重载失败应产出 critical 信号。
func TestEvaluateAlertSignalsReloadFailed(t *testing.T) {
	overview := observabilityOverview{
		Reload: observabilityReload{Successful: false, LastSuccessAt: "2026-12-05 10:00"},
	}
	signals := evaluateAlertSignals(overview, defaultAlertThresholds())
	if len(signals) != 1 || signals[0].Rule != alertRuleReload {
		t.Fatalf("信号异常: %#v", signals)
	}
	if notificationEventSeverity(signals[0].Event) != notificationSeverityCritical {
		t.Fatal("重载失败应为 critical，可穿透免打扰")
	}
}

// TestEvaluateAlertSignalsLogSize 日志超阈值应产出信号，未超则不产出。
func TestEvaluateAlertSignalsLogSize(t *testing.T) {
	old := logFileSizeWarnBytesOverride
	defer func() { logFileSizeWarnBytesOverride = old }()
	logFileSizeWarnBytesOverride = 1024

	below := observabilityOverview{
		Reload:           observabilityReload{Successful: true},
		LogFileSizeBytes: 512,
	}
	if len(evaluateAlertSignals(below, defaultAlertThresholds())) != 0 {
		t.Fatal("未超阈值不应告警")
	}

	above := observabilityOverview{
		Reload:           observabilityReload{Successful: true},
		LogFileSizeBytes: 4096,
	}
	signals := evaluateAlertSignals(above, defaultAlertThresholds())
	if len(signals) != 1 || signals[0].Rule != alertRuleLogSize {
		t.Fatalf("信号异常: %#v", signals)
	}
}

// TestEvaluateAlertSignalsErrorRate 5xx 比例规则：默认关，开启后按阈值与小样本判断。
func TestEvaluateAlertSignalsErrorRate(t *testing.T) {
	overview := observabilityOverview{
		Reload: observabilityReload{Successful: true},
		Traffic: observabilityTraffic{
			StatusClasses: map[string]int64{"2xx": 80, "5xx": 20},
		},
	}

	off := defaultAlertThresholds()
	off.ErrorRateEnabled = false
	if len(evaluateAlertSignals(overview, off)) != 0 {
		t.Fatal("规则关闭时不应告警")
	}

	on := defaultAlertThresholds()
	on.ErrorRateEnabled = true
	on.ErrorRateThreshold = 0.1
	on.ErrorRateMinRequests = 10
	signals := evaluateAlertSignals(overview, on)
	if len(signals) != 1 || signals[0].Rule != alertRuleErrorRate {
		t.Fatalf("20%% 超过 10%% 阈值应告警，实际 %#v", signals)
	}

	// 样本不足时不告警。
	few := observabilityOverview{
		Reload:  observabilityReload{Successful: true},
		Traffic: observabilityTraffic{StatusClasses: map[string]int64{"2xx": 1, "5xx": 1}},
	}
	if len(evaluateAlertSignals(few, on)) != 0 {
		t.Fatal("样本不足时不应告警")
	}
}

// TestEvaluateAlertSignalsLatency P95 延迟规则。
func TestEvaluateAlertSignalsLatency(t *testing.T) {
	overview := observabilityOverview{
		Reload:  observabilityReload{Successful: true},
		Traffic: observabilityTraffic{P95MS: 2500},
	}
	cfg := defaultAlertThresholds()
	cfg.LatencyEnabled = true
	cfg.LatencyThresholdMS = 2000
	signals := evaluateAlertSignals(overview, cfg)
	if len(signals) != 1 || signals[0].Rule != alertRuleLatency {
		t.Fatalf("信号异常: %#v", signals)
	}
}

// TestApplyAlertTransitionsEdgeTrigger 边沿触发：进入推一次，持续不重复，恢复推一次。
func TestApplyAlertTransitionsEdgeTrigger(t *testing.T) {
	resetAlertStates()
	defer resetAlertStates()

	broken := observabilityOverview{
		Reload:    observabilityReload{Successful: true},
		Upstreams: []observabilityUpstream{{Address: "10.0.0.1:8080", Status: "unhealthy"}},
	}
	fixed := observabilityOverview{Reload: observabilityReload{Successful: true}}
	cfg := defaultAlertThresholds()
	now := time.Now()

	// 第 1 轮：confirm=1 < 2，不触发。
	s := evaluateAlertSignals(broken, cfg)
	if got := applyAlertTransitions(s, 2, now); len(got) != 0 {
		t.Fatalf("首轮未达确认次数不应推送，实际 %#v", got)
	}

	// 第 2 轮：confirm=2，触发。
	s = evaluateAlertSignals(broken, cfg)
	got := applyAlertTransitions(s, 2, now.Add(60*time.Second))
	if len(got) != 1 || !got[0].Entering {
		t.Fatalf("达到确认次数应推送进入告警，实际 %#v", got)
	}

	// 第 3 轮：持续异常且未到重提醒间隔，不重复推送。
	s = evaluateAlertSignals(broken, cfg)
	if got := applyAlertTransitions(s, 2, now.Add(2*time.Minute)); len(got) != 0 {
		t.Fatalf("持续异常不应重复推送，实际 %#v", got)
	}

	// 第 4 轮：超过重提醒间隔，重推一次。
	s = evaluateAlertSignals(broken, cfg)
	if got := applyAlertTransitions(s, 2, now.Add(alertRemindInterval+time.Minute)); len(got) != 1 {
		t.Fatalf("超过重提醒间隔应重推，实际 %#v", got)
	}

	// 第 5 轮：恢复正常，推送恢复。
	s = evaluateAlertSignals(fixed, cfg)
	got = applyAlertTransitions(s, 2, now.Add(alertRemindInterval+2*time.Minute))
	if len(got) != 1 || got[0].Entering {
		t.Fatalf("恢复应推送恢复通知，实际 %#v", got)
	}
	if got[0].Signal.Event != notificationEventUpstreamRecovered {
		t.Fatalf("恢复事件 = %q", got[0].Signal.Event)
	}

	// 第 6 轮：已恢复，不再推送。
	s = evaluateAlertSignals(fixed, cfg)
	if got := applyAlertTransitions(s, 2, now.Add(alertRemindInterval+3*time.Minute)); len(got) != 0 {
		t.Fatalf("恢复后不应再推送，实际 %#v", got)
	}
}

// TestApplyAlertTransitionsImmediateRules 非上游类规则立即触发（无需连续确认）。
func TestApplyAlertTransitionsImmediateRules(t *testing.T) {
	resetAlertStates()
	defer resetAlertStates()

	broken := observabilityOverview{Reload: observabilityReload{Successful: false}}
	s := evaluateAlertSignals(broken, defaultAlertThresholds())
	got := applyAlertTransitions(s, 2, time.Now())
	if len(got) != 1 || !got[0].Entering || got[0].Signal.Rule != alertRuleReload {
		t.Fatalf("重载失败应立即触发，实际 %#v", got)
	}
}

// TestAlertStatePersistence 告警状态应可持久化并在重启后恢复。
func TestAlertStatePersistence(t *testing.T) {
	tmp := t.TempDir()
	withTempPaths(t, tmp)
	resetAlertStates()
	defer resetAlertStates()

	broken := observabilityOverview{
		Reload:    observabilityReload{Successful: true},
		Upstreams: []observabilityUpstream{{Address: "10.0.0.1:8080", Status: "unhealthy"}},
	}
	cfg := defaultAlertThresholds()
	now := time.Now()
	// 上游规则需要连续 2 次采样确认，这里跑两轮让状态进入 alert。
	applyAlertTransitions(evaluateAlertSignals(broken, cfg), 2, now)
	applyAlertTransitions(evaluateAlertSignals(broken, cfg), 2, now.Add(30*time.Second))

	alertStates.save()

	// 模拟重启：清内存后从文件加载。
	resetAlertStates()
	alertStates.load()
	key := alertStateKey(alertRuleUpstream, "10.0.0.1:8080")
	alertStates.mu.Lock()
	st, ok := alertStates.items[key]
	alertStates.mu.Unlock()
	if !ok || st.State != "alert" {
		t.Fatalf("状态未持久化: %#v", alertStates.items)
	}

	// 重启后同一异常不应再次推送（避免重启风暴）。
	s := evaluateAlertSignals(broken, cfg)
	if got := applyAlertTransitions(s, 2, now.Add(time.Minute)); len(got) != 0 {
		t.Fatalf("重启后不应重复推送，实际 %#v", got)
	}
}

// TestChannelAllowsEventByCategory 分类订阅：填 "upstream" 即接收该分类全部事件。
func TestChannelAllowsEventByCategory(t *testing.T) {
	cases := []struct {
		name   string
		events []string
		event  string
		want   bool
	}{
		{"空列表接收全部", nil, notificationEventUpstreamUnhealthy, true},
		{"通配符", []string{"*"}, notificationEventLogSizeExceeded, true},
		{"all", []string{"all"}, notificationEventTest, true},
		{"精确 ID", []string{notificationEventUpstreamUnhealthy}, notificationEventUpstreamUnhealthy, true},
		{"精确 ID 不匹配", []string{notificationEventUpstreamUnhealthy}, notificationEventLogSizeExceeded, false},
		{"分类订阅命中", []string{notificationCategoryUpstream}, notificationEventUpstreamUnhealthy, true},
		{"分类订阅命中恢复事件", []string{notificationCategoryUpstream}, notificationEventUpstreamRecovered, true},
		{"分类订阅不跨类", []string{notificationCategoryUpstream}, notificationEventLogSizeExceeded, false},
		{"多个分类", []string{notificationCategoryUpstream, notificationCategoryRuntime}, notificationEventReloadFailed, true},
	}
	for _, c := range cases {
		ch := notificationChannel{Events: c.events}
		if got := channelAllowsEvent(ch, c.event); got != c.want {
			t.Fatalf("%s: channelAllowsEvent(%v, %s) = %v, want %v",
				c.name, c.events, c.event, got, c.want)
		}
	}
}

// TestNotificationEventSpecsComplete 每个事件都得有分类和级别，
// 否则订阅与免打扰逻辑会退化。
func TestNotificationEventSpecsComplete(t *testing.T) {
	validCategories := map[string]bool{}
	for _, c := range notificationCategories {
		validCategories[c.ID] = true
	}
	validSeverities := map[string]bool{
		notificationSeverityInfo: true, notificationSeverityWarning: true,
		notificationSeverityCritical: true, notificationSeverityRecovery: true,
	}
	seen := map[string]bool{}
	for _, spec := range notificationEventSpecs {
		if spec.ID == "" || spec.Name == "" {
			t.Fatalf("事件缺少 ID 或名称: %#v", spec)
		}
		if seen[spec.ID] {
			t.Fatalf("事件 ID 重复: %s", spec.ID)
		}
		seen[spec.ID] = true
		if !validCategories[spec.Category] {
			t.Fatalf("%s 的分类无效: %q", spec.ID, spec.Category)
		}
		if !validSeverities[spec.Severity] {
			t.Fatalf("%s 的级别无效: %q", spec.ID, spec.Severity)
		}
	}
	// 观测类事件必须存在。
	for _, id := range []string{
		notificationEventUpstreamUnhealthy, notificationEventUpstreamRecovered,
		notificationEventHealthCheckMisconfig, notificationEventReloadFailed,
		notificationEventLogSizeExceeded, notificationEventErrorRateSpike,
		notificationEventLatencySpike,
	} {
		if !seen[id] {
			t.Fatalf("缺少观测事件 %s", id)
		}
	}
}

// TestRecoverySignalForKnownRules 每条规则都能还原出恢复通知。
func TestRecoverySignalForKnownRules(t *testing.T) {
	rules := []string{
		alertRuleUpstream, alertRuleHealthMisconfig, alertRuleReload,
		alertRuleLogSize, alertRuleErrorRate, alertRuleLatency,
	}
	for _, rule := range rules {
		signal, ok := recoverySignalFor(alertStateKey(rule, "target-1"))
		if !ok {
			t.Fatalf("%s 缺少恢复信号", rule)
		}
		if signal.Target != "target-1" {
			t.Fatalf("%s 恢复目标错误: %q", rule, signal.Target)
		}
	}
	if _, ok := recoverySignalFor(alertStateKey("unknown", "x")); ok {
		t.Fatal("未知规则不应产出恢复信号")
	}
	// 没有目标时也不应产出。
	if _, ok := recoverySignalFor(alertStateKey(alertRuleUpstream, "")); ok {
		t.Fatal("空目标不应产出恢复信号")
	}
}
