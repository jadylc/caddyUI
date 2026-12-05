package main

import (
	"testing"
)

// TestAnyChannelSubscribesObservability 无订阅时不应触发采集。
func TestAnyChannelSubscribesObservability(t *testing.T) {
	tmp := t.TempDir()
	withTempPaths(t, tmp)

	// 没有任何渠道 → 不需要巡检。
	if err := saveJSONFile(notificationChannelPath, []notificationChannel{}); err != nil {
		t.Fatalf("seed = %v", err)
	}
	if anyChannelSubscribesObservability() {
		t.Fatal("无渠道时不应判定为需要巡检")
	}

	// 渠道只订阅域名事件 → 仍然不需要巡检。
	domainOnly := []notificationChannel{{
		ID:      1,
		Name:    "domain-only",
		Type:    "webhook",
		URL:     "https://example.com/hook",
		Events:  []string{notificationEventDomainExpiring},
		Enabled: true,
	}}
	if err := saveJSONFile(notificationChannelPath, domainOnly); err != nil {
		t.Fatalf("seed2 = %v", err)
	}
	if anyChannelSubscribesObservability() {
		t.Fatal("只订阅域名事件时不应巡检")
	}

	// 订阅观测事件 → 需要巡检。
	withObs := []notificationChannel{{
		ID:      2,
		Name:    "obs",
		Type:    "webhook",
		URL:     "https://example.com/hook",
		Events:  []string{notificationEventUpstreamUnhealthy},
		Enabled: true,
	}}
	if err := saveJSONFile(notificationChannelPath, withObs); err != nil {
		t.Fatalf("seed3 = %v", err)
	}
	if !anyChannelSubscribesObservability() {
		t.Fatal("订阅观测事件时应巡检")
	}

	// 通过分类订阅同样算数。
	byCategory := []notificationChannel{{
		ID:      3,
		Name:    "by-category",
		Type:    "webhook",
		URL:     "https://example.com/hook",
		Events:  []string{notificationCategoryRuntime},
		Enabled: true,
	}}
	if err := saveJSONFile(notificationChannelPath, byCategory); err != nil {
		t.Fatalf("seed4 = %v", err)
	}
	if !anyChannelSubscribesObservability() {
		t.Fatal("按分类订阅时也应巡检")
	}
}

// TestDisabledChannelDoesNotTriggerPolling 停用的渠道不应导致巡检。
func TestDisabledChannelDoesNotTriggerPolling(t *testing.T) {
	tmp := t.TempDir()
	withTempPaths(t, tmp)

	channels := []notificationChannel{{
		ID:      1,
		Name:    "disabled",
		Type:    "webhook",
		URL:     "https://example.com/hook",
		Events:  []string{notificationEventUpstreamUnhealthy},
		Enabled: false,
	}}
	if err := saveJSONFile(notificationChannelPath, channels); err != nil {
		t.Fatalf("seed = %v", err)
	}
	if anyChannelSubscribesObservability() {
		t.Fatal("停用渠道不应触发巡检")
	}
}

// TestEmptySubscriptionMeansAll 空订阅列表表示接收全部，应触发巡检。
func TestEmptySubscriptionMeansAll(t *testing.T) {
	tmp := t.TempDir()
	withTempPaths(t, tmp)

	channels := []notificationChannel{{
		ID:      1,
		Name:    "all",
		Type:    "webhook",
		URL:     "https://example.com/hook",
		Events:  []string{},
		Enabled: true,
	}}
	if err := saveJSONFile(notificationChannelPath, channels); err != nil {
		t.Fatalf("seed = %v", err)
	}
	if !anyChannelSubscribesObservability() {
		t.Fatal("空订阅表示接收全部，应触发巡检")
	}
}

// TestRunAlertEvaluationSkipsWhenNoSubscription 无订阅时整轮评估应直接返回，
// 不产生任何状态迁移（也就不会采集）。
func TestRunAlertEvaluationSkipsWhenNoSubscription(t *testing.T) {
	tmp := t.TempDir()
	withTempPaths(t, tmp)
	resetAlertStates()
	defer resetAlertStates()

	// 只有一个订阅域名事件的渠道。
	channels := []notificationChannel{{
		ID:      1,
		Name:    "domain-only",
		Type:    "webhook",
		URL:     "https://example.com/hook",
		Events:  []string{notificationEventDomainExpiring},
		Enabled: true,
	}}
	if err := saveJSONFile(notificationChannelPath, channels); err != nil {
		t.Fatalf("seed = %v", err)
	}

	runAlertEvaluation()

	alertStates.mu.Lock()
	count := len(alertStates.items)
	alertStates.mu.Unlock()
	if count != 0 {
		t.Fatalf("跳过采集时不应产生状态，实际 %d 条", count)
	}
}

// TestObservabilityEventIDsCover观测分类 观测事件集合应覆盖 upstream 与 runtime 两类。
func TestObservabilityEventIDsCoverCategories(t *testing.T) {
	ids := observabilityEventIDs()
	if len(ids) == 0 {
		t.Fatal("观测事件集合不应为空")
	}
	found := map[string]bool{}
	for _, id := range ids {
		spec, ok := notificationEventSpecByID(id)
		if !ok {
			t.Fatalf("未知事件 %s", id)
		}
		found[spec.Category] = true
	}
	if !found[notificationCategoryUpstream] || !found[notificationCategoryRuntime] {
		t.Fatalf("应覆盖 upstream 与 runtime，实际 %#v", found)
	}
	// 不应包含非观测分类。
	if found[notificationCategoryDomain] || found[notificationCategoryCertificate] {
		t.Fatalf("混入了非观测分类: %#v", found)
	}
}
