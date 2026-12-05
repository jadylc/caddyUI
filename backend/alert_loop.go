package main

import (
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"
)

// 观测告警巡检。
//
// 设计要点：
//   - 复用 collectObservabilityOverview() 采集数据，不重复实现采集逻辑；
//   - 用「状态机 + 边沿触发」避免持续异常时反复推送：
//     状态从 ok→alert 推一次，alert→ok 推恢复，持续异常只按长间隔重提醒；
//   - 连续采样确认后才触发，抑制单次抖动；
//   - 首轮不推送（此时没有基线，避免服务重启就刷屏）。

// alertRule 一条告警规则的标识。
const (
	alertRuleUpstream        = "upstream"
	alertRuleHealthMisconfig = "health_misconfig"
	alertRuleReload          = "reload"
	alertRuleLogSize         = "log_size"
	alertRuleErrorRate       = "error_rate"
	alertRuleLatency         = "latency"
)

// alertRemindInterval 是持续异常时的重提醒间隔。
const alertRemindInterval = 6 * time.Hour

// alertState 单条规则在单个目标上的运行状态。
type alertState struct {
	// State 为 "alert" 或 "ok"。
	State string `json:"state"`
	// Since 是进入当前状态的时间。
	Since string `json:"since"`
	// LastSent 是上次推送时间，用于控制重提醒节奏。
	LastSent string `json:"last_sent,omitempty"`
	// Confirm 是连续命中次数，用于抖动抑制。
	Confirm int `json:"confirm,omitempty"`
}

// alertStateStore 持久化告警状态，key 形如 "obs:upstream:10.0.0.1:8080"。
//
// 复用 notificationStatePath，与既有去重键共存（通过 obs: 前缀隔离）。
type alertStateStore struct {
	mu    sync.Mutex
	items map[string]alertState
}

var alertStates = &alertStateStore{items: map[string]alertState{}}

const alertStatePrefix = "obs:"

func alertStateKey(rule, target string) string {
	return alertStatePrefix + rule + ":" + target
}

// loadAlertStates 从状态文件加载告警状态。
// 文件里同时存有去重键（RFC3339 字符串），这里只挑 obs: 前缀的 JSON 对象。
func (s *alertStateStore) load() {
	s.mu.Lock()
	defer s.mu.Unlock()

	raw := map[string]json.RawMessage{}
	if err := loadJSONFile(notificationStatePath, &raw); err != nil {
		return
	}
	items := map[string]alertState{}
	for key, value := range raw {
		if !strings.HasPrefix(key, alertStatePrefix) {
			continue
		}
		var st alertState
		if err := json.Unmarshal(value, &st); err == nil && st.State != "" {
			items[key] = st
		}
	}
	s.items = items
}

// save 把告警状态与既有去重键一起写回状态文件。
func (s *alertStateStore) save() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saveLocked()
}

func (s *alertStateStore) saveLocked() {
	// 读取原始文件，保留非 obs: 前缀的既有去重键。
	raw := map[string]json.RawMessage{}
	_ = loadJSONFile(notificationStatePath, &raw)
	for key := range raw {
		if strings.HasPrefix(key, alertStatePrefix) {
			delete(raw, key)
		}
	}
	for key, st := range s.items {
		encoded, err := json.Marshal(st)
		if err != nil {
			continue
		}
		raw[key] = encoded
	}
	if err := saveJSONFile(notificationStatePath, raw); err != nil {
		log.Printf("alert state: save failed: %v", err)
	}
}

// alertSignal 一轮巡检中识别出的异常信号。
type alertSignal struct {
	Rule    string
	Target  string
	Title   string
	Message string
	Event   string
	Data    map[string]any
}

// alertTransition 状态迁移结果，决定是否推送。
type alertTransition struct {
	Signal   alertSignal
	Entering bool // true = 进入异常；false = 恢复正常
}

// evaluateAlertSignals 根据一轮观测数据算出当前所有异常信号。
func evaluateAlertSignals(overview observabilityOverview, thresholds AlertThresholds) []alertSignal {
	signals := []alertSignal{}

	// 1) 上游不健康
	for _, upstream := range overview.Upstreams {
		address := strings.TrimSpace(upstream.Address)
		if address == "" || upstream.Status != "unhealthy" {
			continue
		}
		signals = append(signals, alertSignal{
			Rule:    alertRuleUpstream,
			Target:  address,
			Event:   notificationEventUpstreamUnhealthy,
			Title:   "上游不健康",
			Message: fmt.Sprintf("上游 %s 未通过主动健康检查，Caddy 已将其摘除", address),
			Data:    map[string]any{"upstream": address, "status": upstream.Status},
		})
	}

	// 2) 健康检查疑似配错
	for _, alert := range overview.HealthAlerts {
		target := strings.TrimSpace(alert.Target)
		if target == "" {
			continue
		}
		signals = append(signals, alertSignal{
			Rule:   alertRuleHealthMisconfig,
			Target: target,
			Event:  notificationEventHealthCheckMisconfig,
			Title:  "健康检查疑似配错",
			Message: fmt.Sprintf("上游 %s 的主动健康检查持续失败（%d 次），检查路径可能配置错误；"+
				"请在反代高级里用「测试健康检查」确认该路径返回 2xx", target, alert.Count),
			Data: map[string]any{"upstream": target, "count": alert.Count},
		})
	}

	// 3) 配置重载失败
	if !overview.Reload.Successful {
		signals = append(signals, alertSignal{
			Rule:   alertRuleReload,
			Target: "caddy",
			Event:  notificationEventReloadFailed,
			Title:  "配置重载失败",
			Message: fmt.Sprintf("Caddy 配置重载未成功，最后一次成功时间：%s",
				firstNonEmpty(overview.Reload.LastSuccessAt, "未知")),
			Data: map[string]any{"last_success_at": overview.Reload.LastSuccessAt},
		})
	}

	// 4) 日志体积超限
	if overview.LogFileSizeBytes >= effectiveLogSizeWarnBytes() {
		signals = append(signals, alertSignal{
			Rule:   alertRuleLogSize,
			Target: "caddy.log",
			Event:  notificationEventLogSizeExceeded,
			Title:  "日志体积超限",
			Message: fmt.Sprintf("caddy.log 已达 %.1f MB，超过阈值 %d MB；建议截断或配置日志轮转",
				float64(overview.LogFileSizeBytes)/(1<<20), thresholds.LogSizeWarnMB),
			Data: map[string]any{"size_bytes": overview.LogFileSizeBytes, "threshold_mb": thresholds.LogSizeWarnMB},
		})
	}

	// 5) 5xx 比例飙升（默认关闭）
	if thresholds.ErrorRateEnabled {
		total := int64(0)
		for _, count := range overview.Traffic.StatusClasses {
			total += count
		}
		if total >= int64(thresholds.ErrorRateMinRequests) {
			var fiveXX int64
			for class, count := range overview.Traffic.StatusClasses {
				if strings.HasPrefix(class, "5") {
					fiveXX += count
				}
			}
			if rate := float64(fiveXX) / float64(total); total > 0 && rate >= thresholds.ErrorRateThreshold {
				signals = append(signals, alertSignal{
					Rule:   alertRuleErrorRate,
					Target: "traffic",
					Event:  notificationEventErrorRateSpike,
					Title:  "错误率飙升",
					Message: fmt.Sprintf("5xx 响应占比 %.1f%%，超过阈值 %.1f%%（样本 %d 次请求）",
						rate*100, thresholds.ErrorRateThreshold*100, total),
					Data: map[string]any{"rate": rate, "threshold": thresholds.ErrorRateThreshold, "requests": total},
				})
			}
		}
	}

	// 6) P95 延迟飙升（默认关闭）
	if thresholds.LatencyEnabled && overview.Traffic.P95MS >= float64(thresholds.LatencyThresholdMS) {
		signals = append(signals, alertSignal{
			Rule:   alertRuleLatency,
			Target: "traffic",
			Event:  notificationEventLatencySpike,
			Title:  "延迟飙升",
			Message: fmt.Sprintf("P95 响应延迟 %.0f ms，超过阈值 %d ms",
				overview.Traffic.P95MS, thresholds.LatencyThresholdMS),
			Data: map[string]any{"p95_ms": overview.Traffic.P95MS, "threshold_ms": thresholds.LatencyThresholdMS},
		})
	}

	sort.SliceStable(signals, func(i, j int) bool {
		if signals[i].Rule != signals[j].Rule {
			return signals[i].Rule < signals[j].Rule
		}
		return signals[i].Target < signals[j].Target
	})
	return signals
}

// applyAlertTransitions 把当前信号与状态机比对，返回需要推送的迁移。
//
// confirmSamples 对上游类规则生效：连续命中达到该次数才确认异常。
func applyAlertTransitions(signals []alertSignal, confirmSamples int, now time.Time) []alertTransition {
	alertStates.mu.Lock()
	defer alertStates.mu.Unlock()

	nowText := now.Format(time.RFC3339)
	seen := map[string]bool{}
	transitions := []alertTransition{}

	for _, signal := range signals {
		key := alertStateKey(signal.Rule, signal.Target)
		seen[key] = true

		st := alertStates.items[key]
		st.Confirm++
		if st.State != "alert" {
			// 上游类规则需要连续采样确认，其余规则立即触发。
			required := 1
			if signal.Rule == alertRuleUpstream {
				required = confirmSamples
				if required < 1 {
					required = 1
				}
			}
			if st.Confirm < required {
				alertStates.items[key] = st
				continue
			}
			st.State = "alert"
			st.Since = nowText
			st.LastSent = nowText
			alertStates.items[key] = st
			transitions = append(transitions, alertTransition{Signal: signal, Entering: true})
			continue
		}

		// 已处于异常状态：只按重提醒间隔推送，避免刷屏。
		alertStates.items[key] = st
		if last, err := time.Parse(time.RFC3339, st.LastSent); err != nil || now.Sub(last) >= alertRemindInterval {
			st.LastSent = nowText
			alertStates.items[key] = st
			transitions = append(transitions, alertTransition{Signal: signal, Entering: true})
		}
	}

	// 之前异常、这轮未出现 → 恢复。
	for key, st := range alertStates.items {
		if seen[key] || st.State != "alert" {
			continue
		}
		st.State = "ok"
		st.Since = nowText
		st.Confirm = 0
		st.LastSent = nowText
		alertStates.items[key] = st
		if recovery, ok := recoverySignalFor(key); ok {
			transitions = append(transitions, alertTransition{Signal: recovery, Entering: false})
		}
	}
	return transitions
}

// recoverySignalFor 把告警状态 key 还原成恢复通知信号。
func recoverySignalFor(key string) (alertSignal, bool) {
	rest := strings.TrimPrefix(key, alertStatePrefix)
	idx := strings.Index(rest, ":")
	if idx <= 0 {
		return alertSignal{}, false
	}
	rule := rest[:idx]
	target := rest[idx+1:]
	if target == "" {
		return alertSignal{}, false
	}
	switch rule {
	case alertRuleUpstream:
		return alertSignal{
			Rule:    rule,
			Target:  target,
			Event:   notificationEventUpstreamRecovered,
			Title:   "上游恢复",
			Message: fmt.Sprintf("上游 %s 已重新通过健康检查", target),
			Data:    map[string]any{"upstream": target},
		}, true
	case alertRuleHealthMisconfig:
		return alertSignal{
			Rule:    rule,
			Target:  target,
			Event:   notificationEventHealthCheckMisconfig,
			Title:   "健康检查已恢复",
			Message: fmt.Sprintf("上游 %s 的健康检查失败已消失，配置可能已修正", target),
			Data:    map[string]any{"upstream": target},
		}, true
	case alertRuleReload:
		return alertSignal{
			Rule:    rule,
			Target:  target,
			Event:   notificationEventReloadFailed,
			Title:   "配置重载已恢复",
			Message: "Caddy 配置重载恢复正常",
			Data:    map[string]any{},
		}, true
	case alertRuleLogSize:
		return alertSignal{
			Rule:    rule,
			Target:  target,
			Event:   notificationEventLogSizeExceeded,
			Title:   "日志体积已回落",
			Message: "caddy.log 体积已低于告警阈值",
			Data:    map[string]any{},
		}, true
	case alertRuleErrorRate:
		return alertSignal{
			Rule:    rule,
			Target:  target,
			Event:   notificationEventErrorRateSpike,
			Title:   "错误率已回落",
			Message: "5xx 响应占比已低于阈值",
			Data:    map[string]any{},
		}, true
	case alertRuleLatency:
		return alertSignal{
			Rule:    rule,
			Target:  target,
			Event:   notificationEventLatencySpike,
			Title:   "延迟已回落",
			Message: "P95 响应延迟已低于阈值",
			Data:    map[string]any{},
		}, true
	}
	return alertSignal{}, false
}

// observabilityEventIDs 是全部观测类事件。
func observabilityEventIDs() []string {
	out := []string{}
	for _, spec := range notificationEventSpecs {
		if spec.Category == notificationCategoryUpstream || spec.Category == notificationCategoryRuntime {
			out = append(out, spec.ID)
		}
	}
	return out
}

// anyChannelSubscribesObservability 判断是否有启用的渠道会接收观测类事件。
//
// 判定与 channelAllowsEvent 保持一致：空订阅列表表示「接收全部」，
// 因此只要存在一个启用的、订阅列表为空的渠道，就认为需要巡检。
func anyChannelSubscribesObservability() bool {
	channels, err := loadNotificationChannels()
	if err != nil {
		return false
	}
	events := observabilityEventIDs()
	for _, channel := range channels {
		if !channel.Enabled {
			continue
		}
		for _, event := range events {
			if channelAllowsEvent(channel, event) {
				return true
			}
		}
	}
	return false
}

// runAlertEvaluation 执行一轮巡检：采集 → 识别 → 状态迁移 → 推送。
//
// 检测（采集与状态迁移）始终运行，保证运行观测页面能看到真实异常；
// Enabled 只决定识别出的异常是否推送出去。
func runAlertEvaluation() {
	thresholds := currentAlertThresholds()

	// 没有任何渠道订阅观测类事件时不必采集：本轮不会推送任何东西，
	// 而采集本身有成本（拉指标、扫日志、读各站点访问日志）。
	if !anyChannelSubscribesObservability() {
		return
	}

	now := time.Now()
	overview := collectObservabilityOverview(now)
	signals := evaluateAlertSignals(overview, thresholds)
	transitions := applyAlertTransitions(signals, thresholds.UpstreamConfirmSamples, now)
	if len(transitions) == 0 {
		return
	}
	// 状态始终落盘：即使当前关闭推送，状态机也要继续跟踪，
	// 否则重新打开推送时会把历史异常当成新异常推一遍。
	alertStates.save()

	if !thresholds.Enabled {
		return
	}

	for _, transition := range transitions {
		signal := transition.Signal
		// 恢复类通知虽然是 recovery 级别，但这里用 sendNotification 的统一入口；
		// 去重键按 规则+目标 区分进入/恢复两个方向。
		direction := "alert"
		if !transition.Entering {
			direction = "recovered"
		}
		dedupeKey := signal.Rule + ":" + signal.Target + ":" + direction
		interval := alertRemindInterval
		if !transition.Entering {
			interval = time.Minute
		}
		sendNotification(signal.Event, signal.Title, signal.Message, signal.Data, dedupeKey, interval)
	}
}

// runObservabilityAlertLoop 后台巡检循环。
//
// 巡检的唯一产出是「发现异常 → 发通知」，而运行观测页面是用户打开时
// 实时采集的，不依赖巡检。因此没有任何渠道订阅观测类事件时，
// 巡检完全没有意义——它会每轮都做完整采集（拉指标、扫日志、读访问日志）却什么都不做。
// 这里在每轮开始前检查订阅情况，没有订阅就跳过本轮采集。
func runObservabilityAlertLoop() {
	time.Sleep(30 * time.Second)
	alertStates.load()

	evaluate := func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("alert loop: panic recovered: %v", r)
			}
		}()
		runAlertEvaluation()
	}

	evaluate()
	// 用可变周期：每次 tick 后按最新配置重建 ticker。
	for {
		interval := alertCheckInterval()
		time.Sleep(interval)
		evaluate()
	}
}

// resetAlertStates 清空内存中的告警状态（测试用）。
func resetAlertStates() {
	alertStates.mu.Lock()
	defer alertStates.mu.Unlock()
	alertStates.items = map[string]alertState{}
}
