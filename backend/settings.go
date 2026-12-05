package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// 观测告警阈值的默认值与取值范围。
//
// 这些阈值此前散落在各处的硬编码常量里（logFileSizeWarnBytes /
// healthCheckAlertMinCount），用户无法调整。集中到这里后，
// 既能在界面上配置，也能在加载旧配置时补齐默认值。
const (
	defaultAlertCheckInterval     = 60 * time.Second
	minAlertCheckInterval         = 15 * time.Second
	maxAlertCheckInterval         = 10 * time.Minute
	defaultUpstreamConfirmSamples = 2
	defaultHealthCheckMinCount    = 3
	defaultLogSizeWarnMB          = 64
	defaultErrorRateThreshold     = 0.10
	defaultErrorRateMinRequests   = 20
	defaultLatencyThresholdMS     = 2000
	defaultQuietHoursStart        = "23:00"
	defaultQuietHoursEnd          = "08:00"
	minLogSizeWarnMB              = 1
	maxLogSizeWarnMB              = 1024
	maxUpstreamConfirmSamples     = 10
	minConfirmSamples             = 1
	minErrorRateMinRequests       = 1
	maxErrorRateMinRequests       = 100000
	minLatencyThresholdMS         = 10
	maxLatencyThresholdMS         = 600000
	quietHoursTimeFormat          = "15:04"
)

// AlertThresholds 观测告警阈值，随系统设置一起持久化。
//
// 字段命名沿用 JSON 下划线风格，与项目其它配置文件保持一致。
type AlertThresholds struct {
	// Enabled 控制是否发送观测类推送。
	//
	// 注意语义：它不控制「是否检测」。异常检测始终运行（运行观测页面
	// 一直会显示上游异常、健康检查配错等），本开关只决定这些异常
	// 要不要推送出去。这样「关掉推送」不会让人误以为系统没在检查。
	Enabled bool `json:"enabled"`
	// CheckInterval 是巡检周期，Go duration 字符串（如 "60s"）。
	CheckInterval string `json:"check_interval"`

	// UpstreamConfirmSamples 是上游被判为不健康所需的连续采样次数，用于抑制抖动。
	UpstreamConfirmSamples int `json:"upstream_confirm_samples"`
	// HealthCheckMinCount 是健康检查失败达到多少次才生成告警，避免偶发失败刷屏。
	HealthCheckMinCount int `json:"health_check_min_count"`
	// LogSizeWarnMB 是 caddy.log 的体积告警阈值（MB）。
	LogSizeWarnMB int `json:"log_size_warn_mb"`

	// ErrorRateEnabled 控制 5xx 比例规则，默认关闭以免升级后噪声过大。
	ErrorRateEnabled bool `json:"error_rate_enabled"`
	// ErrorRateThreshold 是 5xx 占比阈值，0~1 之间。
	ErrorRateThreshold float64 `json:"error_rate_threshold"`
	// ErrorRateMinRequests 是参与比例计算的最小请求数，避免小样本误报。
	ErrorRateMinRequests int `json:"error_rate_min_requests"`

	// LatencyEnabled 控制 P95 延迟规则，默认关闭。
	LatencyEnabled bool `json:"latency_enabled"`
	// LatencyThresholdMS 是 P95 延迟阈值（毫秒）。
	LatencyThresholdMS int `json:"latency_threshold_ms"`

	// QuietHoursEnabled 控制免打扰时段，此时段内仅 critical 级别可穿透。
	QuietHoursEnabled bool `json:"quiet_hours_enabled"`
	// QuietHoursStart / End 形如 "23:00"，跨零点表示跨天区间。
	QuietHoursStart string `json:"quiet_hours_start"`
	QuietHoursEnd   string `json:"quiet_hours_end"`
}

// defaultAlertThresholds 返回带默认值的阈值配置。
func defaultAlertThresholds() AlertThresholds {
	return AlertThresholds{
		Enabled:                true,
		CheckInterval:          defaultAlertCheckInterval.String(),
		UpstreamConfirmSamples: defaultUpstreamConfirmSamples,
		HealthCheckMinCount:    defaultHealthCheckMinCount,
		LogSizeWarnMB:          defaultLogSizeWarnMB,
		ErrorRateEnabled:       false,
		ErrorRateThreshold:     defaultErrorRateThreshold,
		ErrorRateMinRequests:   defaultErrorRateMinRequests,
		LatencyEnabled:         false,
		LatencyThresholdMS:     defaultLatencyThresholdMS,
		QuietHoursEnabled:      false,
		QuietHoursStart:        defaultQuietHoursStart,
		QuietHoursEnd:          defaultQuietHoursEnd,
	}
}

// normalizeAlertThresholds 补齐零值并钳制越界字段。
//
// 旧版 settings.json 没有 observability_alerts，反序列化后是零值；
// 这里把缺失项填成默认值，保证升级后行为可预期且无需手动迁移。
// 越界值做钳制而不是报错，避免历史配置因边界调整而无法加载。
func normalizeAlertThresholds(cfg AlertThresholds) AlertThresholds {
	def := defaultAlertThresholds()

	// CheckInterval：留空用默认，非法或越界则钳制。
	cfg.CheckInterval = strings.TrimSpace(cfg.CheckInterval)
	if cfg.CheckInterval == "" {
		cfg.CheckInterval = def.CheckInterval
	}
	if d, err := time.ParseDuration(cfg.CheckInterval); err != nil {
		cfg.CheckInterval = def.CheckInterval
	} else if d < minAlertCheckInterval {
		cfg.CheckInterval = minAlertCheckInterval.String()
	} else if d > maxAlertCheckInterval {
		cfg.CheckInterval = maxAlertCheckInterval.String()
	}

	cfg.UpstreamConfirmSamples = clampInt(cfg.UpstreamConfirmSamples, def.UpstreamConfirmSamples, minConfirmSamples, maxUpstreamConfirmSamples)
	cfg.HealthCheckMinCount = clampInt(cfg.HealthCheckMinCount, def.HealthCheckMinCount, minConfirmSamples, maxUpstreamConfirmSamples)
	cfg.LogSizeWarnMB = clampInt(cfg.LogSizeWarnMB, def.LogSizeWarnMB, minLogSizeWarnMB, maxLogSizeWarnMB)

	// 比例阈值：0 视为未配置，用默认值。
	if cfg.ErrorRateThreshold <= 0 {
		cfg.ErrorRateThreshold = def.ErrorRateThreshold
	} else if cfg.ErrorRateThreshold > 1 {
		cfg.ErrorRateThreshold = 1
	}
	cfg.ErrorRateMinRequests = clampInt(cfg.ErrorRateMinRequests, def.ErrorRateMinRequests, minErrorRateMinRequests, maxErrorRateMinRequests)
	cfg.LatencyThresholdMS = clampInt(cfg.LatencyThresholdMS, def.LatencyThresholdMS, minLatencyThresholdMS, maxLatencyThresholdMS)

	cfg.QuietHoursStart = normalizeQuietHoursClock(cfg.QuietHoursStart, def.QuietHoursStart)
	cfg.QuietHoursEnd = normalizeQuietHoursClock(cfg.QuietHoursEnd, def.QuietHoursEnd)
	return cfg
}

// clampInt 把 value 限制在 [min, max]，零值（未配置）返回 fallback。
func clampInt(value, fallback, min, max int) int {
	if value == 0 {
		return fallback
	}
	if value < min {
		return min
	}
	if value > max {
		return max
	}
	return value
}

// fillAlertThresholdsZeroValues 给请求里的零值字段填默认值，但不做越界钳制。
//
// 用途：保存前校验。用户没填的项应回落到默认值（合法），
// 但用户明确提交的越界值必须原样保留，让校验能如实报错。
func fillAlertThresholdsZeroValues(cfg AlertThresholds) AlertThresholds {
	def := defaultAlertThresholds()
	if strings.TrimSpace(cfg.CheckInterval) == "" {
		cfg.CheckInterval = def.CheckInterval
	}
	if cfg.UpstreamConfirmSamples == 0 {
		cfg.UpstreamConfirmSamples = def.UpstreamConfirmSamples
	}
	if cfg.HealthCheckMinCount == 0 {
		cfg.HealthCheckMinCount = def.HealthCheckMinCount
	}
	if cfg.LogSizeWarnMB == 0 {
		cfg.LogSizeWarnMB = def.LogSizeWarnMB
	}
	if cfg.ErrorRateThreshold == 0 {
		cfg.ErrorRateThreshold = def.ErrorRateThreshold
	}
	if cfg.ErrorRateMinRequests == 0 {
		cfg.ErrorRateMinRequests = def.ErrorRateMinRequests
	}
	if cfg.LatencyThresholdMS == 0 {
		cfg.LatencyThresholdMS = def.LatencyThresholdMS
	}
	if strings.TrimSpace(cfg.QuietHoursStart) == "" {
		cfg.QuietHoursStart = def.QuietHoursStart
	}
	if strings.TrimSpace(cfg.QuietHoursEnd) == "" {
		cfg.QuietHoursEnd = def.QuietHoursEnd
	}
	return cfg
}

// normalizeQuietHoursClock 规范化 "HH:MM"，非法值回退默认。
func normalizeQuietHoursClock(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	if _, ok := parseClockMinutes(value); !ok {
		return fallback
	}
	return value
}

// parseClockMinutes 把 "HH:MM" 解析为当天分钟数，同时校验格式。
func parseClockMinutes(value string) (int, bool) {
	t, err := time.Parse(quietHoursTimeFormat, strings.TrimSpace(value))
	if err != nil {
		return 0, false
	}
	return t.Hour()*60 + t.Minute(), true
}

// validateAlertThresholds 在保存前严格校验，与 normalize 的“宽松钳制”分工不同：
// normalize 负责让历史配置可加载，validate 负责阻止新写入的非法值。
func validateAlertThresholds(cfg AlertThresholds) error {
	intervalText := strings.TrimSpace(cfg.CheckInterval)
	if intervalText == "" {
		return fmt.Errorf("观测告警巡检周期不能为空")
	}
	interval, err := time.ParseDuration(intervalText)
	if err != nil {
		return fmt.Errorf("巡检周期必须是有效时长，例如 60s、2m")
	}
	if interval < minAlertCheckInterval || interval > maxAlertCheckInterval {
		return fmt.Errorf("巡检周期必须在 %s 到 %s 之间", minAlertCheckInterval, maxAlertCheckInterval)
	}

	if cfg.UpstreamConfirmSamples < minConfirmSamples || cfg.UpstreamConfirmSamples > maxUpstreamConfirmSamples {
		return fmt.Errorf("上游确认采样次数必须在 %d 到 %d 之间", minConfirmSamples, maxUpstreamConfirmSamples)
	}
	if cfg.HealthCheckMinCount < minConfirmSamples || cfg.HealthCheckMinCount > maxUpstreamConfirmSamples {
		return fmt.Errorf("健康检查告警次数必须在 %d 到 %d 之间", minConfirmSamples, maxUpstreamConfirmSamples)
	}
	if cfg.LogSizeWarnMB < minLogSizeWarnMB || cfg.LogSizeWarnMB > maxLogSizeWarnMB {
		return fmt.Errorf("日志体积阈值必须在 %d 到 %d MB 之间", minLogSizeWarnMB, maxLogSizeWarnMB)
	}

	if cfg.ErrorRateEnabled {
		if cfg.ErrorRateThreshold <= 0 || cfg.ErrorRateThreshold > 1 {
			return fmt.Errorf("错误率阈值必须在 0 到 1 之间（例如 0.1 表示 10%%）")
		}
		if cfg.ErrorRateMinRequests < minErrorRateMinRequests || cfg.ErrorRateMinRequests > maxErrorRateMinRequests {
			return fmt.Errorf("最小请求数必须在 %d 到 %d 之间", minErrorRateMinRequests, maxErrorRateMinRequests)
		}
	}
	if cfg.LatencyEnabled {
		if cfg.LatencyThresholdMS < minLatencyThresholdMS || cfg.LatencyThresholdMS > maxLatencyThresholdMS {
			return fmt.Errorf("延迟阈值必须在 %d 到 %d 毫秒之间", minLatencyThresholdMS, maxLatencyThresholdMS)
		}
	}

	if cfg.QuietHoursEnabled {
		if _, ok := parseClockMinutes(cfg.QuietHoursStart); !ok {
			return fmt.Errorf("免打扰开始时间格式必须是 HH:MM")
		}
		if _, ok := parseClockMinutes(cfg.QuietHoursEnd); !ok {
			return fmt.Errorf("免打扰结束时间格式必须是 HH:MM")
		}
	}
	return nil
}

// alertThresholdsHandler 读写观测告警阈值。
//
// 独立接口供「推送通知」页面使用：用户在那里勾选需要阈值的事件时，
// 就地配置阈值，不必跳到别的页面。
//
// 注意只读写 observability_alerts 这一个字段，其余系统设置不受影响。
func alertThresholdsHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, currentAlertThresholds())
	case http.MethodPut:
		var cfg AlertThresholds
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateAlertThresholds(fillAlertThresholdsZeroValues(cfg)); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// 读出现有系统设置，只替换阈值字段，避免覆盖 ACME 邮箱等。
		settings, err := loadSystemSettings()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		settings.ObservabilityAlerts = normalizeAlertThresholds(cfg)
		if err := saveSystemSettings(settings); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, settings.ObservabilityAlerts)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// alertThresholdsCache 缓存解析后的阈值，避免每次巡检都读配置文件。
var (
	alertThresholdsMu    sync.RWMutex
	alertThresholdsCache = defaultAlertThresholds()
)

// currentAlertThresholds 返回当前生效的阈值（已归一化）。
func currentAlertThresholds() AlertThresholds {
	alertThresholdsMu.RLock()
	defer alertThresholdsMu.RUnlock()
	return alertThresholdsCache
}

// setAlertThresholdsCache 刷新阈值缓存，供加载/保存配置时调用。
func setAlertThresholdsCache(cfg AlertThresholds) {
	alertThresholdsMu.Lock()
	defer alertThresholdsMu.Unlock()
	alertThresholdsCache = normalizeAlertThresholds(cfg)
}

// alertCheckInterval 返回当前巡检周期。
func alertCheckInterval() time.Duration {
	if d, err := time.ParseDuration(currentAlertThresholds().CheckInterval); err == nil {
		return d
	}
	return defaultAlertCheckInterval
}

// logSizeWarnBytes 返回日志体积告警阈值（字节）。
func logSizeWarnBytes() int64 {
	return int64(currentAlertThresholds().LogSizeWarnMB) << 20
}

// healthCheckAlertMinCountValue 返回健康检查告警所需的最小失败次数。
func healthCheckAlertMinCountValue() int {
	return currentAlertThresholds().HealthCheckMinCount
}

// withinQuietHours 判断当前时间是否处于免打扰时段。
// 支持跨零点区间（如 23:00-08:00）。
func withinQuietHours(cfg AlertThresholds, now time.Time) bool {
	if !cfg.QuietHoursEnabled {
		return false
	}
	start, okStart := parseClockMinutes(cfg.QuietHoursStart)
	end, okEnd := parseClockMinutes(cfg.QuietHoursEnd)
	if !okStart || !okEnd || start == end {
		return false
	}
	current := now.Hour()*60 + now.Minute()
	if start < end {
		return current >= start && current < end
	}
	// 跨零点：区间为 [start, 24:00) ∪ [00:00, end)
	return current >= start || current < end
}
