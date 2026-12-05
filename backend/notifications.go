package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	notificationEventDomainExpiring         = "domain_expiring"
	notificationEventDomainExpired          = "domain_expired"
	notificationEventDomainRenewSuccess     = "domain_renew_success"
	notificationEventDomainRenewFailed      = "domain_renew_failed"
	notificationEventDomainCheckFailed      = "domain_check_failed"
	notificationEventSSLExpiring            = "ssl_expiring"
	notificationEventSSLExpired             = "ssl_expired"
	notificationEventSSLCheckFailed         = "ssl_check_failed"
	notificationEventDNSCheckFailed         = "dns_check_failed"
	notificationEventMonitorFailed          = "monitor_failed"
	notificationEventMonitorRecovered       = "monitor_recovered"
	notificationEventCertificateRenewed     = "certificate_renewed"
	notificationEventCertificateRenewFailed = "certificate_renew_failed"
	notificationEventTest                   = "test"

	// 观测类事件（由运行观测巡检触发）。
	notificationEventUpstreamUnhealthy    = "upstream_unhealthy"
	notificationEventUpstreamRecovered    = "upstream_recovered"
	notificationEventHealthCheckMisconfig = "health_check_misconfigured"
	notificationEventReloadFailed         = "reload_failed"
	notificationEventLogSizeExceeded      = "log_size_exceeded"
	notificationEventErrorRateSpike       = "error_rate_spike"
	notificationEventLatencySpike         = "latency_spike"
)

// 事件分类。订阅时既可指定单个事件 ID，也可指定整个分类。
const (
	notificationCategoryDomain      = "domain"
	notificationCategoryCertificate = "certificate"
	notificationCategoryDNS         = "dns"
	notificationCategoryMonitor     = "monitor"
	notificationCategoryUpstream    = "upstream"
	notificationCategoryRuntime     = "runtime"
	notificationCategorySystem      = "system"
)

// 事件级别。recovery 用于恢复正常，critical 可穿透免打扰时段。
const (
	notificationSeverityInfo     = "info"
	notificationSeverityWarning  = "warning"
	notificationSeverityCritical = "critical"
	notificationSeverityRecovery = "recovery"
)

type notificationChannel struct {
	ID           int            `json:"id"`
	CreatedOn    string         `json:"created_on"`
	ModifiedOn   string         `json:"modified_on"`
	Name         string         `json:"name"`
	Type         string         `json:"type"`
	URL          string         `json:"url,omitempty"`
	Method       string         `json:"method,omitempty"`
	Headers      string         `json:"headers,omitempty"`
	BodyTemplate string         `json:"body_template,omitempty"`
	ProxyURL     string         `json:"proxy_url,omitempty"`
	Token        string         `json:"token,omitempty"`
	Secret       string         `json:"secret,omitempty"`
	ChatID       string         `json:"chat_id,omitempty"`
	Events       []string       `json:"events,omitempty"`
	Enabled      bool           `json:"enabled"`
	Meta         map[string]any `json:"meta,omitempty"`
	LastError    string         `json:"last_error,omitempty"`
	LastSentAt   string         `json:"last_sent_at,omitempty"`
}

type notificationEventSpec struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	// Category 允许订阅时按整类勾选（如 "domain"）。
	Category string `json:"category"`
	// Severity 决定展示样式与免打扰穿透规则。
	Severity string `json:"severity"`
	// GatedBy 表示该事件是否受某条规则的开关控制。
	// 目前只有「默认关闭」的可选规则需要 gate：错误率和延迟。
	// 其余观测规则（上游、健康检查、重载、日志体积）默认常开，不做 gate。
	GatedBy string `json:"gated_by,omitempty"`
}

// 规则级 gate：对应 AlertThresholds 里的规则开关。
const (
	notificationGateErrorRate = "error_rate"
	notificationGateLatency   = "latency"
)

// notificationCategories 是分类的中文名，供前端分组展示与订阅。
var notificationCategories = []struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}{
	{notificationCategoryDomain, "域名与到期"},
	{notificationCategoryCertificate, "证书"},
	{notificationCategoryDNS, "DNS 解析"},
	{notificationCategoryMonitor, "域名监控"},
	{notificationCategoryUpstream, "上游健康"},
	{notificationCategoryRuntime, "运行观测"},
	{notificationCategorySystem, "系统"},
}

// notificationEventSpecs 事件注册表。
//
// 用命名字段而非位置式字面量：新增维度（如这次的 GatedBy）时
// 不必回头修改每一条，也不会因为漏填而编译失败。
var notificationEventSpecs = []notificationEventSpec{
	// 域名
	{ID: notificationEventDomainExpiring, Name: "域名即将到期", Description: "域名到达配置的提前提醒天数", Category: notificationCategoryDomain, Severity: notificationSeverityWarning},
	{ID: notificationEventDomainExpired, Name: "域名已过期", Description: "域名注册到期时间已经过去", Category: notificationCategoryDomain, Severity: notificationSeverityCritical},
	{ID: notificationEventDomainRenewSuccess, Name: "域名续期成功", Description: "域名商 API 手动或自动续期成功", Category: notificationCategoryDomain, Severity: notificationSeverityInfo},
	{ID: notificationEventDomainRenewFailed, Name: "域名续期失败", Description: "域名商 API 手动或自动续期失败", Category: notificationCategoryDomain, Severity: notificationSeverityCritical},
	{ID: notificationEventDomainCheckFailed, Name: "域名到期检查失败", Description: "RDAP 或注册商 API 检查失败", Category: notificationCategoryDomain, Severity: notificationSeverityWarning},
	// 证书
	{ID: notificationEventSSLExpiring, Name: "证书即将到期", Description: "证书到达监控告警阈值", Category: notificationCategoryCertificate, Severity: notificationSeverityWarning},
	{ID: notificationEventSSLExpired, Name: "证书已过期", Description: "证书有效期已经过去", Category: notificationCategoryCertificate, Severity: notificationSeverityCritical},
	{ID: notificationEventSSLCheckFailed, Name: "证书检查失败", Description: "TLS 探测或证书校验失败", Category: notificationCategoryCertificate, Severity: notificationSeverityWarning},
	{ID: notificationEventCertificateRenewed, Name: "证书签发/续期成功", Description: "Caddy 获得证书成功", Category: notificationCategoryCertificate, Severity: notificationSeverityInfo},
	{ID: notificationEventCertificateRenewFailed, Name: "证书签发/续期失败", Description: "Caddy 证书申请或续期失败", Category: notificationCategoryCertificate, Severity: notificationSeverityCritical},
	// DNS
	{ID: notificationEventDNSCheckFailed, Name: "DNS 检查失败", Description: "DNS 解析失败", Category: notificationCategoryDNS, Severity: notificationSeverityWarning},
	// 域名监控
	{ID: notificationEventMonitorFailed, Name: "监控异常", Description: "域名监控整体状态从非错误变为错误", Category: notificationCategoryMonitor, Severity: notificationSeverityCritical},
	{ID: notificationEventMonitorRecovered, Name: "监控恢复", Description: "域名监控整体状态从错误恢复", Category: notificationCategoryMonitor, Severity: notificationSeverityRecovery},
	// 上游健康（默认规则常开，不 gate）
	{ID: notificationEventUpstreamUnhealthy, Name: "上游不健康", Description: "主动健康检查判定上游不可用", Category: notificationCategoryUpstream, Severity: notificationSeverityCritical},
	{ID: notificationEventUpstreamRecovered, Name: "上游恢复", Description: "上游重新通过健康检查", Category: notificationCategoryUpstream, Severity: notificationSeverityRecovery},
	{ID: notificationEventHealthCheckMisconfig, Name: "健康检查疑似配错", Description: "健康检查持续失败，通常意味着路径配置错误", Category: notificationCategoryUpstream, Severity: notificationSeverityWarning},
	// 运行观测：重载与日志体积默认常开
	{ID: notificationEventReloadFailed, Name: "配置重载失败", Description: "Caddy 配置重载未成功", Category: notificationCategoryRuntime, Severity: notificationSeverityCritical},
	{ID: notificationEventLogSizeExceeded, Name: "日志体积超限", Description: "caddy.log 超过配置的体积阈值", Category: notificationCategoryRuntime, Severity: notificationSeverityWarning},
	// 错误率与延迟是可选规则，默认关闭，需要在推送页勾选并配阈值
	{ID: notificationEventErrorRateSpike, Name: "错误率飙升", Description: "5xx 响应占比超过阈值", Category: notificationCategoryRuntime, Severity: notificationSeverityWarning, GatedBy: notificationGateErrorRate},
	{ID: notificationEventLatencySpike, Name: "延迟飙升", Description: "P95 响应延迟超过阈值", Category: notificationCategoryRuntime, Severity: notificationSeverityWarning, GatedBy: notificationGateLatency},
	// 系统
	{ID: notificationEventTest, Name: "测试消息", Description: "推送渠道连通性测试", Category: notificationCategorySystem, Severity: notificationSeverityInfo},
}

// notificationGateStates 返回各规则开关的当前状态。
//
// 前端据此把「规则未启用」的事件置灰：例如错误率规则默认关闭，
// 勾选它不会产生消息，需要先在推送页把它启用并配置阈值。
func notificationGateStates() map[string]map[string]any {
	thresholds := currentAlertThresholds()
	// 推送总开关关闭时，所有观测类事件都不会发出，统一用 observability 状态提示。
	pushPaused := !thresholds.Enabled
	return map[string]map[string]any{
		notificationGateErrorRate: {
			"enabled":      thresholds.ErrorRateEnabled && !pushPaused,
			"label":        "错误率告警",
			"hint":         "勾选下方阈值后生效；阈值基于运行观测的 5xx 占比",
			"settings_url": "/settings/notifications",
		},
		notificationGateLatency: {
			"enabled":      thresholds.LatencyEnabled && !pushPaused,
			"label":        "延迟告警",
			"hint":         "勾选下方阈值后生效；阈值基于运行观测的 P95 延迟",
			"settings_url": "/settings/notifications",
		},
		// 推送暂停状态：只影响提示，不 gate 单个事件（规则本身仍在跑）。
		"observability_push": {
			"enabled": !pushPaused,
			"label":   "观测告警推送",
			"hint":    "观测告警推送已暂停，异常仍会被记录在运行观测页面，但不会发送通知",
		},
	}
}

// notificationEventSpecByID 按事件 ID 查找规格。
func notificationEventSpecByID(id string) (notificationEventSpec, bool) {
	for _, spec := range notificationEventSpecs {
		if spec.ID == id {
			return spec, true
		}
	}
	return notificationEventSpec{}, false
}

// notificationEventSeverity 返回事件级别，未知事件按 info 处理。
func notificationEventSeverity(event string) string {
	if spec, ok := notificationEventSpecByID(event); ok {
		return spec.Severity
	}
	return notificationSeverityInfo
}

func loadNotificationChannels() ([]notificationChannel, error) {
	items := []notificationChannel{}
	if err := loadJSONFile(notificationChannelPath, &items); err != nil {
		return nil, err
	}
	fallback := timestampFromFile(notificationChannelPath)
	for i := range items {
		stampNotificationChannel(&items[i], fallback, false)
	}
	return items, nil
}

func stampNotificationChannel(item *notificationChannel, fallback string, touchModified bool) {
	stampCreatedModified(&item.CreatedOn, &item.ModifiedOn, fallback, touchModified)
	if item.Events == nil {
		item.Events = []string{}
	}
	if item.Meta == nil {
		item.Meta = map[string]any{}
	}
}

func validateNotificationChannel(item notificationChannel) error {
	if strings.TrimSpace(item.Name) == "" {
		return fmt.Errorf("推送渠道名称不能为空")
	}
	if _, err := parseNotificationProxyURL(item.ProxyURL); err != nil {
		return err
	}
	switch item.Type {
	case "webhook":
		if strings.TrimSpace(item.URL) == "" {
			return fmt.Errorf("Webhook 地址不能为空")
		}
	case "bark":
		if strings.TrimSpace(item.URL) == "" && strings.TrimSpace(item.Token) == "" {
			return fmt.Errorf("Bark 需要填写推送地址或 Key")
		}
	case "serverchan":
		if strings.TrimSpace(item.URL) == "" && strings.TrimSpace(item.Token) == "" {
			return fmt.Errorf("Server酱 需要填写 SendKey 或完整地址")
		}
	case "gotify":
		if strings.TrimSpace(item.URL) == "" || strings.TrimSpace(item.Token) == "" {
			return fmt.Errorf("Gotify 需要填写地址和 Token")
		}
	case "telegram":
		if strings.TrimSpace(item.Token) == "" || strings.TrimSpace(item.ChatID) == "" {
			return fmt.Errorf("Telegram 需要填写 Bot Token 和 Chat ID")
		}
	case "wecom", "dingtalk", "feishu":
		if strings.TrimSpace(item.URL) == "" {
			return fmt.Errorf("群机器人 Webhook 地址不能为空")
		}
	default:
		return fmt.Errorf("未知推送渠道：%s", item.Type)
	}
	return nil
}

func notificationChannelsHandler(w http.ResponseWriter, r *http.Request) {
	items, err := loadNotificationChannels()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	switch r.Method {
	case http.MethodGet:
		sortByModifiedOnDesc(items, func(item notificationChannel) (string, string) { return item.ModifiedOn, item.CreatedOn })
		writeJSON(w, http.StatusOK, map[string]any{
			"channels":   items,
			"events":     notificationEventSpecs,
			"categories": notificationCategories,
			// gates 暴露各开关的当前状态，供前端把「暂时不可能触发」的事件置灰。
			"gates": notificationGateStates(),
		})
	case http.MethodPost:
		var item notificationChannel
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		item.ID = stableID(fmt.Sprintf("notification:%s:%d", item.Name, time.Now().UnixNano()))
		stampNotificationChannel(&item, "", true)
		if err := validateNotificationChannel(item); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		items = append(items, item)
		if err := saveJSONFile(notificationChannelPath, items); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		appendAuditLog("notification-channel", item.ID, "created", map[string]any{"name": item.Name, "type": item.Type})
		writeJSON(w, http.StatusCreated, item)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func notificationChannelItemHandler(w http.ResponseWriter, r *http.Request) {
	prefix := trimAnyPrefix(r.URL.Path, "/notifications/channels/", "/caddy/notifications/channels/", "/nginx/notifications/channels/")
	parts := strings.Split(strings.Trim(prefix, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	id, err := strconv.Atoi(parts[0])
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	if len(parts) == 2 && parts[1] == "test" {
		testNotificationChannel(w, r, id)
		return
	}
	items, err := loadNotificationChannels()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	idx := -1
	for i := range items {
		if items[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		http.Error(w, "channel not found", http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, items[idx])
	case http.MethodPut:
		var item notificationChannel
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		item.ID = id
		item.CreatedOn = items[idx].CreatedOn
		stampNotificationChannel(&item, "", true)
		if err := validateNotificationChannel(item); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		items[idx] = item
		if err := saveJSONFile(notificationChannelPath, items); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		appendAuditLog("notification-channel", id, "updated", map[string]any{"name": item.Name, "type": item.Type})
		writeJSON(w, http.StatusOK, item)
	case http.MethodDelete:
		deleted := items[idx]
		items = append(items[:idx], items[idx+1:]...)
		if err := saveJSONFile(notificationChannelPath, items); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		appendAuditLog("notification-channel", id, "deleted", map[string]any{"name": deleted.Name, "type": deleted.Type})
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func testNotificationChannel(w http.ResponseWriter, r *http.Request, id int) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	items, err := loadNotificationChannels()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for i := range items {
		if items[i].ID != id {
			continue
		}
		err := deliverNotification(items[i], notificationEventTest, "Caddy UI 推送测试", "这是一条测试推送。", map[string]any{"time": localTimestamp(time.Now())})
		if err != nil {
			items[i].LastError = err.Error()
			_ = saveJSONFile(notificationChannelPath, items)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		items[i].LastError = ""
		items[i].LastSentAt = localTimestamp(time.Now())
		_ = saveJSONFile(notificationChannelPath, items)
		writeJSON(w, http.StatusOK, items[i])
		return
	}
	http.Error(w, "channel not found", http.StatusNotFound)
}

// channelAllowsEvent 判断渠道是否订阅了该事件。
//
// 订阅列表支持三种写法，完全向后兼容存量配置：
//   - 空列表：接收全部
//   - "*" 或 "all"：接收全部
//   - 事件 ID：只接收该事件
//   - 分类名（如 "domain"）：接收该分类下所有事件
func channelAllowsEvent(channel notificationChannel, event string) bool {
	if len(channel.Events) == 0 {
		return true
	}
	category := ""
	if spec, ok := notificationEventSpecByID(event); ok {
		category = spec.Category
	}
	for _, value := range channel.Events {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if value == "*" || value == "all" {
			return true
		}
		if value == event {
			return true
		}
		// 分类订阅。
		if category != "" && value == category {
			return true
		}
	}
	return false
}

func sendNotification(event string, title string, message string, data map[string]any, dedupeKey string, interval time.Duration) {
	// 免打扰时段内只放行 critical；配置来自系统设置（见 settings.go）。
	if withinQuietHours(currentAlertThresholds(), time.Now()) {
		if notificationEventSeverity(event) != notificationSeverityCritical {
			log.Printf("notification %s: 处于免打扰时段，已跳过", event)
			return
		}
	}
	if dedupeKey != "" && !notificationDedupeAllowed(event+":"+dedupeKey, interval) {
		return
	}
	items, err := loadNotificationChannels()
	if err != nil {
		logNotificationError("load channels", err)
		return
	}
	changed := false
	for i := range items {
		if !items[i].Enabled || !channelAllowsEvent(items[i], event) {
			continue
		}
		if err := deliverNotification(items[i], event, title, message, data); err != nil {
			items[i].LastError = err.Error()
			logNotificationError(items[i].Name, err)
		} else {
			items[i].LastError = ""
			items[i].LastSentAt = localTimestamp(time.Now())
		}
		changed = true
	}
	if changed {
		_ = saveJSONFile(notificationChannelPath, items)
	}
}

func logNotificationError(name string, err error) {
	if err != nil {
		log.Printf("notification %s: %v", name, err)
	}
}

func notificationDedupeAllowed(key string, interval time.Duration) bool {
	if interval <= 0 {
		return true
	}
	state := map[string]string{}
	_ = loadJSONFile(notificationStatePath, &state)
	if lastText := state[key]; lastText != "" {
		if last, err := time.Parse(time.RFC3339, lastText); err == nil && time.Since(last) < interval {
			return false
		}
	}
	state[key] = time.Now().Format(time.RFC3339)
	_ = saveJSONFile(notificationStatePath, state)
	return true
}

func deliverNotification(channel notificationChannel, event string, title string, message string, data map[string]any) error {
	text := strings.TrimSpace(title + "\n" + message)
	if strings.TrimSpace(channel.BodyTemplate) != "" {
		text = renderNotificationTemplate(channel.BodyTemplate, event, title, message, data)
	}
	switch channel.Type {
	case "webhook":
		return sendWebhookNotification(channel, event, title, message, text, data)
	case "bark":
		return sendJSONNotification(channel, barkURL(channel), map[string]any{"title": title, "body": message, "group": "Caddy UI"})
	case "serverchan":
		return sendFormNotification(channel, serverChanURL(channel), url.Values{"title": {title}, "desp": {message}})
	case "gotify":
		return sendJSONNotification(channel, gotifyURL(channel), map[string]any{"title": title, "message": message, "priority": 5})
	case "telegram":
		return sendJSONNotification(channel, "https://api.telegram.org/bot"+strings.TrimSpace(channel.Token)+"/sendMessage", map[string]any{"chat_id": channel.ChatID, "text": text})
	case "wecom":
		return sendJSONNotification(channel, channel.URL, map[string]any{"msgtype": "text", "text": map[string]any{"content": text}})
	case "dingtalk":
		return sendJSONNotification(channel, channel.URL, map[string]any{"msgtype": "text", "text": map[string]any{"content": text}})
	case "feishu":
		return sendJSONNotification(channel, channel.URL, map[string]any{"msg_type": "text", "content": map[string]any{"text": text}})
	default:
		return fmt.Errorf("未知推送渠道：%s", channel.Type)
	}
}

func sendWebhookNotification(channel notificationChannel, event string, title string, message string, text string, data map[string]any) error {
	method := strings.ToUpper(strings.TrimSpace(channel.Method))
	if method == "" {
		method = http.MethodPost
	}
	body := any(map[string]any{"event": event, "title": title, "message": message, "text": text, "data": data})
	if strings.TrimSpace(channel.BodyTemplate) != "" {
		return sendRawNotification(method, channel.URL, "application/json", []byte(text), channel.Headers, channel.ProxyURL)
	}
	payload, _ := json.Marshal(body)
	return sendRawNotification(method, channel.URL, "application/json", payload, channel.Headers, channel.ProxyURL)
}

func sendJSONNotification(channel notificationChannel, targetURL string, body any) error {
	payload, _ := json.Marshal(body)
	return sendRawNotification(http.MethodPost, targetURL, "application/json", payload, "", channel.ProxyURL)
}

func sendFormNotification(channel notificationChannel, targetURL string, values url.Values) error {
	return sendRawNotification(http.MethodPost, targetURL, "application/x-www-form-urlencoded", []byte(values.Encode()), "", channel.ProxyURL)
}

func sendRawNotification(method string, targetURL string, contentType string, payload []byte, headersRaw string, proxyURL string) error {
	req, err := http.NewRequest(method, targetURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for key, value := range parseNotificationHeaders(headersRaw) {
		req.Header.Set(key, value)
	}
	client, err := notificationHTTPClient(proxyURL)
	if err != nil {
		return err
	}
	if transport, ok := client.Transport.(*http.Transport); ok {
		defer transport.CloseIdleConnections()
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 256*1024))
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("HTTP %s: %s", res.Status, strings.TrimSpace(string(body)))
	}
	return nil
}

func notificationHTTPClient(proxyURL string) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	parsedProxy, err := parseNotificationProxyURL(proxyURL)
	if err != nil {
		return nil, err
	}
	if parsedProxy != nil {
		transport.Proxy = http.ProxyURL(parsedProxy)
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: transport}, nil
}

func parseNotificationProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if strings.HasPrefix(raw, "//") {
		raw = "http:" + raw
	} else if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("代理地址格式不正确")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https", "socks5", "socks5h":
		return parsed, nil
	default:
		return nil, fmt.Errorf("代理地址仅支持 http、https、socks5")
	}
}

func parseNotificationHeaders(raw string) map[string]string {
	out := map[string]string{}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return out
	}
	var asJSON map[string]string
	if json.Unmarshal([]byte(raw), &asJSON) == nil {
		return asJSON
	}
	for _, line := range strings.Split(raw, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			out[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	return out
}

func barkURL(channel notificationChannel) string {
	if strings.TrimSpace(channel.URL) != "" {
		return channel.URL
	}
	return "https://api.day.app/" + strings.TrimSpace(channel.Token)
}

func serverChanURL(channel notificationChannel) string {
	if strings.TrimSpace(channel.URL) != "" {
		return channel.URL
	}
	return "https://sctapi.ftqq.com/" + strings.TrimSpace(channel.Token) + ".send"
}

func gotifyURL(channel notificationChannel) string {
	base := strings.TrimRight(strings.TrimSpace(channel.URL), "/")
	return base + "/message?token=" + url.QueryEscape(strings.TrimSpace(channel.Token))
}

func renderNotificationTemplate(template string, event string, title string, message string, data map[string]any) string {
	replacements := map[string]string{
		"event":   event,
		"title":   title,
		"message": message,
	}
	for key, value := range data {
		replacements[key] = fmt.Sprint(value)
	}
	out := template
	for key, value := range replacements {
		out = strings.ReplaceAll(out, "{{"+key+"}}", value)
	}
	return out
}

func notifyDomainRenewSuccess(domain string, expiresOn string) {
	sendNotification(
		notificationEventDomainRenewSuccess,
		"域名续期成功",
		fmt.Sprintf("%s 已续期，新到期时间：%s", domain, firstNonEmpty(expiresOn, "未知")),
		map[string]any{"domain": domain, "expires_on": expiresOn},
		domain,
		time.Hour,
	)
}

func notifyDomainRenewFailed(domain string, reason string) {
	sendNotification(
		notificationEventDomainRenewFailed,
		"域名续期失败",
		fmt.Sprintf("%s 续期失败：%s", domain, reason),
		map[string]any{"domain": domain, "error": reason},
		domain+":"+reason,
		6*time.Hour,
	)
}

func notifyCertificateRenewed(domain string) {
	sendNotification(notificationEventCertificateRenewed, "证书签发/续期成功", domain+" 的证书已由 Caddy 成功获取。", map[string]any{"domain": domain}, domain, time.Hour)
}

func notifyCertificateRenewFailed(domain string, reason string) {
	sendNotification(notificationEventCertificateRenewFailed, "证书签发/续期失败", fmt.Sprintf("%s 证书失败：%s", domain, reason), map[string]any{"domain": domain, "error": reason}, domain+":"+reason, 6*time.Hour)
}

func effectiveReminderDays(item npmDomainMonitor) []int {
	if len(item.ReminderDays) > 0 {
		days := append([]int{}, item.ReminderDays...)
		sort.Ints(days)
		return days
	}
	return []int{1, 3, 7, 15, 30}
}

func effectiveRenewBeforeDays(item *npmDomainMonitor) int {
	if item.RenewBefore > 0 {
		return item.RenewBefore
	}
	return 30
}

func notifyDomainExpiryIfNeeded(domain string, daysLeft int, expiresAt time.Time, item npmDomainMonitor) {
	if domain == "" {
		return
	}
	if daysLeft < 0 {
		sendNotification(
			notificationEventDomainExpired,
			"域名已过期",
			fmt.Sprintf("%s 已于 %s 过期", domain, localTimestamp(expiresAt)),
			map[string]any{"domain": domain, "days_left": daysLeft, "expires_on": localTimestamp(expiresAt)},
			domain+":expired:"+expiresAt.Format("2006-01-02"),
			24*time.Hour,
		)
		return
	}
	for _, days := range effectiveReminderDays(item) {
		if daysLeft > days {
			continue
		}
		sendNotification(
			notificationEventDomainExpiring,
			"域名即将到期",
			fmt.Sprintf("%s 将在 %d 天后到期，到期时间：%s", domain, daysLeft, localTimestamp(expiresAt)),
			map[string]any{"domain": domain, "days_left": daysLeft, "expires_on": localTimestamp(expiresAt), "reminder_days": days},
			fmt.Sprintf("%s:reminder:%d:%s", domain, days, expiresAt.Format("2006-01-02")),
			24*time.Hour,
		)
		return
	}
}

func notifySSLExpiryIfNeeded(domain string, daysLeft int, expiresAt time.Time, threshold int) {
	if domain == "" {
		return
	}
	if daysLeft < 0 {
		sendNotification(
			notificationEventSSLExpired,
			"证书已过期",
			fmt.Sprintf("%s 的证书已于 %s 过期", domain, localTimestamp(expiresAt)),
			map[string]any{"domain": domain, "days_left": daysLeft, "expires_on": localTimestamp(expiresAt)},
			domain+":ssl-expired:"+expiresAt.Format("2006-01-02"),
			24*time.Hour,
		)
		return
	}
	if daysLeft <= threshold {
		sendNotification(
			notificationEventSSLExpiring,
			"证书即将到期",
			fmt.Sprintf("%s 的证书将在 %d 天后到期，到期时间：%s", domain, daysLeft, localTimestamp(expiresAt)),
			map[string]any{"domain": domain, "days_left": daysLeft, "expires_on": localTimestamp(expiresAt), "threshold": threshold},
			fmt.Sprintf("%s:ssl-expiring:%s", domain, expiresAt.Format("2006-01-02")),
			24*time.Hour,
		)
	}
}

func notifyDomainMonitorCheckFailed(event string, domain string, title string, reason string) {
	sendNotification(
		event,
		title,
		fmt.Sprintf("%s：%s", firstNonEmpty(domain, "未知域名"), reason),
		map[string]any{"domain": domain, "error": reason},
		firstNonEmpty(domain, "unknown")+":"+reason,
		6*time.Hour,
	)
}

func notifyMonitorStatusChange(name string, previousStatus string, currentStatus string, reason string) {
	if currentStatus == "error" && previousStatus != "error" {
		sendNotification(
			notificationEventMonitorFailed,
			"域名监控异常",
			fmt.Sprintf("%s 检查异常：%s", name, firstNonEmpty(reason, "请查看监控详情")),
			map[string]any{"name": name, "status": currentStatus, "error": reason},
			name+":failed",
			time.Hour,
		)
	}
	if previousStatus == "error" && currentStatus != "error" {
		sendNotification(
			notificationEventMonitorRecovered,
			"域名监控恢复",
			fmt.Sprintf("%s 已恢复，当前状态：%s", name, currentStatus),
			map[string]any{"name": name, "status": currentStatus},
			name+":recovered",
			time.Hour,
		)
	}
}
