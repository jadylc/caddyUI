package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/net/publicsuffix"
)

var (
	appVersion                = "dev"
	sitesDir                  = "/config/sites"
	managedCertPrefix         = "__cert_"
	wildcardGroupPrefix       = "__wildcard_group_"
	credentialPath            = "/config/credentials.json"
	issuerCredentialPath      = "/config/issuer-credentials.json"
	accessListPath            = "/config/access-lists.json"
	wakeDevicePath            = "/config/wake-devices.json"
	autheliaConfigPath        = "/config/authelia.json"
	authentikConfigPath       = "/config/authentik.json"
	streamPath                = "/config/streams.json"
	dynamicDNSPath            = "/config/dynamic-dns.json"
	domainMonitorPath         = "/config/domain-monitor.json"
	errorResponseTemplatePath = "/config/error-response-templates.json"
	headerPolicyTemplatePath  = "/config/header-policy-templates.json"
	notificationChannelPath   = "/config/notification-channels.json"
	notificationStatePath     = "/config/notification-state.json"
	settingsPath              = "/config/settings.json"
	layer4ConfPath            = "/etc/caddy/global.d/layer4.conf"
	dynamicDNSConfPath        = "/etc/caddy/global.d/dynamic-dns.conf"
	trustedProxiesConfPath    = "/etc/caddy/global.d/trusted-proxies.conf"
	wafConfPath               = "/etc/caddy/global.d/waf.conf"
	wafAuditDir               = "/config/waf/audit"
	wafAuditLogPath           = "/config/waf/audit/audit.json"
	customCertMeta            = "/config/custom-certs.json"
	customCertsDir            = "/config/custom-certs"
	accessLogDir              = "/config/access-logs"
	errorPagesDir             = "/config/error-pages"
	auditLogPath              = "/config/audit-log.json"
	caddyfile                 = "/etc/caddy/Caddyfile"
	legacyAcmeFile            = "/etc/caddy/global.d/acme.conf"
	caddyDataDir              = "/data/caddy"
	caddyCertsDir             = "/data/caddy/certificates"
	logFile                   = "/config/caddy/caddy.log"
	listen                    = "127.0.0.1:9001"
	caddyAdmin                = "http://127.0.0.1:2019"
	certLogListen             = "127.0.0.1:9002" // caddy net log writer 推送 TLS 事件到这里
	ddnsLogListen             = "127.0.0.1:9003" // caddy net log writer 推送动态 DNS 事件到这里
	publicIPv4Endpoint        = "https://api.ipify.org"
	publicIPv6Endpoint        = "https://api64.ipify.org"
	publicIPFallbackEndpoints = []string{"https://ifconfig.me/ip", "https://ipinfo.io/ip", "https://api.ip.sb/ip", "https://icanhazip.com"}
	aliyunDNSAPIBaseURL       = "https://alidns.aliyuncs.com/"
	cloudflareAPIBaseURL      = "https://api.cloudflare.com/client/v4"
	dnspodAPIBaseURL          = "https://dnsapi.cn"
	heDDNSUpdateURL           = "https://dyn.dns.he.net/nic/update"
	confSuffix                = ".conf"
	metaSuffix                = ".json"
	probeTimeout              = 2 * time.Second
	domainMonitorTimeout      = 3 * time.Second
	domainMonitorRDAPTimeout  = 8 * time.Second
	domainMonitorAPITimeout   = 8 * time.Second
	digitalPlatAPIBaseURL     = "https://domain-api.digitalplat.org/api/v1"
	dnsheAPIBaseURL           = "https://api005.dnshe.com/index.php?m=domain_hub"
	porkbunAPIBaseURL         = "https://api.porkbun.com/api/json/v3"
	// cloudflareRegistrarAPIBaseURL 是 Cloudflare Registrar API（域名商侧，非 DNS 侧）。
	// 与 cloudflareAPIBaseURL 同 host，但走 registrar 子路径。
	cloudflareRegistrarAPIBaseURL = "https://api.cloudflare.com/client/v4"
	// ddnsAPITimeout 是后端主动调用 DNS 提供商 API（HE DDNS 等）的超时。
	// 国内网络访问境外 API 偶发慢连接，8s 偏紧，放宽到 20s，
	// 重试一次后总耗时仍在刷新循环可接受范围内。
	ddnsAPITimeout = 20 * time.Second
	// ddnsAPIMaxRetries 是对瞬时网络错误（超时/连接重置）的重试次数。
	ddnsAPIMaxRetries = 1
)

var (
	digitalPlatHostedZones = []string{"us.kg", "dpdns.org", "qzz.io", "xx.kg", "qd.je"}
	dnsheHostedZones       = []string{"cc.cd", "ccwu.cc", "bbroot.com"}
	unmanagedHostedZones   = []string{"kdns.fr"}
)

var errDomainRegistrationExpiryUnavailable = errors.New("域名注册到期信息不可用")

// Credential 一条可复用凭据。同一 provider 允许多条（多账号）。
type Credential struct {
	ID                string `json:"id"`
	CreatedOn         string `json:"created_on,omitempty"`
	ModifiedOn        string `json:"modified_on,omitempty"`
	Name              string `json:"name"`
	Provider          string `json:"provider"` // alidns | cloudflare | dnspod | he | digitalplat | dnshe
	AliyunKey         string `json:"aliyun_key,omitempty"`
	AliyunSecret      string `json:"aliyun_secret,omitempty"`
	CFToken           string `json:"cf_token,omitempty"`
	DNSPodToken       string `json:"dnspod_token,omitempty"`
	HEAPIKey          string `json:"he_api_key,omitempty"`
	DigitalPlatAPIKey string `json:"digital_plat_api_key,omitempty"`
	DNSHEAPIKey       string `json:"dnshe_api_key,omitempty"`
	DNSHEAPISecret    string `json:"dnshe_api_secret,omitempty"`
	// Secrets 保存新增 provider 的密钥（键为 providerField.Key）。
	// 历史 provider 仍使用上面的类型化字段，读写统一走 providers.go 的
	// credentialSecretValue / credentialSetSecret，因此不影响已有配置文件。
	Secrets map[string]string `json:"secrets,omitempty"`
	Issuer  IssuerConfig      `json:"issuer,omitempty"`
}

type IssuerConfig struct {
	Provider      string `json:"provider,omitempty"`
	CADirectory   string `json:"ca_directory,omitempty"`
	EABKeyID      string `json:"eab_key_id,omitempty"`
	EABMACKey     string `json:"eab_mac_key,omitempty"`
	ZeroSSLAPIKey string `json:"zerossl_api_key,omitempty"`
}

// ProxyLocation 反代路径规则，允许同一站点下多个路径指向不同后端。
type ProxyLocation struct {
	Path                string                     `json:"path"`
	ForwardScheme       string                     `json:"forward_scheme,omitempty"`
	ForwardHost         string                     `json:"forward_host"`
	ForwardPort         int                        `json:"forward_port"`
	ForwardPath         string                     `json:"forward_path,omitempty"` // 目标路径重写，如 /B 表示 /A → /B
	Backend             string                     `json:"backend,omitempty"`      // 计算字段: scheme://host:port[/path]
	Upstreams           []ProxyUpstream            `json:"upstreams,omitempty"`
	LoadBalancingPolicy string                     `json:"load_balancing_policy,omitempty"`
	ReverseProxyMode    string                     `json:"reverse_proxy_mode,omitempty"` // inherit | custom
	ReverseProxy        ReverseProxyAdvancedConfig `json:"reverse_proxy,omitempty"`
}

type ProxyUpstream struct {
	ForwardScheme string `json:"forward_scheme,omitempty"`
	ForwardHost   string `json:"forward_host"`
	ForwardPort   int    `json:"forward_port"`
	Weight        int    `json:"weight,omitempty"`
	Backend       string `json:"backend,omitempty"`
}

// Site 站点条目。
type Site struct {
	CreatedOn                  string                     `json:"created_on,omitempty"`
	ModifiedOn                 string                     `json:"modified_on,omitempty"`
	Name                       string                     `json:"name"`
	ServiceName                string                     `json:"service_name,omitempty"`
	Kind                       string                     `json:"kind,omitempty"` // proxy | static | redirection | dead
	Domain                     string                     `json:"domain"`
	Path                       string                     `json:"path,omitempty"`
	Backend                    string                     `json:"backend"`
	Upstreams                  []ProxyUpstream            `json:"upstreams,omitempty"`
	LoadBalancingPolicy        string                     `json:"load_balancing_policy,omitempty"`
	Locations                  []ProxyLocation            `json:"locations,omitempty"`
	RedirectURL                string                     `json:"redirect_url,omitempty"`
	RedirectCode               int                        `json:"redirect_code,omitempty"`
	PreservePath               bool                       `json:"preserve_path,omitempty"`
	RootRedirectPath           string                     `json:"root_redirect_path,omitempty"`
	RootRedirectCode           int                        `json:"root_redirect_code,omitempty"`
	RootPath                   string                     `json:"root_path,omitempty"`
	StaticMode                 string                     `json:"static_mode,omitempty"` // static | spa
	IndexFile                  string                     `json:"index_file,omitempty"`
	DirectoryBrowsing          bool                       `json:"directory_browsing,omitempty"`
	Headers                    string                     `json:"headers,omitempty"`
	AccessListID               int                        `json:"access_list_id,omitempty"`
	Wildcard                   bool                       `json:"wildcard,omitempty"`
	NoTLS                      bool                       `json:"no_tls,omitempty"`           // true = 仅 HTTP，不申请证书
	ChallengePref              string                     `json:"challenge_pref,omitempty"`   // "http" | "dns"，默认 http
	CredentialID               string                     `json:"credential_id,omitempty"`    // DNS-01 或 wildcard 必填
	CertificateMode            string                     `json:"certificate_mode,omitempty"` // auto = 由 Caddy 为每个域名自动管理证书
	CertificateBindings        []CertificateBinding       `json:"certificate_bindings,omitempty"`
	Issuer                     IssuerConfig               `json:"issuer,omitempty"`
	CustomCertFile             string                     `json:"custom_cert_file,omitempty"`
	CustomKeyFile              string                     `json:"custom_key_file,omitempty"`
	ForwardAuth                ForwardAuthConfig          `json:"forward_auth,omitempty"`
	WAF                        WAFConfig                  `json:"waf,omitempty"`
	HSTSEnabled                bool                       `json:"hsts_enabled,omitempty"`
	HSTSSubdomains             bool                       `json:"hsts_subdomains,omitempty"`
	TrustForwardedProto        bool                       `json:"trust_forwarded_proto,omitempty"`
	UpstreamInsecureSkipVerify bool                       `json:"upstream_insecure_skip_verify,omitempty"`
	ReverseProxy               ReverseProxyAdvancedConfig `json:"reverse_proxy,omitempty"`
	Response                   ResponseOptimizationConfig `json:"response,omitempty"`
	AccessLog                  AccessLogConfig            `json:"access_log,omitempty"`
	ErrorHandling              ErrorHandlingConfig        `json:"error_handling,omitempty"`
	Disabled                   bool                       `json:"disabled,omitempty"`
	LastError                  string                     `json:"last_error,omitempty"`
	LastErrorAt                time.Time                  `json:"last_error_at,omitempty"`
}

type ResponseOptimizationConfig struct {
	CompressionEnabled     bool   `json:"compression_enabled,omitempty"`
	CacheControlEnabled    bool   `json:"cache_control_enabled,omitempty"`
	CacheControlValue      string `json:"cache_control_value,omitempty"`
	SecurityHeadersEnabled bool   `json:"security_headers_enabled,omitempty"`
	PolicyTemplateID       int    `json:"policy_template_id,omitempty"`
}

type AccessLogConfig struct {
	Enabled      bool   `json:"enabled,omitempty"`
	Format       string `json:"format,omitempty"`
	OutputFile   string `json:"output_file,omitempty"`
	RollSize     string `json:"roll_size,omitempty"`
	RollKeep     int    `json:"roll_keep,omitempty"`
	RollKeepDays int    `json:"roll_keep_days,omitempty"`
}

type ErrorHandlingConfig struct {
	Enabled    bool `json:"enabled,omitempty"`
	TemplateID int  `json:"template_id,omitempty"`
}

type ErrorResponseTemplate struct {
	ID          int                 `json:"id"`
	CreatedOn   string              `json:"created_on,omitempty"`
	ModifiedOn  string              `json:"modified_on,omitempty"`
	OwnerUserID int                 `json:"owner_user_id,omitempty"`
	Name        string              `json:"name"`
	Description string              `json:"description,omitempty"`
	Enabled     bool                `json:"enabled"`
	StaticRoot  string              `json:"static_root,omitempty"`
	Rules       []ErrorResponseRule `json:"rules,omitempty"`
	Meta        map[string]any      `json:"meta,omitempty"`
	HostCount   int                 `json:"host_count,omitempty"`
	Owner       npmUser             `json:"owner,omitempty"`
}

type HeaderPolicyTemplate struct {
	ID          int               `json:"id"`
	CreatedOn   string            `json:"created_on,omitempty"`
	ModifiedOn  string            `json:"modified_on,omitempty"`
	OwnerUserID int               `json:"owner_user_id,omitempty"`
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Category    string            `json:"category,omitempty"`
	Enabled     bool              `json:"enabled"`
	Builtin     bool              `json:"builtin,omitempty"`
	Headers     []ProxyHeaderRule `json:"headers,omitempty"`
	Meta        map[string]any    `json:"meta,omitempty"`
	HostCount   int               `json:"host_count,omitempty"`
	Owner       npmUser           `json:"owner,omitempty"`
}

type ErrorResponseRule struct {
	ID           int      `json:"id,omitempty"`
	Statuses     []string `json:"statuses,omitempty"`
	Action       string   `json:"action"`
	StaticFile   string   `json:"static_file,omitempty"`
	RedirectURL  string   `json:"redirect_url,omitempty"`
	RedirectCode int      `json:"redirect_code,omitempty"`
	Upstream     string   `json:"upstream,omitempty"`
	Body         string   `json:"body,omitempty"`
}

type ReverseProxyAdvancedConfig struct {
	HealthCheck  ReverseProxyHealthCheckConfig  `json:"health_check,omitempty"`
	Retry        ReverseProxyRetryConfig        `json:"retry,omitempty"`
	Headers      ReverseProxyHeadersConfig      `json:"headers,omitempty"`
	Transport    ReverseProxyTransportConfig    `json:"transport,omitempty"`
	Interception ReverseProxyInterceptionConfig `json:"interception,omitempty"`
}

type ReverseProxyHealthCheckConfig struct {
	Enabled         bool   `json:"enabled,omitempty"`
	URI             string `json:"uri,omitempty"`
	Interval        string `json:"interval,omitempty"`
	Timeout         string `json:"timeout,omitempty"`
	Status          string `json:"status,omitempty"`
	PassiveEnabled  bool   `json:"passive_enabled,omitempty"`
	FailDuration    string `json:"fail_duration,omitempty"`
	MaxFails        int    `json:"max_fails,omitempty"`
	UnhealthyStatus string `json:"unhealthy_status,omitempty"`
}

type ReverseProxyRetryConfig struct {
	Enabled     bool   `json:"enabled,omitempty"`
	TryDuration string `json:"try_duration,omitempty"`
	TryInterval string `json:"try_interval,omitempty"`
	Retries     int    `json:"retries,omitempty"`
	Methods     string `json:"methods,omitempty"`
}

type ProxyHeaderRule struct {
	Action string `json:"action,omitempty"`
	Name   string `json:"name,omitempty"`
	Value  string `json:"value,omitempty"`
}

type ReverseProxyHeadersConfig struct {
	HostMode  string            `json:"host_mode,omitempty"`
	HostValue string            `json:"host_value,omitempty"`
	Request   []ProxyHeaderRule `json:"request,omitempty"`
	Response  []ProxyHeaderRule `json:"response,omitempty"`
}

type ReverseProxyTransportConfig struct {
	Protocol              string `json:"protocol,omitempty"`
	TLSServerName         string `json:"tls_server_name,omitempty"`
	TLSInsecureSkipVerify bool   `json:"tls_insecure_skip_verify,omitempty"`
	DialTimeout           string `json:"dial_timeout,omitempty"`
	ResponseHeaderTimeout string `json:"response_header_timeout,omitempty"`
	ReadTimeout           string `json:"read_timeout,omitempty"`
	WriteTimeout          string `json:"write_timeout,omitempty"`
}

type ReverseProxyInterceptionConfig struct {
	Enabled bool                           `json:"enabled,omitempty"`
	Rules   []ReverseProxyInterceptionRule `json:"rules,omitempty"`
}

type ReverseProxyInterceptionRule struct {
	ID           int               `json:"id,omitempty"`
	Statuses     []string          `json:"statuses,omitempty"`
	HeaderName   string            `json:"header_name,omitempty"`
	HeaderValue  string            `json:"header_value,omitempty"`
	Action       string            `json:"action,omitempty"`
	TemplateID   int               `json:"template_id,omitempty"`
	RedirectURL  string            `json:"redirect_url,omitempty"`
	RedirectCode int               `json:"redirect_code,omitempty"`
	StatusCode   int               `json:"status_code,omitempty"`
	Body         string            `json:"body,omitempty"`
	Headers      []ProxyHeaderRule `json:"headers,omitempty"`
}

type ForwardAuthConfig struct {
	Enabled     bool     `json:"enabled,omitempty"`
	Provider    string   `json:"provider,omitempty"`
	Upstream    string   `json:"upstream,omitempty"`
	URI         string   `json:"uri,omitempty"`
	CopyHeaders []string `json:"copy_headers,omitempty"`
	UseGlobal   bool     `json:"use_global,omitempty"`
}

type WAFConfig struct {
	Enabled bool   `json:"enabled,omitempty"`
	Mode    string `json:"mode,omitempty"` // "detection_only" 观察 | "on" 拦截
}

func normalizeWAFConfig(cfg WAFConfig) WAFConfig {
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	switch mode {
	case "on":
		cfg.Mode = "on"
	default:
		cfg.Mode = "detection_only"
	}
	return cfg
}

func siteSupportsWAF(s Site) bool {
	kind := strings.TrimSpace(s.Kind)
	return kind == "" || kind == "proxy" || kind == "static"
}

type AutheliaConfig struct {
	Enabled     bool     `json:"enabled"`
	Upstream    string   `json:"upstream"`
	URI         string   `json:"uri"`
	CopyHeaders []string `json:"copy_headers"`
	FailOpen    bool     `json:"fail_open"`
	LoginURL    string   `json:"login_url"`
}

type SystemSettings struct {
	ACMEContactEmail string `json:"acme_contact_email"`
	// ObservabilityAlerts 是观测告警阈值配置，详见 settings.go。
	ObservabilityAlerts AlertThresholds `json:"observability_alerts"`
}

type AuthentikConfig struct {
	Enabled     bool     `json:"enabled"`
	Upstream    string   `json:"upstream"`
	URI         string   `json:"uri"`
	CopyHeaders []string `json:"copy_headers"`
}

type ForwardAuthGlobalConfig struct {
	Provider    string
	Enabled     bool
	Upstream    string
	URI         string
	CopyHeaders []string
	FailOpen    bool
	LoginURL    string
}

type forwardAuthProviderSpec struct {
	ID                string
	DisplayName       string
	DefaultUpstream   string
	DefaultURI        string
	DefaultCopyHeader []string
	SupportsFailOpen  bool
	SupportsLoginURL  bool
}

var defaultForwardAuthCopyHeaders = []string{"Remote-User", "Remote-Groups", "Remote-Email", "Remote-Name"}
var defaultAuthentikCopyHeaders = []string{"X-authentik-username", "X-authentik-groups", "X-authentik-email", "X-authentik-name", "X-authentik-uid", "X-authentik-jwt", "X-authentik-meta-jwks", "X-authentik-meta-outpost", "X-authentik-meta-provider", "X-authentik-meta-app", "X-authentik-meta-version"}
var forwardAuthProviderSpecs = map[string]forwardAuthProviderSpec{
	"authelia": {
		ID:                "authelia",
		DisplayName:       "Authelia",
		DefaultUpstream:   "http://authelia:9091",
		DefaultURI:        "/api/authz/forward-auth",
		DefaultCopyHeader: defaultForwardAuthCopyHeaders,
		SupportsFailOpen:  true,
		SupportsLoginURL:  true,
	},
	"authentik": {
		ID:                "authentik",
		DisplayName:       "authentik",
		DefaultUpstream:   "http://authentik-server:9000",
		DefaultURI:        "/outpost.goauthentik.io/auth/caddy",
		DefaultCopyHeader: defaultAuthentikCopyHeaders,
	},
}

var headerNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
var reverseProxyStatusRe = regexp.MustCompile(`^[1-5][0-9]{2}$`)
var accessLogRollSizeRe = regexp.MustCompile(`^[1-9][0-9]*(B|KB|MB|GB|KiB|MiB|GiB)?$`)

type CertificateBinding struct {
	Domain            string       `json:"domain"`
	CertificateID     int          `json:"certificate_id,omitempty"`
	CertificateDomain string       `json:"certificate_domain,omitempty"`
	Mode              string       `json:"mode,omitempty"` // auto | selected
	ChallengePref     string       `json:"challenge_pref,omitempty"`
	CredentialID      string       `json:"credential_id,omitempty"`
	Issuer            IssuerConfig `json:"issuer,omitempty"`
	Provider          string       `json:"provider,omitempty"`
	NiceName          string       `json:"nice_name,omitempty"`
	LastError         string       `json:"last_error,omitempty"`
	LastErrorAt       time.Time    `json:"last_error_at,omitempty"`
}

// placeholderMeta 通配符占位 site 的元数据。
type placeholderMeta struct {
	Domain       string       `json:"domain"`        // 形如 *.example.com
	CredentialID string       `json:"credential_id"` // 申请此通配符所用凭据
	Issuer       IssuerConfig `json:"issuer,omitempty"`
	Disabled     bool         `json:"disabled,omitempty"` // true = 仅保留备份元数据，不参与 Caddy 自动化配置
	LastError    string       `json:"last_error,omitempty"`
	LastErrorAt  time.Time    `json:"last_error_at,omitempty"`
	CreatedOn    string       `json:"created_on,omitempty"`
	ModifiedOn   string       `json:"modified_on,omitempty"`
}

type CertOverview struct {
	Domain         string       `json:"domain"`
	CreatedOn      string       `json:"created_on,omitempty"`
	ModifiedOn     string       `json:"modified_on,omitempty"`
	IsWildcard     bool         `json:"is_wildcard"`
	Status         string       `json:"status"` // issued | pending | expiring | expired | failed | disabled
	Issued         bool         `json:"issued"`
	Provider       string       `json:"provider,omitempty"`
	Issuer         string       `json:"issuer,omitempty"`
	NotAfter       time.Time    `json:"not_after,omitempty"`
	DaysLeft       int          `json:"days_left"`
	SignMethod     string       `json:"sign_method"` // HTTP-01 | DNS-01
	CredentialID   string       `json:"credential_id,omitempty"`
	CredentialName string       `json:"credential_name,omitempty"`
	LinkedSites    []string     `json:"linked_sites,omitempty"`
	LastError      string       `json:"last_error,omitempty"`
	LastErrorAt    time.Time    `json:"last_error_at,omitempty"`
	IssuerConfig   IssuerConfig `json:"-"`
}

type certRequestConfig struct {
	Provider     string
	SignMethod   string
	CredentialID string
	Issuer       IssuerConfig
}

type certSAN struct {
	NotAfter  time.Time
	NotBefore time.Time
	Issuer    string
	Provider  string
}

var nameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
var idRe = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-sync" {
		if err := startupMigrate(); err != nil {
			log.Fatalf("startup migrate: %v", err)
		}
		return
	}

	applyEnvOverrides()

	for _, d := range []string{sitesDir, accessLogDir, errorPagesDir, wafAuditDir, filepath.Dir(legacyAcmeFile), filepath.Dir(logFile), filepath.Dir(layer4ConfPath), filepath.Dir(dynamicDNSConfPath)} {
		if err := os.MkdirAll(d, 0755); err != nil {
			log.Fatalf("mkdir %s: %v", d, err)
		}
	}
	if err := startupMigrate(); err != nil {
		log.Printf("warn: startup migrate failed: %v", err)
	}

	mux := newAPIMux()

	log.Printf("caddy-api listening on %s", listen)
	go listenCaddyLogs()
	go listenDDNSLogs()
	go runDynamicDNSStatusLoop()
	go runDomainMonitorLoop()
	// 观测告警巡检：定期评估运行观测数据，异常时推送通知。
	go runObservabilityAlertLoop()
	log.Fatal(http.ListenAndServe(listen, mux))
}

// newAPIMux 创建并注册全部 HTTP 路由。
func newAPIMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/sites", listSites)
	mux.HandleFunc("/sites/", siteHandler)
	mux.HandleFunc("/credentials", credentialsHandler)
	mux.HandleFunc("/credentials/", credentialItemHandler)
	mux.HandleFunc("/notifications/channels", notificationChannelsHandler)
	mux.HandleFunc("/notifications/channels/", notificationChannelItemHandler)
	mux.HandleFunc("/certs", certsHandler)
	mux.HandleFunc("/certs/reissue", certReissueHandler)
	mux.HandleFunc("/certs/delete", certDeleteHandler)
	mux.HandleFunc("/probe", probeHandler)
	mux.HandleFunc("/reload", reloadHandler)
	mux.HandleFunc("/logs", logsHandler)
	mux.HandleFunc("/", npmHealthHandler)
	mux.HandleFunc("/reports/hosts", npmHostReportHandler)
	mux.HandleFunc("/caddy/proxy-hosts", npmProxyHostsHandler)
	mux.HandleFunc("/caddy/proxy-hosts/health-check/test", npmHealthCheckTestHandler)
	mux.HandleFunc("/caddy/proxy-hosts/", npmProxyHostItemHandler)
	mux.HandleFunc("/caddy/static-hosts", npmStaticHostsHandler)
	mux.HandleFunc("/caddy/static-hosts/", npmStaticHostItemHandler)
	mux.HandleFunc("/caddy/settings/forward-auth/", npmForwardAuthSettingsHandler)
	mux.HandleFunc("/caddy/settings/authelia", npmAutheliaSettingsHandler)
	mux.HandleFunc("/caddy/settings/authentik", npmAuthentikSettingsHandler)
	mux.HandleFunc("/caddy/settings", settingsHandler)
	mux.HandleFunc("/caddy/waf/audit", wafAuditHandler)
	mux.HandleFunc("/caddy/certificates", npmCertificatesHandler)
	mux.HandleFunc("/caddy/certificates/authorities", npmCertificateAuthoritiesHandler)
	mux.HandleFunc("/caddy/certificates/dns-providers", npmDNSProvidersHandler)
	mux.HandleFunc("/caddy/providers", npmProvidersHandler)
	mux.HandleFunc("/caddy/certificates/test-http", npmTestHTTPCertificateHandler)
	mux.HandleFunc("/caddy/certificates/validate", npmValidateCertificateHandler)
	mux.HandleFunc("/caddy/certificates/", npmCertificateItemHandler)
	mux.HandleFunc("/caddy/access-lists", npmAccessListsHandler)
	mux.HandleFunc("/caddy/access-lists/", npmAccessListItemHandler)
	mux.HandleFunc("/caddy/wake-devices", npmWakeDevicesHandler)
	mux.HandleFunc("/caddy/wake-devices/", npmWakeDeviceItemHandler)
	mux.HandleFunc("/caddy/redirection-hosts", npmRedirectionHostsHandler)
	mux.HandleFunc("/caddy/redirection-hosts/", npmRedirectionHostItemHandler)
	mux.HandleFunc("/caddy/dead-hosts", npmDeadHostsHandler)
	mux.HandleFunc("/caddy/dead-hosts/", npmDeadHostItemHandler)
	mux.HandleFunc("/caddy/streams", npmStreamsHandler)
	mux.HandleFunc("/caddy/streams/", npmStreamItemHandler)
	mux.HandleFunc("/caddy/dynamic-dns", npmDynamicDNSHandler)
	mux.HandleFunc("/caddy/dynamic-dns/", npmDynamicDNSItemHandler)
	mux.HandleFunc("/caddy/domain-monitor", npmDomainMonitorsHandler)
	mux.HandleFunc("/caddy/domain-monitor/", npmDomainMonitorItemHandler)
	mux.HandleFunc("/caddy/error-response-templates", errorResponseTemplatesHandler)
	mux.HandleFunc("/caddy/error-response-templates/", errorResponseTemplateItemHandler)
	mux.HandleFunc("/caddy/header-policy-templates", headerPolicyTemplatesHandler)
	mux.HandleFunc("/caddy/header-policy-templates/", headerPolicyTemplateItemHandler)
	mux.HandleFunc("/caddy/observability", observabilityHandler)
	mux.HandleFunc("/caddy/observability/alerts", alertThresholdsHandler)
	mux.HandleFunc("/caddy/notifications/channels", notificationChannelsHandler)
	mux.HandleFunc("/caddy/notifications/channels/", notificationChannelItemHandler)
	mux.HandleFunc("/nginx/proxy-hosts", npmProxyHostsHandler)
	mux.HandleFunc("/nginx/proxy-hosts/health-check/test", npmHealthCheckTestHandler)
	mux.HandleFunc("/nginx/proxy-hosts/", npmProxyHostItemHandler)
	mux.HandleFunc("/nginx/static-hosts", npmStaticHostsHandler)
	mux.HandleFunc("/nginx/static-hosts/", npmStaticHostItemHandler)
	mux.HandleFunc("/nginx/settings/forward-auth/", npmForwardAuthSettingsHandler)
	mux.HandleFunc("/nginx/settings/authelia", npmAutheliaSettingsHandler)
	mux.HandleFunc("/nginx/settings/authentik", npmAuthentikSettingsHandler)
	mux.HandleFunc("/nginx/certificates", npmCertificatesHandler)
	mux.HandleFunc("/nginx/certificates/authorities", npmCertificateAuthoritiesHandler)
	mux.HandleFunc("/nginx/certificates/dns-providers", npmDNSProvidersHandler)
	mux.HandleFunc("/nginx/providers", npmProvidersHandler)
	mux.HandleFunc("/nginx/certificates/test-http", npmTestHTTPCertificateHandler)
	mux.HandleFunc("/nginx/certificates/validate", npmValidateCertificateHandler)
	mux.HandleFunc("/nginx/certificates/", npmCertificateItemHandler)
	mux.HandleFunc("/audit-log/", npmAuditLogItemHandler)
	mux.HandleFunc("/nginx/access-lists", npmAccessListsHandler)
	mux.HandleFunc("/nginx/access-lists/", npmAccessListItemHandler)
	mux.HandleFunc("/nginx/wake-devices", npmWakeDevicesHandler)
	mux.HandleFunc("/nginx/wake-devices/", npmWakeDeviceItemHandler)
	mux.HandleFunc("/nginx/redirection-hosts", npmRedirectionHostsHandler)
	mux.HandleFunc("/nginx/redirection-hosts/", npmRedirectionHostItemHandler)
	mux.HandleFunc("/nginx/dead-hosts", npmDeadHostsHandler)
	mux.HandleFunc("/nginx/dead-hosts/", npmDeadHostItemHandler)
	mux.HandleFunc("/nginx/streams", npmStreamsHandler)
	mux.HandleFunc("/nginx/streams/", npmStreamItemHandler)
	mux.HandleFunc("/nginx/dynamic-dns", npmDynamicDNSHandler)
	mux.HandleFunc("/nginx/dynamic-dns/", npmDynamicDNSItemHandler)
	mux.HandleFunc("/nginx/domain-monitor", npmDomainMonitorsHandler)
	mux.HandleFunc("/nginx/domain-monitor/", npmDomainMonitorItemHandler)
	mux.HandleFunc("/nginx/error-response-templates", errorResponseTemplatesHandler)
	mux.HandleFunc("/nginx/error-response-templates/", errorResponseTemplateItemHandler)
	mux.HandleFunc("/nginx/header-policy-templates", headerPolicyTemplatesHandler)
	mux.HandleFunc("/nginx/header-policy-templates/", headerPolicyTemplateItemHandler)
	mux.HandleFunc("/nginx/observability", observabilityHandler)
	mux.HandleFunc("/nginx/observability/alerts", alertThresholdsHandler)
	mux.HandleFunc("/nginx/notifications/channels", notificationChannelsHandler)
	mux.HandleFunc("/nginx/notifications/channels/", notificationChannelItemHandler)
	mux.HandleFunc("/audit-log", npmEmptyListHandler)
	mux.HandleFunc("/version/check", npmVersionCheckHandler)
	return mux
}

func applyEnvOverrides() {
	if value := strings.TrimSpace(os.Getenv("CADDY_UI_API_LISTEN")); value != "" {
		listen = value
	}
}

// ============================================================
// 启动期迁移：legacy credentials.json + 老 acme.conf + 重新渲染所有 site .conf
// ============================================================

func startupMigrate() error {
	// 删除遗留的 global.d/acme.conf
	os.Remove(legacyAcmeFile)

	creds, err := loadCredentials()
	if err != nil {
		return fmt.Errorf("load credentials: %w", err)
	}

	// 给老站点回填 credential_id（仅 wildcard 且只有 1 条凭据时）
	if len(creds) >= 1 {
		_ = backfillSites(creds)
	}

	if err := syncStreamsConfig(); err != nil {
		return fmt.Errorf("sync streams: %w", err)
	}
	if err := syncDynamicDNSConfig(); err != nil {
		return fmt.Errorf("sync dynamic dns: %w", err)
	}
	if err := syncTrustedProxiesConf(); err != nil {
		return fmt.Errorf("sync trusted proxies: %w", err)
	}
	if err := cleanupManagedCertConflicts(); err != nil {
		return fmt.Errorf("cleanup managed cert conflicts: %w", err)
	}
	if err := cleanupLegacyExactManagedCertPlaceholders(); err != nil {
		return fmt.Errorf("cleanup legacy exact managed cert placeholders: %w", err)
	}
	if err := recoverOrphanCertificateRequests(creds); err != nil {
		return fmt.Errorf("recover orphan certificate requests: %w", err)
	}
	if backups, err := syncWildcardPlaceholders(creds); err != nil {
		restoreBackups(backups)
		return fmt.Errorf("sync wildcard placeholders: %w", err)
	}

	// 用最新凭据全量重新渲染 site .conf
	if err := renderAllSiteConfs(creds); err != nil {
		return err
	}
	// 渲染完成后再巡检健康检查配置，把配错的情况写进日志（不阻塞启动）。
	auditSiteHealthChecks()
	// 日志体积异常同样需要提示，否则会持续拖慢观测读取。
	warnIfLogFileTooLarge()
	return nil
}

func backfillSites(creds []Credential) error {
	dnsCreds := dnsCredentials(creds)
	entries, err := os.ReadDir(sitesDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), metaSuffix) {
			continue
		}
		baseName := strings.TrimSuffix(e.Name(), metaSuffix)
		if strings.HasPrefix(baseName, managedCertPrefix) {
			continue
		}
		metaPath := filepath.Join(sitesDir, e.Name())
		data, err := os.ReadFile(metaPath)
		if err != nil {
			continue
		}
		var s Site
		if json.Unmarshal(data, &s) != nil {
			continue
		}
		changed := false
		if s.Wildcard && s.CredentialID == "" && len(dnsCreds) == 1 {
			s.CredentialID = dnsCreds[0].ID
			s.ChallengePref = "dns"
			changed = true
		}
		if changed {
			out, _ := json.MarshalIndent(s, "", "  ")
			os.WriteFile(metaPath, out, 0644)
		}
	}
	// 同样给占位文件回填 credential_id
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), metaSuffix) {
			continue
		}
		baseName := strings.TrimSuffix(e.Name(), metaSuffix)
		if !strings.HasPrefix(baseName, managedCertPrefix) {
			continue
		}
		metaPath := filepath.Join(sitesDir, e.Name())
		data, err := os.ReadFile(metaPath)
		if err != nil {
			continue
		}
		var p placeholderMeta
		if json.Unmarshal(data, &p) != nil {
			continue
		}
		if p.CredentialID == "" && len(dnsCreds) == 1 {
			p.CredentialID = dnsCreds[0].ID
			out, _ := json.MarshalIndent(p, "", "  ")
			os.WriteFile(metaPath, out, 0644)
		}
	}
	return nil
}

// ============================================================
// 凭据
// ============================================================

func loadCredentials() ([]Credential, error) {
	data, err := os.ReadFile(credentialPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var creds []Credential
		if err := json.Unmarshal(data, &creds); err != nil {
			return nil, err
		}
		fallback := timestampFromFile(credentialPath)
		for i := range creds {
			stampCredential(&creds[i], fallback, false)
		}
		return creds, nil
	}
	// 旧格式（单对象），迁移
	var legacy Credential
	if err := json.Unmarshal(data, &legacy); err != nil {
		return nil, err
	}
	if legacy.Provider == "" {
		return nil, nil
	}
	legacy.ID = newCredID()
	legacy.Name = "默认凭据"
	stampCredential(&legacy, timestampFromFile(credentialPath), true)
	creds := []Credential{legacy}
	if err := saveCredentials(creds); err != nil {
		log.Printf("warn: migrate credentials.json: %v", err)
	}
	return creds, nil
}

func saveCredentials(creds []Credential) error {
	if creds == nil {
		creds = []Credential{}
	}
	data, _ := json.MarshalIndent(creds, "", "  ")
	return os.WriteFile(credentialPath, data, 0600)
}

func stampCredential(c *Credential, fallback string, touchModified bool) {
	stampCreatedModified(&c.CreatedOn, &c.ModifiedOn, fallback, touchModified)
}

func findCredential(id string, creds []Credential) (Credential, bool) {
	for _, c := range creds {
		if c.ID == id {
			return c, true
		}
	}
	return Credential{}, false
}

// credContentEqual 比较两条凭据的提供商与全部字段，字段定义见 providers.go。
func credContentEqual(a, b Credential) bool {
	return credContentEqualBySpec(a, b)
}

// isDNSCredentialProvider 是否可作为 DNS（ACME DNS-01）凭据。
func isDNSCredentialProvider(provider string) bool {
	return providerIsDNSCredential(provider)
}

// dnsProviderDisplayName 展示名，未知 provider 原样返回。
func dnsProviderDisplayName(provider string) string {
	return providerDisplayName(provider)
}

func dnsProviderForCredentialID(credentialID string, creds []Credential) string {
	if cred, ok := findCredential(strings.TrimSpace(credentialID), creds); ok {
		return dnsProviderDisplayName(cred.Provider)
	}
	return ""
}

func dnsCredentials(creds []Credential) []Credential {
	out := []Credential{}
	for _, cred := range creds {
		if isDNSCredentialProvider(cred.Provider) {
			out = append(out, cred)
		}
	}
	return out
}

func credentialHasSecret(c Credential) bool {
	for _, f := range credentialFields(c.Provider) {
		if strings.TrimSpace(credentialSecretValue(c, f.Key)) != "" {
			return true
		}
	}
	// 未知 provider 或历史遗留字段：保持原有「任一字段非空即为有密钥」的判断。
	return c.AliyunKey != "" || c.AliyunSecret != "" || c.CFToken != "" || c.DNSPodToken != "" || c.HEAPIKey != "" || c.DigitalPlatAPIKey != "" || c.DNSHEAPIKey != "" || c.DNSHEAPISecret != ""
}

func newCredID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func validateCredential(c Credential) error {
	if strings.TrimSpace(c.Name) == "" {
		return errors.New("凭据名称不能为空")
	}
	return validateCredentialSecret(c)
}

func validateCredentialSecret(c Credential) error {
	return validateCredentialSecretBySpec(c)
}

type certificateAuthority struct {
	ID          string
	Name        string
	CADirectory string
	NeedsURL    bool
	SupportsEAB bool
	Internal    bool
}

var certificateAuthorities = map[string]certificateAuthority{
	"auto": {
		ID:   "auto",
		Name: "Caddy 自动",
	},
	"letsencrypt": {
		ID:          "letsencrypt",
		Name:        "Let's Encrypt",
		CADirectory: "https://acme-v02.api.letsencrypt.org/directory",
	},
	"letsencrypt-staging": {
		ID:          "letsencrypt-staging",
		Name:        "Let's Encrypt Staging",
		CADirectory: "https://acme-staging-v02.api.letsencrypt.org/directory",
	},
	"zerossl": {
		ID:          "zerossl",
		Name:        "ZeroSSL",
		CADirectory: "https://acme.zerossl.com/v2/DV90",
		SupportsEAB: true,
	},
	"google": {
		ID:          "google",
		Name:        "Google Trust Services",
		CADirectory: "https://dv.acme-v02.api.pki.goog/directory",
		SupportsEAB: true,
	},
	"custom": {
		ID:          "custom",
		Name:        "自定义 ACME",
		NeedsURL:    true,
		SupportsEAB: true,
	},
	"internal": {
		ID:       "internal",
		Name:     "Caddy Internal",
		Internal: true,
	},
}

func normalizeIssuerConfig(in IssuerConfig) (IssuerConfig, error) {
	provider := strings.TrimSpace(in.Provider)
	if provider == "" {
		provider = "auto"
	}
	spec, ok := certificateAuthorities[provider]
	if !ok {
		return IssuerConfig{}, fmt.Errorf("不支持的签发机构：%s", provider)
	}
	out := IssuerConfig{
		Provider:      provider,
		CADirectory:   strings.TrimSpace(in.CADirectory),
		EABKeyID:      strings.TrimSpace(in.EABKeyID),
		EABMACKey:     strings.TrimSpace(in.EABMACKey),
		ZeroSSLAPIKey: strings.TrimSpace(in.ZeroSSLAPIKey),
	}
	if spec.Internal {
		return out, nil
	}
	if provider == "auto" {
		out.CADirectory = ""
		out.EABKeyID = ""
		out.EABMACKey = ""
		out.ZeroSSLAPIKey = ""
		return out, nil
	}
	if !spec.NeedsURL {
		out.CADirectory = spec.CADirectory
	}
	if spec.NeedsURL && out.CADirectory == "" {
		return IssuerConfig{}, errors.New("自定义 ACME 需要填写 Directory URL")
	}
	if out.EABKeyID != "" && out.EABMACKey == "" || out.EABMACKey != "" && out.EABKeyID == "" {
		return IssuerConfig{}, errors.New("EAB Key ID 和 EAB MAC Key 必须同时填写")
	}
	if provider == "google" && (out.EABKeyID == "" || out.EABMACKey == "") {
		return IssuerConfig{}, errors.New("Google Trust Services 需要 Google Cloud 项目生成的 EAB，无法无凭据静默申请")
	}
	return out, nil
}

func issuerFromNPM(provider string, meta map[string]any) (IssuerConfig, error) {
	if provider == "" {
		provider = "auto"
	}
	cfg := IssuerConfig{Provider: provider}
	if meta != nil {
		if v := metaString(meta, "issuer_provider", "issuerProvider"); v != "" {
			cfg.Provider = v
		}
		if v := metaString(meta, "ca_directory", "caDirectory"); v != "" {
			cfg.CADirectory = v
		}
		if v := metaString(meta, "acme_ca", "acmeCa"); v != "" && cfg.CADirectory == "" {
			cfg.CADirectory = v
		}
		if v := metaString(meta, "eab_key_id", "eabKeyId"); v != "" {
			cfg.EABKeyID = v
		}
		if v := metaString(meta, "eab_mac_key", "eabMacKey"); v != "" {
			cfg.EABMACKey = v
		}
		if v := metaString(meta, "zerossl_api_key", "zerosslApiKey"); v != "" {
			cfg.ZeroSSLAPIKey = v
		}
	}
	if saved, ok := loadSavedIssuerConfig(cfg.Provider); ok {
		if cfg.CADirectory == "" {
			cfg.CADirectory = saved.CADirectory
		}
		if cfg.EABKeyID == "" {
			cfg.EABKeyID = saved.EABKeyID
		}
		if cfg.EABMACKey == "" {
			cfg.EABMACKey = saved.EABMACKey
		}
		if cfg.ZeroSSLAPIKey == "" {
			cfg.ZeroSSLAPIKey = saved.ZeroSSLAPIKey
		}
	}
	return normalizeIssuerConfig(cfg)
}

func metaString(meta map[string]any, keys ...string) string {
	if meta == nil {
		return ""
	}
	for _, key := range keys {
		if v, ok := meta[key].(string); ok {
			v = strings.TrimSpace(v)
			if v != "" {
				return v
			}
		}
	}
	return ""
}

func metaBool(meta map[string]any, keys ...string) bool {
	if meta == nil {
		return false
	}
	for _, key := range keys {
		switch v := meta[key].(type) {
		case bool:
			return v
		case string:
			parsed, err := strconv.ParseBool(strings.TrimSpace(v))
			return err == nil && parsed
		}
	}
	return false
}

func loadIssuerCredentials() (map[string]IssuerConfig, error) {
	data, err := os.ReadFile(issuerCredentialPath)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]IssuerConfig{}, nil
		}
		return nil, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return map[string]IssuerConfig{}, nil
	}
	out := map[string]IssuerConfig{}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func loadSavedIssuerConfig(provider string) (IssuerConfig, bool) {
	all, err := loadIssuerCredentials()
	if err != nil {
		log.Printf("warn: load issuer credentials: %v", err)
		return IssuerConfig{}, false
	}
	cfg, ok := all[provider]
	return cfg, ok
}

func rememberIssuerConfig(cfg IssuerConfig) {
	cfg, err := normalizeIssuerConfig(cfg)
	if err != nil {
		return
	}
	if cfg.Provider == "" || cfg.Provider == "auto" || cfg.Provider == "letsencrypt" || cfg.Provider == "letsencrypt-staging" || cfg.Provider == "internal" {
		return
	}
	if cfg.EABKeyID == "" && cfg.EABMACKey == "" && cfg.ZeroSSLAPIKey == "" && cfg.Provider != "custom" {
		return
	}
	all, err := loadIssuerCredentials()
	if err != nil {
		log.Printf("warn: load issuer credentials: %v", err)
		return
	}
	all[cfg.Provider] = cfg
	data, _ := json.MarshalIndent(all, "", "  ")
	if err := os.WriteFile(issuerCredentialPath, data, 0600); err != nil {
		log.Printf("warn: save issuer credentials: %v", err)
	}
}

func issuerMeta(cfg IssuerConfig) map[string]any {
	cfg, _ = normalizeIssuerConfig(cfg)
	out := map[string]any{"issuer_provider": cfg.Provider}
	if cfg.CADirectory != "" {
		out["ca_directory"] = cfg.CADirectory
	}
	if cfg.EABKeyID != "" {
		out["eab_key_id"] = cfg.EABKeyID
	}
	if cfg.EABMACKey != "" {
		out["eab_mac_key"] = cfg.EABMACKey
	}
	if cfg.ZeroSSLAPIKey != "" {
		out["zerossl_api_key"] = cfg.ZeroSSLAPIKey
	}
	return out
}

func publicIssuerMeta(cfg IssuerConfig) map[string]any {
	meta := issuerMeta(cfg)
	cfg, _ = normalizeIssuerConfig(cfg)
	meta["name"] = certificateAuthorities[cfg.Provider].Name
	meta["supports_eab"] = certificateAuthorities[cfg.Provider].SupportsEAB
	return meta
}

func mergeMeta(base map[string]any, extra map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

// usageOfCredential 返回所有引用此凭据的反代名（用于删除阻止）
func usageOfCredential(id string) ([]string, error) {
	var out []string
	entries, err := os.ReadDir(sitesDir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), metaSuffix) {
			continue
		}
		baseName := strings.TrimSuffix(e.Name(), metaSuffix)
		if strings.HasPrefix(baseName, managedCertPrefix) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(sitesDir, e.Name()))
		if err != nil {
			continue
		}
		var s Site
		if json.Unmarshal(data, &s) != nil {
			continue
		}
		if s.CredentialID == id {
			out = append(out, s.Name)
		}
	}
	if items, err := loadNPMDynamicDNS(); err == nil {
		for _, item := range items {
			if item.CredentialID == id {
				out = append(out, "动态 DNS: "+item.Name)
			}
		}
	}
	if items, err := loadNPMDomainMonitors(); err == nil {
		for _, item := range items {
			if item.CredentialID == id {
				out = append(out, "域名监控: "+item.Name)
			}
		}
	}
	return out, nil
}

// 列表 GET + 新建 POST
func credentialsHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		creds, err := loadCredentials()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// 计算每条引用次数
		type credView struct {
			ID         string `json:"id"`
			CreatedOn  string `json:"created_on"`
			ModifiedOn string `json:"modified_on"`
			Name       string `json:"name"`
			Provider   string `json:"provider"`
			HasSecret  bool   `json:"has_secret"`
			UsageCount int    `json:"usage_count"`
		}
		out := []credView{}
		for _, c := range creds {
			usage, _ := usageOfCredential(c.ID)
			has := credentialHasSecret(c)
			out = append(out, credView{c.ID, c.CreatedOn, c.ModifiedOn, c.Name, c.Provider, has, len(usage)})
		}
		sortByModifiedOnDesc(out, func(item credView) (string, string) { return item.ModifiedOn, item.CreatedOn })
		writeJSON(w, http.StatusOK, out)
	case http.MethodPost:
		var c Credential
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		// 前端可以统一提交 secrets，历史类型化字段在这里回填。
		credentialApplySecrets(&c)
		if err := validateCredential(c); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		creds, err := loadCredentials()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		c.ID = newCredID()
		stampCredential(&c, "", true)
		creds = append(creds, c)
		if err := saveCredentials(creds); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]string{"id": c.ID})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// 单条 GET / PUT / DELETE
func credentialItemHandler(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/credentials/")
	if !idRe.MatchString(id) {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	creds, err := loadCredentials()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	idx := -1
	for i, c := range creds {
		if c.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		http.Error(w, "credential not found", http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		c := creds[idx]
		writeJSON(w, http.StatusOK, map[string]any{
			"id":                   c.ID,
			"name":                 c.Name,
			"provider":             c.Provider,
			"created_on":           c.CreatedOn,
			"modified_on":          c.ModifiedOn,
			"has_secret":           credentialHasSecret(c),
			"aliyun_key":           c.AliyunKey,
			"aliyun_secret":        c.AliyunSecret,
			"cf_token":             c.CFToken,
			"dnspod_token":         c.DNSPodToken,
			"he_api_key":           c.HEAPIKey,
			"digital_plat_api_key": c.DigitalPlatAPIKey,
			"dnshe_api_key":        c.DNSHEAPIKey,
			"dnshe_api_secret":     c.DNSHEAPISecret,
			"fields":               providerFieldViews(c.Provider),
			"secrets":              credentialSecrets(c),
		})
	case http.MethodPut:
		var c Credential
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		// 前端可以统一提交 secrets，历史类型化字段在这里回填。
		credentialApplySecrets(&c)
		c.ID = id
		c.CreatedOn = creds[idx].CreatedOn
		stampCredential(&c, "", true)
		if err := validateCredential(c); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		creds[idx] = c
		// 备份 sites + creds
		backups, err := snapshotAll()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := saveCredentials(creds); err != nil {
			restoreBackups(backups)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := renderAllSiteConfs(creds); err != nil {
			restoreBackups(backups)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := validateAndReloadCaddy(); err != nil {
			restoreBackups(backups)
			http.Error(w, "reload failed: "+err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case http.MethodDelete:
		usage, err := usageOfCredential(id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if len(usage) > 0 {
			http.Error(w, fmt.Sprintf("仍有配置引用此凭据：%s", strings.Join(usage, ", ")), http.StatusBadRequest)
			return
		}
		creds = append(creds[:idx], creds[idx+1:]...)
		backups, _ := snapshotAll()
		if err := saveCredentials(creds); err != nil {
			restoreBackups(backups)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := renderAllSiteConfs(creds); err != nil {
			restoreBackups(backups)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := validateAndReloadCaddy(); err != nil {
			restoreBackups(backups)
			http.Error(w, "reload failed: "+err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// ============================================================
// Site
// ============================================================

func listSites(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	entries, err := os.ReadDir(sitesDir)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sites := []Site{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), metaSuffix) {
			continue
		}
		baseName := strings.TrimSuffix(e.Name(), metaSuffix)
		if strings.HasPrefix(baseName, managedCertPrefix) {
			continue
		}
		metaPath := filepath.Join(sitesDir, e.Name())
		data, err := os.ReadFile(metaPath)
		if err != nil {
			continue
		}
		var s Site
		if json.Unmarshal(data, &s) != nil {
			continue
		}
		s.CreatedOn, s.ModifiedOn = normalizePersistentTimestamps(s.CreatedOn, s.ModifiedOn, metaPath)
		if s.ChallengePref == "" {
			s.ChallengePref = "http"
		}
		sites = append(sites, s)
	}
	sort.Slice(sites, func(i, j int) bool { return sites[i].Name < sites[j].Name })
	writeJSON(w, http.StatusOK, sites)
}

func siteHandler(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/sites/")
	if !nameRe.MatchString(name) {
		http.Error(w, "invalid name", http.StatusBadRequest)
		return
	}
	if strings.HasPrefix(name, managedCertPrefix) {
		http.Error(w, "name 不能以 __cert_ 开头", http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodPut:
		putSite(w, r, name)
	case http.MethodDelete:
		deleteSite(w, name)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func putSite(w http.ResponseWriter, r *http.Request, name string) {
	var s Site
	if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
		http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
		return
	}
	s.Name = name
	if s.ChallengePref == "" {
		s.ChallengePref = "http"
	}
	if s.Kind == "" {
		s.Kind = "proxy"
	}
	switch s.Kind {
	case "proxy":
		if err := validateSiteProxyConfig(s); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		normalizeSiteProxyConfig(&s)
	case "static":
		normalizeSiteStaticConfig(&s)
		if err := validateSiteStaticConfig(s); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	case "redirection", "dead":
	default:
		http.Error(w, "站点类型无效", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(s.Domain) == "" {
		http.Error(w, "域名不能为空", http.StatusBadRequest)
		return
	}
	if s.Kind == "proxy" && strings.TrimSpace(s.Backend) == "" {
		http.Error(w, "后端地址不能为空", http.StatusBadRequest)
		return
	}
	if s.Kind == "redirection" && strings.TrimSpace(s.RedirectURL) == "" {
		http.Error(w, "重定向目标不能为空", http.StatusBadRequest)
		return
	}
	if s.ChallengePref != "http" && s.ChallengePref != "dns" {
		http.Error(w, "challenge_pref 必须为 http 或 dns", http.StatusBadRequest)
		return
	}
	if s.Wildcard {
		s.ChallengePref = "dns" // 通配符必须 DNS-01
		if s.NoTLS {
			http.Error(w, "仅 HTTP 模式下不能勾选通配符", http.StatusBadRequest)
			return
		}
		for _, d := range splitDomains(s.Domain) {
			if _, ok := wildcardForDomain(d); !ok {
				http.Error(w, fmt.Sprintf("域名 %s 无法计算父域通配符（段数不足或本身已是通配符）", d), http.StatusBadRequest)
				return
			}
		}
	}

	creds, err := loadCredentials()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// 通配符场景：自动复用已有父域凭据
	if s.Wildcard {
		resolvedID, err := resolveWildcardCredential(s, creds)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if resolvedID != "" {
			s.CredentialID = resolvedID
		}
	}

	usesCustomCertificate := s.CustomCertFile != "" || s.CustomKeyFile != ""
	// DNS-01 或 wildcard：必须有 credential_id（no_tls / 自定义证书除外）
	if !s.NoTLS && !usesCustomCertificate && (s.ChallengePref == "dns" || s.Wildcard) && s.CredentialID == "" {
		http.Error(w, "DNS-01 / 通配符 需选择 ACME 凭据", http.StatusBadRequest)
		return
	}
	if !s.NoTLS && !usesCustomCertificate && s.CredentialID != "" {
		cred, ok := findCredential(s.CredentialID, creds)
		if !ok {
			http.Error(w, "选择的凭据不存在", http.StatusBadRequest)
			return
		}
		if (s.ChallengePref == "dns" || s.Wildcard) && !isDNSCredentialProvider(cred.Provider) {
			http.Error(w, "DNS-01 / 通配符 需选择 DNS 凭据", http.StatusBadRequest)
			return
		}
	}
	if !s.NoTLS && usesCustomCertificate {
		if s.CustomCertFile == "" || s.CustomKeyFile == "" {
			http.Error(w, "自定义证书文件不完整", http.StatusBadRequest)
			return
		}
		if _, err := os.Stat(s.CustomCertFile); err != nil {
			http.Error(w, "自定义证书文件不存在", http.StatusBadRequest)
			return
		}
		if _, err := os.Stat(s.CustomKeyFile); err != nil {
			http.Error(w, "自定义证书密钥不存在", http.StatusBadRequest)
			return
		}
	}

	if err := checkDomainConflict(splitDomains(s.Domain), name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if _, err := renderSite(s, creds); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	confPath := filepath.Join(sitesDir, name+confSuffix)
	metaPath := filepath.Join(sitesDir, name+metaSuffix)
	oldConf, _ := os.ReadFile(confPath)
	oldMeta, _ := os.ReadFile(metaPath)
	rollbackSite := func() {
		rollback(confPath, oldConf)
		rollback(metaPath, oldMeta)
		_ = renderAllSiteConfs(creds)
	}

	stampSiteForSave(&s, metaPath)
	meta, _ := json.MarshalIndent(s, "", "  ")
	if err := os.WriteFile(metaPath, meta, 0644); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := renderAllSiteConfs(creds); err != nil {
		rollbackSite()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := syncTrustedProxiesConf(); err != nil {
		rollbackSite()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	backups, err := syncWildcardPlaceholders(creds)
	if err != nil {
		restoreBackups(backups)
		rollbackSite()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := validateAndReloadCaddy(); err != nil {
		restoreBackups(backups)
		rollbackSite()
		http.Error(w, "reload failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func deleteSite(w http.ResponseWriter, name string) {
	confPath := filepath.Join(sitesDir, name+confSuffix)
	metaPath := filepath.Join(sitesDir, name+metaSuffix)
	oldConf, _ := os.ReadFile(confPath)
	oldMeta, _ := os.ReadFile(metaPath)
	os.Remove(confPath)
	os.Remove(metaPath)

	creds, _ := loadCredentials()
	if err := syncTrustedProxiesConf(); err != nil {
		rollback(confPath, oldConf)
		rollback(metaPath, oldMeta)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	backups, err := syncWildcardPlaceholders(creds)
	if err != nil {
		restoreBackups(backups)
		rollback(confPath, oldConf)
		rollback(metaPath, oldMeta)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := validateAndReloadCaddy(); err != nil {
		restoreBackups(backups)
		rollback(confPath, oldConf)
		rollback(metaPath, oldMeta)
		http.Error(w, "reload failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// 通配符自动复用：扫描其他已存在的 wildcard 反代，若它们的父通配符与本次保存相同
// → 拿那条的 credential_id；若用户也提交了 credential_id 且与已有内容不同 → 报错。
// 返回值 resolvedID：若有共享，是要采纳的凭据 ID；否则为空。
func resolveWildcardCredential(s Site, creds []Credential) (string, error) {
	parentWildcards := map[string]bool{}
	for _, d := range splitDomains(s.Domain) {
		if w, ok := wildcardForDomain(d); ok {
			parentWildcards[w] = true
		}
	}
	if len(parentWildcards) == 0 {
		return "", nil
	}

	entries, err := os.ReadDir(sitesDir)
	if err != nil {
		return "", err
	}
	// 扫描其他反代条目，看它们的 wildcard 父域是否与本次重叠
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), metaSuffix) {
			continue
		}
		baseName := strings.TrimSuffix(e.Name(), metaSuffix)
		if strings.HasPrefix(baseName, managedCertPrefix) || baseName == s.Name {
			continue
		}
		data, err := os.ReadFile(filepath.Join(sitesDir, e.Name()))
		if err != nil {
			continue
		}
		var other Site
		if json.Unmarshal(data, &other) != nil {
			continue
		}
		if !other.Wildcard {
			continue
		}
		for _, d := range splitDomains(other.Domain) {
			w, ok := wildcardForDomain(d)
			if !ok || !parentWildcards[w] {
				continue
			}
			// 找到一条共享 parent 的现有反代
			otherCred, okC := findCredential(other.CredentialID, creds)
			if !okC {
				continue
			}
			// 如果用户主动选了凭据，比对内容
			if s.CredentialID != "" && s.CredentialID != other.CredentialID {
				newCred, okN := findCredential(s.CredentialID, creds)
				if okN && !credContentEqual(newCred, otherCred) {
					return "", fmt.Errorf("父域 %s 已由反代 %s 使用凭据「%s」申请，新选凭据与其内容不一致，不能共用同一张通配符证书", w, other.Name, otherCred.Name)
				}
			}
			return other.CredentialID, nil
		}
	}
	return "", nil
}

func splitDomains(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func httpSiteAddressList(domains []string) string {
	out := make([]string, 0, len(domains))
	for _, domain := range domains {
		domain = strings.TrimSpace(domain)
		if domain == "" {
			continue
		}
		out = append(out, "http://"+domain)
	}
	return strings.Join(out, ", ")
}

func splitNPMListenDomains(s string, defaultPort int) ([]string, int, []int) {
	entries := splitDomains(s)
	domains := []string{}
	seenDomains := map[string]bool{}
	ports := []int{}
	seenPorts := map[int]bool{}
	hasDefaultAddress := false
	for _, entry := range entries {
		host, port, hasPort := splitHostListenPort(entry)
		if !hasPort {
			host = strings.TrimSpace(entry)
			hasDefaultAddress = true
		}
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		key := strings.ToLower(host)
		if !seenDomains[key] {
			seenDomains[key] = true
			domains = append(domains, host)
		}
		if hasPort && port > 0 && !seenPorts[port] {
			seenPorts[port] = true
			ports = append(ports, port)
		}
	}
	if len(ports) == 0 {
		return domains, 0, nil
	}
	if hasDefaultAddress && defaultPort > 0 {
		if !seenPorts[defaultPort] {
			ports = append([]int{defaultPort}, ports...)
		} else if ports[0] != defaultPort {
			next := []int{defaultPort}
			for _, port := range ports {
				if port != defaultPort {
					next = append(next, port)
				}
			}
			ports = next
		}
		return domains, defaultPort, ports
	}
	if len(ports) > 1 {
		return domains, ports[0], ports
	}
	if hasDefaultAddress {
		return domains, 0, ports
	}
	return domains, ports[0], nil
}

func splitHostListenPort(value string) (string, int, bool) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, ":") {
		port, err := strconv.Atoi(strings.TrimPrefix(value, ":"))
		return "", port, err == nil && port > 0
	}
	host, portText, err := net.SplitHostPort(value)
	if err == nil {
		port, _ := strconv.Atoi(portText)
		return strings.Trim(host, "[]"), port, port > 0
	}
	if idx := strings.LastIndex(value, ":"); idx > 0 && !strings.Contains(value[:idx], ":") {
		port, err := strconv.Atoi(value[idx+1:])
		if err == nil && port > 0 {
			return value[:idx], port, true
		}
	}
	return value, 0, false
}

func normalizeListenPorts(ports []int) []int {
	out := []int{}
	seen := map[int]bool{}
	for _, port := range ports {
		if port <= 0 || port > 65535 || seen[port] {
			continue
		}
		seen[port] = true
		out = append(out, port)
	}
	return out
}

func joinListenDomains(domains []string, listenPort int) string {
	clean := make([]string, 0, len(domains))
	for _, d := range domains {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if listenPort > 0 && !strings.Contains(d, ":") {
			d = fmt.Sprintf("%s:%d", d, listenPort)
		}
		clean = append(clean, d)
	}
	return strings.Join(clean, ", ")
}

func joinListenDomainsWithPorts(domains []string, listenPort int, listenPorts []int) string {
	out := []string{}
	seen := map[string]bool{}
	add := func(domain string, port int) {
		domain = strings.TrimSpace(domain)
		if domain == "" {
			return
		}
		value := domain
		if port > 0 {
			value = fmt.Sprintf("%s:%d", domain, port)
		}
		key := strings.ToLower(value)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, value)
	}
	ports := normalizeListenPorts(listenPorts)
	if len(ports) > 0 {
		if listenPort == 0 {
			for _, domain := range domains {
				host, _, ok := splitHostListenPort(domain)
				if ok {
					domain = host
				}
				add(domain, 0)
			}
		}
		for _, port := range ports {
			for _, domain := range domains {
				host, _, ok := splitHostListenPort(domain)
				if ok {
					domain = host
				}
				add(domain, port)
			}
		}
		return strings.Join(out, ", ")
	}
	if listenPort > 0 {
		for _, domain := range domains {
			host, _, ok := splitHostListenPort(domain)
			if ok {
				domain = host
			}
			add(domain, listenPort)
		}
	} else {
		for _, domain := range domains {
			add(domain, 0)
		}
	}
	return strings.Join(out, ", ")
}

func certDomainName(value string) string {
	host, _, ok := splitHostListenPort(value)
	if ok {
		return strings.TrimRight(strings.TrimSpace(host), ".")
	}
	return strings.TrimRight(strings.TrimSpace(value), ".")
}

func certDomainKey(value string) string {
	return strings.ToLower(certDomainName(value))
}

func certDomainMatchesSite(domain string, s Site) bool {
	key := certDomainKey(domain)
	for _, d := range splitDomains(s.Domain) {
		if certDomainKey(d) == key {
			return true
		}
	}
	return false
}

func listenAddressKey(value string) string {
	host, port, ok := splitHostListenPort(value)
	if ok {
		return strings.ToLower(fmt.Sprintf("%s:%d", host, port))
	}
	return strings.ToLower(strings.TrimSpace(value))
}

func listenAddressKeys(domains []string, listenPort int) []string {
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if _, _, ok := splitHostListenPort(d); ok || listenPort <= 0 {
			out = append(out, listenAddressKey(d))
			continue
		}
		out = append(out, listenAddressKey(fmt.Sprintf("%s:%d", d, listenPort)))
	}
	return out
}

func certDomainNames(values []string) []string {
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, v := range values {
		d := certDomainName(v)
		if d == "" {
			continue
		}
		key := strings.ToLower(d)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, d)
	}
	return out
}

func defaultAutheliaConfig() AutheliaConfig {
	spec := forwardAuthProviderSpecs["authelia"]
	return AutheliaConfig{
		Enabled:     false,
		Upstream:    spec.DefaultUpstream,
		URI:         spec.DefaultURI,
		CopyHeaders: append([]string{}, spec.DefaultCopyHeader...),
		FailOpen:    true,
	}
}

func defaultAuthentikConfig() AuthentikConfig {
	spec := forwardAuthProviderSpecs["authentik"]
	return AuthentikConfig{
		Enabled:     false,
		Upstream:    spec.DefaultUpstream,
		URI:         spec.DefaultURI,
		CopyHeaders: append([]string{}, spec.DefaultCopyHeader...),
	}
}

func forwardAuthProviderSpecByID(provider string) (forwardAuthProviderSpec, error) {
	provider = strings.ToLower(strings.TrimSpace(defaultString(provider, "authelia")))
	spec, ok := forwardAuthProviderSpecs[provider]
	if !ok {
		return forwardAuthProviderSpec{}, fmt.Errorf("unsupported forward_auth provider: %s", provider)
	}
	return spec, nil
}

func normalizeAutheliaConfig(cfg AutheliaConfig) (AutheliaConfig, error) {
	defaults := defaultAutheliaConfig()
	if cfg.Upstream == "" {
		cfg.Upstream = defaults.Upstream
	}
	if cfg.URI == "" {
		cfg.URI = defaults.URI
	}
	if len(cfg.CopyHeaders) == 0 {
		cfg.CopyHeaders = defaults.CopyHeaders
	}
	forwardAuth, err := normalizeForwardAuthConfig(ForwardAuthConfig{
		Enabled:     true,
		Provider:    "authelia",
		Upstream:    cfg.Upstream,
		URI:         cfg.URI,
		CopyHeaders: cfg.CopyHeaders,
	})
	if err != nil {
		return AutheliaConfig{}, err
	}
	return AutheliaConfig{
		Enabled:     cfg.Enabled,
		Upstream:    forwardAuth.Upstream,
		URI:         forwardAuth.URI,
		CopyHeaders: forwardAuth.CopyHeaders,
		FailOpen:    cfg.FailOpen,
		LoginURL:    cfg.LoginURL,
	}, nil
}

func normalizeAuthentikConfig(cfg AuthentikConfig) (AuthentikConfig, error) {
	defaults := defaultAuthentikConfig()
	if cfg.Upstream == "" {
		cfg.Upstream = defaults.Upstream
	}
	if cfg.URI == "" {
		cfg.URI = defaults.URI
	}
	if len(cfg.CopyHeaders) == 0 {
		cfg.CopyHeaders = defaults.CopyHeaders
	}
	forwardAuth, err := normalizeForwardAuthConfig(ForwardAuthConfig{
		Enabled:     true,
		Provider:    "authentik",
		Upstream:    cfg.Upstream,
		URI:         cfg.URI,
		CopyHeaders: cfg.CopyHeaders,
	})
	if err != nil {
		return AuthentikConfig{}, err
	}
	return AuthentikConfig{
		Enabled:     cfg.Enabled,
		Upstream:    forwardAuth.Upstream,
		URI:         forwardAuth.URI,
		CopyHeaders: forwardAuth.CopyHeaders,
	}, nil
}

func loadAutheliaConfig() (AutheliaConfig, error) {
	cfg := defaultAutheliaConfig()
	if err := loadJSONFile(autheliaConfigPath, &cfg); err != nil {
		return AutheliaConfig{}, err
	}
	return normalizeAutheliaConfig(cfg)
}

func saveAutheliaConfig(cfg AutheliaConfig) error {
	cfg, err := normalizeAutheliaConfig(cfg)
	if err != nil {
		return err
	}
	return saveJSONFile(autheliaConfigPath, cfg)
}

func loadAuthentikConfig() (AuthentikConfig, error) {
	cfg := defaultAuthentikConfig()
	if err := loadJSONFile(authentikConfigPath, &cfg); err != nil {
		return AuthentikConfig{}, err
	}
	return normalizeAuthentikConfig(cfg)
}

func saveAuthentikConfig(cfg AuthentikConfig) error {
	cfg, err := normalizeAuthentikConfig(cfg)
	if err != nil {
		return err
	}
	return saveJSONFile(authentikConfigPath, cfg)
}

func loadForwardAuthGlobalConfig(provider string) (ForwardAuthGlobalConfig, error) {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "", "authelia":
		cfg, err := loadAutheliaConfig()
		if err != nil {
			return ForwardAuthGlobalConfig{}, err
		}
		return ForwardAuthGlobalConfig{
			Provider:    "authelia",
			Enabled:     cfg.Enabled,
			Upstream:    cfg.Upstream,
			URI:         cfg.URI,
			CopyHeaders: cfg.CopyHeaders,
			FailOpen:    cfg.FailOpen,
			LoginURL:    cfg.LoginURL,
		}, nil
	case "authentik":
		cfg, err := loadAuthentikConfig()
		if err != nil {
			return ForwardAuthGlobalConfig{}, err
		}
		return ForwardAuthGlobalConfig{
			Provider:    "authentik",
			Enabled:     cfg.Enabled,
			Upstream:    cfg.Upstream,
			URI:         cfg.URI,
			CopyHeaders: cfg.CopyHeaders,
		}, nil
	default:
		return ForwardAuthGlobalConfig{}, fmt.Errorf("unsupported forward_auth provider: %s", provider)
	}
}

func forwardAuthUsesGlobal(cfg ForwardAuthConfig) bool {
	return cfg.UseGlobal || (cfg.Enabled && strings.TrimSpace(cfg.Upstream) == "" && strings.TrimSpace(cfg.URI) == "" && len(cfg.CopyHeaders) == 0)
}

func normalizeProxyHostForwardAuthConfig(cfg ForwardAuthConfig) (ForwardAuthConfig, error) {
	if !cfg.Enabled {
		return ForwardAuthConfig{}, nil
	}
	provider := strings.ToLower(strings.TrimSpace(defaultString(cfg.Provider, "authelia")))
	spec, err := forwardAuthProviderSpecByID(provider)
	if err != nil {
		return ForwardAuthConfig{}, err
	}
	if forwardAuthUsesGlobal(cfg) {
		global, err := loadForwardAuthGlobalConfig(provider)
		if err != nil {
			return ForwardAuthConfig{}, err
		}
		if !global.Enabled {
			return ForwardAuthConfig{}, fmt.Errorf("global %s is disabled", spec.DisplayName)
		}
		return ForwardAuthConfig{Enabled: true, Provider: provider, UseGlobal: true}, nil
	}
	return normalizeForwardAuthConfig(cfg)
}

func resolveForwardAuthConfig(cfg ForwardAuthConfig) (ForwardAuthConfig, ForwardAuthGlobalConfig, error) {
	if !cfg.Enabled {
		return ForwardAuthConfig{}, ForwardAuthGlobalConfig{}, nil
	}
	provider := strings.ToLower(strings.TrimSpace(defaultString(cfg.Provider, "authelia")))
	if forwardAuthUsesGlobal(cfg) {
		spec, err := forwardAuthProviderSpecByID(provider)
		if err != nil {
			return ForwardAuthConfig{}, ForwardAuthGlobalConfig{}, err
		}
		global, err := loadForwardAuthGlobalConfig(provider)
		if err != nil {
			return ForwardAuthConfig{}, ForwardAuthGlobalConfig{}, err
		}
		if !global.Enabled {
			return ForwardAuthConfig{}, ForwardAuthGlobalConfig{}, fmt.Errorf("global %s is disabled", spec.DisplayName)
		}
		return ForwardAuthConfig{
			Enabled:     true,
			Provider:    global.Provider,
			Upstream:    global.Upstream,
			URI:         global.URI,
			CopyHeaders: global.CopyHeaders,
			UseGlobal:   true,
		}, global, nil
	}
	normalized, err := normalizeForwardAuthConfig(cfg)
	return normalized, ForwardAuthGlobalConfig{}, err
}

func normalizeForwardAuthConfig(cfg ForwardAuthConfig) (ForwardAuthConfig, error) {
	if !cfg.Enabled {
		return ForwardAuthConfig{}, nil
	}
	provider := strings.ToLower(strings.TrimSpace(defaultString(cfg.Provider, "authelia")))
	spec, err := forwardAuthProviderSpecByID(provider)
	if err != nil {
		return ForwardAuthConfig{}, err
	}
	upstream := strings.TrimSpace(defaultString(cfg.Upstream, spec.DefaultUpstream))
	if strings.ContainsAny(upstream, "\r\n\t") {
		return ForwardAuthConfig{}, errors.New("forward_auth upstream contains invalid characters")
	}
	u, err := url.Parse(upstream)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ForwardAuthConfig{}, errors.New("forward_auth upstream must be an http or https URL")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return ForwardAuthConfig{}, errors.New("forward_auth upstream must not include user info, query, or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return ForwardAuthConfig{}, errors.New("forward_auth upstream must not include a path")
	}
	u.Path = ""
	uri := strings.TrimSpace(defaultString(cfg.URI, spec.DefaultURI))
	if !strings.HasPrefix(uri, "/") || strings.ContainsAny(uri, "\r\n\t") {
		return ForwardAuthConfig{}, errors.New("forward_auth uri must start with / and not contain control characters")
	}
	headers := cfg.CopyHeaders
	if len(headers) == 0 {
		headers = spec.DefaultCopyHeader
	}
	seen := map[string]bool{}
	copyHeaders := []string{}
	for _, header := range headers {
		header = strings.TrimSpace(header)
		if header == "" {
			continue
		}
		if !headerNameRe.MatchString(header) {
			return ForwardAuthConfig{}, fmt.Errorf("invalid forward_auth copy header: %s", header)
		}
		key := strings.ToLower(header)
		if seen[key] {
			continue
		}
		seen[key] = true
		copyHeaders = append(copyHeaders, header)
	}
	if len(copyHeaders) == 0 {
		copyHeaders = append(copyHeaders, spec.DefaultCopyHeader...)
	}
	return ForwardAuthConfig{Enabled: true, Provider: provider, Upstream: u.String(), URI: uri, CopyHeaders: copyHeaders}, nil
}

func collectClaimedDomains(excludeBaseName string) (map[string]string, error) {
	out := map[string]string{}
	entries, err := os.ReadDir(sitesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), metaSuffix) {
			continue
		}
		baseName := strings.TrimSuffix(e.Name(), metaSuffix)
		if baseName == excludeBaseName {
			continue
		}
		data, err := os.ReadFile(filepath.Join(sitesDir, e.Name()))
		if err != nil {
			continue
		}
		var meta struct {
			Domain string `json:"domain"`
		}
		if json.Unmarshal(data, &meta) != nil {
			continue
		}
		var display string
		if strings.HasPrefix(baseName, managedCertPrefix) {
			continue
		} else {
			display = "反代 " + baseName
		}
		for _, d := range splitDomains(meta.Domain) {
			out[listenAddressKey(d)] = display
		}
	}
	return out, nil
}

func checkDomainConflict(domains []string, excludeBaseName string) error {
	claimed, err := collectClaimedDomains(excludeBaseName)
	if err != nil {
		return err
	}
	for i, key := range listenAddressKeys(domains, 0) {
		if owner, ok := claimed[key]; ok {
			return fmt.Errorf("域名 %s 已被%s占用", domains[i], owner)
		}
	}
	return nil
}

// ============================================================
// 渲染 Caddyfile
// ============================================================

type renderSiteOptions struct {
	UseWildcardSiteAddress bool
}

const defaultCacheControlValue = "public, max-age=3600"
const defaultAccessLogFormat = "json"
const defaultAccessLogRollSize = "10MiB"
const defaultAccessLogRollKeep = 10
const defaultAccessLogRollKeepDays = 30

var commonSecurityResponseHeaders = []struct {
	Name  string
	Value string
}{
	{Name: "X-Content-Type-Options", Value: "nosniff"},
	{Name: "Referrer-Policy", Value: "strict-origin-when-cross-origin"},
	{Name: "X-Frame-Options", Value: "SAMEORIGIN"},
	{Name: "Permissions-Policy", Value: "geolocation=(), microphone=(), camera=()"},
}

var builtinHeaderPolicyTemplates = []HeaderPolicyTemplate{
	{
		ID:          -101,
		Name:        "API 安全默认",
		Description: "适合 JSON API：禁止缓存、禁止 iframe、收紧 MIME 和来源策略。",
		Category:    "api",
		Enabled:     true,
		Builtin:     true,
		Headers: []ProxyHeaderRule{
			{Action: "set", Name: "Cache-Control", Value: "no-store"},
			{Action: "set", Name: "X-Content-Type-Options", Value: "nosniff"},
			{Action: "set", Name: "Referrer-Policy", Value: "no-referrer"},
			{Action: "set", Name: "X-Frame-Options", Value: "DENY"},
			{Action: "set", Name: "Content-Security-Policy", Value: "default-src 'none'; frame-ancestors 'none'"},
		},
	},
	{
		ID:          -102,
		Name:        "静态站默认",
		Description: "适合普通静态站：开启短缓存、基础安全头和保守 CSP。",
		Category:    "static",
		Enabled:     true,
		Builtin:     true,
		Headers: []ProxyHeaderRule{
			{Action: "set", Name: "Cache-Control", Value: "public, max-age=3600"},
			{Action: "set", Name: "X-Content-Type-Options", Value: "nosniff"},
			{Action: "set", Name: "Referrer-Policy", Value: "strict-origin-when-cross-origin"},
			{Action: "set", Name: "Content-Security-Policy", Value: "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self'; object-src 'none'; frame-ancestors 'self'"},
		},
	},
	{
		ID:          -103,
		Name:        "下载站",
		Description: "适合文件下载：避免缓存敏感文件，降低浏览器嗅探和内嵌风险。",
		Category:    "download",
		Enabled:     true,
		Builtin:     true,
		Headers: []ProxyHeaderRule{
			{Action: "set", Name: "Cache-Control", Value: "no-store"},
			{Action: "set", Name: "X-Content-Type-Options", Value: "nosniff"},
			{Action: "set", Name: "X-Download-Options", Value: "noopen"},
			{Action: "set", Name: "Content-Security-Policy", Value: "sandbox"},
		},
	},
	{
		ID:          -104,
		Name:        "禁止 iframe",
		Description: "禁止被任何页面以 iframe/frame/embed 方式嵌入。",
		Category:    "security",
		Enabled:     true,
		Builtin:     true,
		Headers: []ProxyHeaderRule{
			{Action: "set", Name: "X-Frame-Options", Value: "DENY"},
			{Action: "set", Name: "Content-Security-Policy", Value: "frame-ancestors 'none'"},
		},
	},
	{
		ID:          -105,
		Name:        "宽松 CORS",
		Description: "允许跨域读取，适合公开 API 或公开资源。",
		Category:    "cors",
		Enabled:     true,
		Builtin:     true,
		Headers: []ProxyHeaderRule{
			{Action: "set", Name: "Access-Control-Allow-Origin", Value: "*"},
			{Action: "set", Name: "Access-Control-Allow-Methods", Value: "GET, POST, PUT, PATCH, DELETE, OPTIONS"},
			{Action: "set", Name: "Access-Control-Allow-Headers", Value: "*"},
			{Action: "set", Name: "Access-Control-Max-Age", Value: "86400"},
			{Action: "set", Name: "Vary", Value: "Origin"},
		},
	},
}

type namedSite struct {
	BaseName string
	Site     Site
}

type wildcardRouteGroup struct {
	Address string
	Items   []namedSite
}

func renderSite(s Site, creds []Credential) (string, error) {
	return renderSiteWithOptions(s, creds, renderSiteOptions{UseWildcardSiteAddress: true})
}

func renderSiteWithOptions(s Site, creds []Credential, opts renderSiteOptions) (string, error) {
	if s.Disabled {
		return "", nil
	}
	var b strings.Builder
	domains := splitDomains(s.Domain)
	if len(domains) == 0 {
		return "", errors.New("domain empty")
	}
	if !s.NoTLS && len(s.CertificateBindings) > 0 {
		for _, domain := range domains {
			child := certificateBoundSiteForDomainWithCredentials(s, domain, creds)
			conf, err := renderSiteWithOptions(child, creds, opts)
			if err != nil {
				return "", err
			}
			b.WriteString(conf)
			if !strings.HasSuffix(conf, "\n") {
				b.WriteString("\n")
			}
		}
		return b.String(), nil
	}
	if !s.NoTLS && s.CertificateMode == "auto" && len(domains) > 1 {
		for _, domain := range domains {
			child := autoCertificateSiteForDomain(s, domain)
			conf, err := renderSiteWithOptions(child, creds, opts)
			if err != nil {
				return "", err
			}
			b.WriteString(conf)
			if !strings.HasSuffix(conf, "\n") {
				b.WriteString("\n")
			}
		}
		return b.String(), nil
	}
	if !s.NoTLS && s.CertificateMode == "auto" && len(domains) == 1 {
		s = autoCertificateSiteForDomain(s, domains[0])
	}

	// no_tls = 仅 HTTP，域名加 http:// 前缀，不触发证书申请
	siteAddr := strings.Join(domains, ", ")
	hostScoped := false
	hostMatcher := "@site_host"
	hostDomains := []string{}
	if !s.NoTLS && s.Wildcard && opts.UseWildcardSiteAddress {
		if wildcardAddr, exactHosts, ok := wildcardSiteAddressForDomains(domains); ok {
			siteAddr = wildcardAddr
			hostDomains = exactHosts
			hostScoped = len(hostDomains) > 0
			hostMatcher = siteHostMatcherName(s, hostDomains)
		}
	}
	if s.NoTLS {
		siteAddr = httpSiteAddressList(domains)
	}
	fmt.Fprintf(&b, "%s {\n", siteAddr)
	blockInner := "    "
	if hostScoped {
		fmt.Fprintf(&b, "%s%s host %s\n", blockInner, hostMatcher, strings.Join(hostDomains, " "))
		fmt.Fprintf(&b, "%shandle %s {\n", blockInner, hostMatcher)
		blockInner = "        "
	}
	closeHostScope := func() {
		if hostScoped {
			b.WriteString("    }\n")
		}
	}

	if err := writeWAFDirective(&b, s, "    "); err != nil {
		return "", err
	}

	if err := writeSiteRouteContent(&b, s, blockInner); err != nil {
		return "", err
	}
	closeHostScope()

	if siteSupportsResponseOptimization(s) {
		if err := writeResponseOptimizationDirectives(&b, s.Response, blockInner); err != nil {
			return "", err
		}
		writeAccessLogDirective(&b, s, blockInner)
	}
	if siteSupportsErrorHandling(s) {
		if err := writeErrorHandlingDirective(&b, s, "    "); err != nil {
			return "", err
		}
	}

	if s.HSTSEnabled && !s.NoTLS {
		hstsValue := "max-age=31536000"
		if s.HSTSSubdomains {
			hstsValue += "; includeSubDomains"
		}
		fmt.Fprintf(&b, "%sheader Strict-Transport-Security %q\n", blockInner, hstsValue)
	}

	// DNS-01 或 wildcard 单域名签发，emit tls block
	if err := writeOptionalTLSBlock(&b, s, creds); err != nil {
		return "", err
	}

	b.WriteString("}\n")
	return b.String(), nil
}

func siteSupportsResponseOptimization(s Site) bool {
	kind := strings.TrimSpace(s.Kind)
	return kind == "" || kind == "proxy" || kind == "static"
}

// writeWAFDirective 渲染站点级 coraza_waf 指令块（配合全局 order coraza_waf first 先于其它 handler 执行）。
// 未启用时不输出任何内容，保证既有站点渲染结果逐字节一致。
func writeWAFDirective(b *strings.Builder, s Site, indent string) error {
	cfg := normalizeWAFConfig(s.WAF)
	if !cfg.Enabled || !siteSupportsWAF(s) {
		return nil
	}
	engine := "DetectionOnly"
	if cfg.Mode == "on" {
		engine = "On"
	}
	// coraza-caddy 顶层只接受 load_owasp_crs/directives/tx_id_req_header，
	// 所有 ModSecurity 风格指令（SecRuleEngine/SecAudit* 等）必须放进 directives 反引号块内，
	// 否则 parse 时直接报 invalid key。load_owasp_crs 还需在 directives 中 Include CRS 三件套
	// 才能真正装载 OWASP CRS 规则。
	fmt.Fprintf(b, "%scoraza_waf {\n", indent)
	fmt.Fprintf(b, "%s    load_owasp_crs\n", indent)
	fmt.Fprintf(b, "%s    directives `\n", indent)
	fmt.Fprintf(b, "%s        Include @coraza.conf-recommended\n", indent)
	fmt.Fprintf(b, "%s        Include @crs-setup.conf.example\n", indent)
	fmt.Fprintf(b, "%s        Include @owasp_crs/*.conf\n", indent)
	fmt.Fprintf(b, "%s        SecRuleEngine %s\n", indent, engine)
	fmt.Fprintf(b, "%s        SecAuditEngine RelevantOnly\n", indent)
	fmt.Fprintf(b, "%s        SecAuditLog %s\n", indent, wafAuditLogPath)
	// SecAuditLogType 只接受 serial/concurrent/https/syslog（coraza v3 约束）；
	// JSON 是审计输出格式，必须用 SecAuditLogFormat JSON 指定，否则编译报 invalid logger
	fmt.Fprintf(b, "%s        SecAuditLogType Serial\n", indent)
	fmt.Fprintf(b, "%s        SecAuditLogFormat JSON\n", indent)
	fmt.Fprintf(b, "%s    `\n", indent)
	fmt.Fprintf(b, "%s}\n", indent)
	return nil
}

// syncWAFGlobalConf 根据站点目录中是否有启用 WAF 的站点，刷新 global.d/waf.conf。
// 至少一个站点启用时写入 order coraza_waf first，否则删除该文件（避免残留指令）。
func syncWAFGlobalConf() error {
	enabled := false
	entries, err := os.ReadDir(sitesDir)
	if err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), metaSuffix) {
				continue
			}
			baseName := strings.TrimSuffix(e.Name(), metaSuffix)
			if strings.HasPrefix(baseName, managedCertPrefix) || strings.HasPrefix(baseName, wildcardGroupPrefix) {
				continue
			}
			data, err := os.ReadFile(filepath.Join(sitesDir, e.Name()))
			if err != nil {
				continue
			}
			var s Site
			if json.Unmarshal(data, &s) != nil || s.Disabled {
				continue
			}
			if siteSupportsWAF(s) && s.WAF.Enabled {
				enabled = true
				break
			}
		}
	}
	if !enabled {
		if err := os.Remove(wafConfPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return os.WriteFile(wafConfPath, []byte("order coraza_waf first\n"), 0644)
}

func siteSupportsErrorHandling(s Site) bool {
	kind := strings.TrimSpace(s.Kind)
	return kind == "" || kind == "proxy" || kind == "static"
}

func writeErrorHandlingDirective(b *strings.Builder, s Site, indent string) error {
	cfg := normalizeErrorHandlingConfig(s.ErrorHandling)
	if !cfg.Enabled {
		return nil
	}
	template, ok, err := errorResponseTemplateByID(cfg.TemplateID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("错误处理模板不存在: %d", cfg.TemplateID)
	}
	if !template.Enabled {
		return nil
	}
	template = normalizeErrorResponseTemplate(template)
	if len(template.Rules) == 0 {
		return nil
	}
	for _, rule := range template.Rules {
		writeErrorResponseRuleBlock(b, template, rule, indent)
	}
	return nil
}

func errorResponseTemplateByID(id int) (ErrorResponseTemplate, bool, error) {
	items, err := loadErrorResponseTemplates()
	if err != nil {
		return ErrorResponseTemplate{}, false, err
	}
	for _, item := range items {
		if item.ID == id {
			return item, true, nil
		}
	}
	return ErrorResponseTemplate{}, false, nil
}

func headerPolicyTemplateByID(id int) (HeaderPolicyTemplate, bool, error) {
	items, err := loadHeaderPolicyTemplates()
	if err != nil {
		return HeaderPolicyTemplate{}, false, err
	}
	for _, item := range items {
		if item.ID == id {
			return item, true, nil
		}
	}
	return HeaderPolicyTemplate{}, false, nil
}

func writeErrorResponseRuleBlock(b *strings.Builder, tmpl ErrorResponseTemplate, rule ErrorResponseRule, indent string) {
	statusArgs := errorResponseStatusArgs(rule.Statuses)
	if statusArgs == "" {
		fmt.Fprintf(b, "%shandle_errors {\n", indent)
	} else {
		fmt.Fprintf(b, "%shandle_errors %s {\n", indent, statusArgs)
	}
	inner := indent + "    "
	switch rule.Action {
	case "redirect":
		writeErrorResponseRuleAction(b, tmpl, rule, inner, "{err.status_code}")
	case "reverse_proxy":
		writeErrorResponseRuleAction(b, tmpl, rule, inner, "{err.status_code}")
	case "respond":
		writeErrorResponseRuleAction(b, tmpl, rule, inner, "{err.status_code}")
	default:
		writeErrorResponseRuleAction(b, tmpl, rule, inner, "{err.status_code}")
	}
	fmt.Fprintf(b, "%s}\n", indent)
}

func writeErrorResponseRuleAction(b *strings.Builder, tmpl ErrorResponseTemplate, rule ErrorResponseRule, indent string, statusPlaceholder string) {
	switch rule.Action {
	case "redirect":
		fmt.Fprintf(b, "%sredir %s %d\n", indent, caddyQuote(rule.RedirectURL), rule.RedirectCode)
	case "reverse_proxy":
		fmt.Fprintf(b, "%sreverse_proxy %s {\n", indent, rule.Upstream)
		if statusPlaceholder != "" {
			fmt.Fprintf(b, "%s    replace_status %s\n", indent, statusPlaceholder)
		}
		fmt.Fprintf(b, "%s}\n", indent)
	case "respond":
		if statusPlaceholder != "" {
			fmt.Fprintf(b, "%srespond %s %s\n", indent, caddyQuote(rule.Body), statusPlaceholder)
		} else {
			fmt.Fprintf(b, "%srespond %s\n", indent, caddyQuote(rule.Body))
		}
	default:
		fmt.Fprintf(b, "%sroot * %s\n", indent, caddyQuote(tmpl.StaticRoot))
		fmt.Fprintf(b, "%srewrite * %s\n", indent, caddyQuote(rule.StaticFile))
		if statusPlaceholder != "" {
			fmt.Fprintf(b, "%sfile_server {\n", indent)
			fmt.Fprintf(b, "%s    status %s\n", indent, statusPlaceholder)
			fmt.Fprintf(b, "%s}\n", indent)
		} else {
			fmt.Fprintf(b, "%sfile_server\n", indent)
		}
	}
}

func errorResponseStatusArgs(statuses []string) string {
	out := []string{}
	for _, status := range statuses {
		status = strings.ToLower(strings.TrimSpace(status))
		if status == "" || status == "default" {
			continue
		}
		out = append(out, status)
	}
	return strings.Join(out, " ")
}

func writeResponseOptimizationDirectives(b *strings.Builder, cfg ResponseOptimizationConfig, indent string) error {
	cfg = normalizeResponseOptimizationConfig(cfg)
	if cfg.CompressionEnabled {
		fmt.Fprintf(b, "%sencode gzip zstd\n", indent)
	}

	headers := []ProxyHeaderRule{}
	if cfg.PolicyTemplateID != 0 {
		template, ok, err := headerPolicyTemplateByID(cfg.PolicyTemplateID)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("策略模板不存在: %d", cfg.PolicyTemplateID)
		}
		if template.Enabled {
			headers = append(headers, normalizeProxyHeaderRules(template.Headers)...)
		}
	}
	if cfg.CacheControlEnabled {
		headers = append(headers, ProxyHeaderRule{Action: "set", Name: "Cache-Control", Value: cfg.CacheControlValue})
	}
	if cfg.SecurityHeadersEnabled {
		for _, header := range commonSecurityResponseHeaders {
			headers = append(headers, ProxyHeaderRule{Action: "set", Name: header.Name, Value: header.Value})
		}
	}
	headers = mergeProxyHeaderRules(headers)
	if len(headers) == 0 {
		return nil
	}

	fmt.Fprintf(b, "%sheader {\n", indent)
	for _, header := range headers {
		writeProxyHeaderRule(b, "", header, indent+"    ")
	}
	fmt.Fprintf(b, "%s}\n", indent)
	return nil
}

func writeAccessLogDirective(b *strings.Builder, s Site, indent string) {
	cfg := normalizeAccessLogConfig(s.AccessLog, s.Name)
	if !cfg.Enabled {
		return
	}
	fmt.Fprintf(b, "%slog {\n", indent)
	fmt.Fprintf(b, "%s    output file %s {\n", indent, caddyQuote(cfg.OutputFile))
	fmt.Fprintf(b, "%s        roll_size %s\n", indent, cfg.RollSize)
	fmt.Fprintf(b, "%s        roll_keep %d\n", indent, cfg.RollKeep)
	if cfg.RollKeepDays > 0 {
		fmt.Fprintf(b, "%s        roll_keep_for %dh\n", indent, cfg.RollKeepDays*24)
	}
	fmt.Fprintf(b, "%s    }\n", indent)
	fmt.Fprintf(b, "%s    format %s\n", indent, cfg.Format)
	fmt.Fprintf(b, "%s}\n", indent)
}

func writeSiteRouteContent(b *strings.Builder, s Site, blockInner string) error {
	writeRootRedirectDirective(b, s, blockInner)
	switch s.Kind {
	case "static":
		return writeStaticSiteRouteContent(b, s, blockInner)
	case "redirection":
		code := s.RedirectCode
		if code == 0 {
			code = http.StatusMovedPermanently
		}
		target := strings.TrimSpace(s.RedirectURL)
		if s.PreservePath && !strings.Contains(target, "{uri}") {
			target = strings.TrimRight(target, "/") + "{uri}"
		}
		fmt.Fprintf(b, "%sredir %s %d\n", blockInner, target, code)
		return nil
	case "dead":
		fmt.Fprintf(b, "%srespond 404\n", blockInner)
		return nil
	}

	// 多路径模式：优先使用 Locations
	if len(s.Locations) > 0 {
		return writeMultiLocationRouteContent(b, s, blockInner)
	}

	inner := blockInner
	path := strings.TrimSpace(s.Path)
	if path != "" {
		if err := writeForwardAuthPublicRoutes(b, s, blockInner); err != nil {
			return err
		}
	}
	if path != "" {
		fmt.Fprintf(b, "%shandle %s {\n", inner, path)
		inner = "        "
	}

	accessList, hasAccessList := accessListByID(s.AccessListID)
	if hasAccessList {
		if err := writeAccessListBlock(b, accessList, inner); err != nil {
			return err
		}
	}
	if err := writeProtectedReverseProxyBlock(b, s, inner, path != ""); err != nil {
		return err
	}

	if path != "" {
		fmt.Fprintf(b, "%s}\n", blockInner)
	}
	return nil
}

func writeStaticSiteRouteContent(b *strings.Builder, s Site, blockInner string) error {
	mode := normalizeStaticMode(s.StaticMode)
	rootPath := strings.TrimSpace(s.RootPath)
	if rootPath == "" {
		return errors.New("静态站点目录不能为空")
	}
	fmt.Fprintf(b, "%sroot * %s\n", blockInner, caddyQuote(rootPath))

	accessList, hasAccessList := accessListByID(s.AccessListID)
	if hasAccessList {
		if err := writeAccessListBlock(b, accessList, blockInner); err != nil {
			return err
		}
	}

	if mode == "spa" {
		fmt.Fprintf(b, "%stry_files {path} {path}/ %s\n", blockInner, caddyQuote(normalizeStaticIndexFile(mode, s.IndexFile)))
	}
	if mode == "static" && s.DirectoryBrowsing {
		fmt.Fprintf(b, "%sfile_server browse\n", blockInner)
		return nil
	}
	fmt.Fprintf(b, "%sfile_server\n", blockInner)
	return nil
}

func writeMultiLocationRouteContent(b *strings.Builder, s Site, blockInner string) error {
	var defaultLoc *ProxyLocation
	var pathLocs []ProxyLocation
	for i, loc := range s.Locations {
		if strings.TrimSpace(loc.Path) == "" {
			defaultLoc = &s.Locations[i]
		} else {
			pathLocs = append(pathLocs, loc)
		}
	}

	if err := writeForwardAuthPublicRoutes(b, s, blockInner); err != nil {
		return err
	}

	// 按路径长度降序排列，确保更具体的路径优先匹配（如 /api/v2 排在 /api 前面）
	sort.Slice(pathLocs, func(i, j int) bool {
		return len(pathLocs[i].Path) > len(pathLocs[j].Path)
	})

	for _, loc := range pathLocs {
		locPath := strings.TrimRight(loc.Path, "/")
		if locPath == "" {
			locPath = "/"
		}
		inner := blockInner + "    "
		fp := strings.TrimSpace(loc.ForwardPath)
		if fp != "" {
			fp = strings.TrimRight(fp, "/")
		}
		if locPath != "/" {
			// 精确路径: /hh → 重写到 forwardPath（如 /pricing）
			fmt.Fprintf(b, "%shandle_path %s {\n", blockInner, locPath)
			if fp != "" {
				fmt.Fprintf(b, "%srewrite * %s\n", inner, fp)
			}
			if err := writeLocationReverseProxy(b, s, loc, inner); err != nil {
				return err
			}
			fmt.Fprintf(b, "%s}\n", blockInner)
			// 子路径: /hh/test → 重写到 /pricing/test
			fmt.Fprintf(b, "%shandle_path %s/* {\n", blockInner, locPath)
			if fp != "" {
				fmt.Fprintf(b, "%srewrite * %s{uri}\n", inner, fp)
			}
			if err := writeLocationReverseProxy(b, s, loc, inner); err != nil {
				return err
			}
			fmt.Fprintf(b, "%s}\n", blockInner)
		} else {
			// 根路径 location
			fmt.Fprintf(b, "%shandle_path / {\n", blockInner)
			if fp != "" {
				fmt.Fprintf(b, "%srewrite * %s\n", inner, fp)
			}
			if err := writeLocationReverseProxy(b, s, loc, inner); err != nil {
				return err
			}
			fmt.Fprintf(b, "%s}\n", blockInner)
		}
	}

	if defaultLoc != nil {
		return writeLocationReverseProxy(b, s, *defaultLoc, blockInner)
	}
	accessList, hasAccessList := accessListByID(s.AccessListID)
	if hasAccessList {
		if err := writeAccessListBlock(b, accessList, blockInner); err != nil {
			return err
		}
	}
	return writeProtectedReverseProxyBlock(b, s, blockInner, false)
}

func writeLocationReverseProxy(b *strings.Builder, s Site, loc ProxyLocation, indent string) error {
	backend := loc.Backend
	if backend == "" {
		backend = s.Backend
	}

	accessList, hasAccessList := accessListByID(s.AccessListID)
	if hasAccessList {
		if err := writeAccessListBlock(b, accessList, indent); err != nil {
			return err
		}
	}

	advanced := s.ReverseProxy
	if loc.ReverseProxyMode == "custom" {
		advanced = loc.ReverseProxy
	}
	writeUpstreamsReverseProxyBlock(b, loc.Upstreams, defaultString(loc.LoadBalancingPolicy, s.LoadBalancingPolicy), backend, advanced, s.UpstreamInsecureSkipVerify, true, indent)
	return nil
}

func wildcardSiteAddressForDomains(domains []string) (string, []string, bool) {
	addresses, exactHosts, ok := wildcardSiteAddressesForDomains(domains)
	if !ok {
		return "", nil, false
	}
	return strings.Join(addresses, ", "), exactHosts, true
}

func wildcardSiteAddressesForDomains(domains []string) ([]string, []string, bool) {
	addresses := []string{}
	exactHosts := []string{}
	seenAddresses := map[string]bool{}
	seenHosts := map[string]bool{}
	for _, domain := range domains {
		host := certDomainName(domain)
		port := 0
		if h, p, ok := splitHostListenPort(domain); ok {
			host = certDomainName(h)
			port = p
		}
		wildcardDomain, ok := wildcardForDomain(host)
		if !ok {
			return nil, nil, false
		}
		address := wildcardDomain
		if port > 0 {
			address = fmt.Sprintf("%s:%d", wildcardDomain, port)
		}
		if !seenAddresses[strings.ToLower(address)] {
			seenAddresses[strings.ToLower(address)] = true
			addresses = append(addresses, address)
		}
		if host != "" && !seenHosts[strings.ToLower(host)] {
			seenHosts[strings.ToLower(host)] = true
			exactHosts = append(exactHosts, host)
		}
	}
	if len(addresses) == 0 || len(exactHosts) == 0 {
		return nil, nil, false
	}
	return addresses, exactHosts, true
}

func renderedWildcardSiteAddressKeys(s Site, creds []Credential) []string {
	if s.Disabled || s.NoTLS {
		return nil
	}
	domains := splitDomains(s.Domain)
	if len(domains) == 0 {
		return nil
	}
	if len(s.CertificateBindings) > 0 {
		out := []string{}
		for _, domain := range domains {
			child := certificateBoundSiteForDomainWithCredentials(s, domain, creds)
			out = append(out, renderedWildcardSiteAddressKeys(child, creds)...)
		}
		return uniqueSortedStrings(out)
	}
	if s.CertificateMode == "auto" && len(domains) > 1 {
		out := []string{}
		for _, domain := range domains {
			child := autoCertificateSiteForDomain(s, domain)
			out = append(out, renderedWildcardSiteAddressKeys(child, creds)...)
		}
		return uniqueSortedStrings(out)
	}
	if s.CertificateMode == "auto" && len(domains) == 1 {
		s = autoCertificateSiteForDomain(s, domains[0])
		domains = splitDomains(s.Domain)
	}
	if !s.Wildcard {
		return nil
	}
	addresses, _, ok := wildcardSiteAddressesForDomains(domains)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(addresses))
	for _, address := range addresses {
		out = append(out, strings.ToLower(strings.TrimSpace(address)))
	}
	return uniqueSortedStrings(out)
}

func expandSiteRenderLeaves(s Site, creds []Credential) []Site {
	if s.Disabled {
		return []Site{s}
	}
	domains := splitDomains(s.Domain)
	if len(domains) == 0 {
		return []Site{s}
	}
	if !s.NoTLS && len(s.CertificateBindings) > 0 {
		out := []Site{}
		for _, domain := range domains {
			out = append(out, expandSiteRenderLeaves(certificateBoundSiteForDomainWithCredentials(s, domain, creds), creds)...)
		}
		return out
	}
	if !s.NoTLS && s.CertificateMode == "auto" && len(domains) > 1 {
		out := []Site{}
		for _, domain := range domains {
			out = append(out, expandSiteRenderLeaves(autoCertificateSiteForDomain(s, domain), creds)...)
		}
		return out
	}
	if !s.NoTLS && s.CertificateMode == "auto" && len(domains) == 1 {
		return expandSiteRenderLeaves(autoCertificateSiteForDomain(s, domains[0]), creds)
	}
	return []Site{s}
}

func wildcardRouteGroupAddress(s Site) (string, bool) {
	if s.Disabled || s.NoTLS || !s.Wildcard || s.CustomCertFile != "" || s.CustomKeyFile != "" {
		return "", false
	}
	addresses, _, ok := wildcardSiteAddressesForDomains(splitDomains(s.Domain))
	if !ok || len(addresses) != 1 {
		return "", false
	}
	return strings.ToLower(strings.TrimSpace(addresses[0])), true
}

func wildcardTLSCompatibilityKey(s Site) string {
	issuer, _ := normalizeIssuerConfig(s.Issuer)
	parts := []string{
		strings.TrimSpace(s.CredentialID),
		strings.TrimSpace(s.ChallengePref),
		issuer.Provider,
		issuer.CADirectory,
		issuer.EABKeyID,
		issuer.EABMACKey,
		issuer.ZeroSSLAPIKey,
	}
	return strings.Join(parts, "\x00")
}

func renderWildcardRouteGroup(group wildcardRouteGroup, creds []Credential) (string, error) {
	items := append([]namedSite(nil), group.Items...)
	sort.Slice(items, func(i, j int) bool {
		return items[i].BaseName < items[j].BaseName
	})
	var b strings.Builder
	fmt.Fprintf(&b, "%s {\n", group.Address)
	for _, item := range items {
		site := item.Site
		if strings.TrimSpace(site.Name) == "" {
			site.Name = item.BaseName
		}
		_, hosts, ok := wildcardSiteAddressForDomains(splitDomains(site.Domain))
		if !ok || len(hosts) == 0 {
			continue
		}
		matcher := siteHostMatcherName(site, hosts)
		fmt.Fprintf(&b, "    %s host %s\n", matcher, strings.Join(hosts, " "))
		fmt.Fprintf(&b, "    handle %s {\n", matcher)
		if err := writeSiteRouteContent(&b, site, "        "); err != nil {
			return "", err
		}
		b.WriteString("    }\n")
	}
	b.WriteString("    handle {\n")
	b.WriteString("        respond 404\n")
	b.WriteString("    }\n")
	if len(items) > 0 {
		if err := writeOptionalTLSBlock(&b, items[0].Site, creds); err != nil {
			return "", err
		}
	}
	b.WriteString("}\n")
	return b.String(), nil
}

func siteHostMatcherName(s Site, hosts []string) string {
	seed := strings.Join(hosts, ",")
	if s.Name != "" {
		seed = s.Name + ":" + seed
	}
	return fmt.Sprintf("@site_host_%d", stableID(seed))
}

func writeAccessListBlock(b *strings.Builder, access npmAccessList, indent string) error {
	denies := accessClientAddresses(access, "deny")
	if len(denies) > 0 {
		fmt.Fprintf(b, "%s@access_deny remote_ip %s\n", indent, strings.Join(denies, " "))
		fmt.Fprintf(b, "%srespond @access_deny 403\n", indent)
	}
	allows := accessClientAddresses(access, "allow")
	authItems := accessBasicAuthItems(access)
	authBypassAllows := len(allows) > 0 && len(authItems) > 0 && access.SatisfyAny
	if len(allows) > 0 && !authBypassAllows {
		fmt.Fprintf(b, "%s@access_allow {\n", indent)
		fmt.Fprintf(b, "%s    not remote_ip %s\n", indent, strings.Join(allows, " "))
		fmt.Fprintf(b, "%s}\n", indent)
		fmt.Fprintf(b, "%srespond @access_allow 403\n", indent)
	}
	if len(authItems) > 0 {
		authOnly := []string{}
		authSkip := []string{}
		if len(allows) > 0 {
			if access.SatisfyAny {
				authSkip = appendUniqueStrings(authSkip, allows...)
			} else {
				authOnly = appendUniqueStrings(authOnly, allows...)
			}
		}
		authSkip = appendUniqueStrings(authSkip, denies...)
		matcher := ""
		if len(authOnly) > 0 || len(authSkip) > 0 {
			matcher = "@access_auth_required"
			fmt.Fprintf(b, "%s%s {\n", indent, matcher)
			if len(authOnly) > 0 {
				fmt.Fprintf(b, "%s    remote_ip %s\n", indent, strings.Join(authOnly, " "))
			}
			if len(authSkip) > 0 {
				fmt.Fprintf(b, "%s    not remote_ip %s\n", indent, strings.Join(authSkip, " "))
			}
			fmt.Fprintf(b, "%s}\n", indent)
		}
		fmt.Fprintf(b, "%sbasic_auth", indent)
		if matcher != "" {
			fmt.Fprintf(b, " %s", matcher)
		}
		fmt.Fprintf(b, " {\n")
		for _, item := range authItems {
			hash, err := accessBasicAuthPasswordHash(item.Password)
			if err != nil {
				return fmt.Errorf("通信规则 %s 的用户 %s 密码处理失败: %w", access.Name, item.Username, err)
			}
			fmt.Fprintf(b, "%s    %s %s\n", indent, caddyQuote(strings.TrimSpace(item.Username)), caddyQuote(hash))
		}
		fmt.Fprintf(b, "%s}\n", indent)
		if !access.PassAuth {
			fmt.Fprintf(b, "%srequest_header -Authorization\n", indent)
		}
	}
	return nil
}

func appendUniqueStrings(values []string, next ...string) []string {
	seen := map[string]bool{}
	for _, value := range values {
		seen[value] = true
	}
	for _, value := range next {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		values = append(values, value)
	}
	return values
}

func accessBasicAuthItems(access npmAccessList) []npmAccessListItem {
	out := []npmAccessListItem{}
	seen := map[string]bool{}
	for _, item := range access.Items {
		username := strings.TrimSpace(item.Username)
		if username == "" || item.Password == "" || seen[username] {
			continue
		}
		seen[username] = true
		item.Username = username
		out = append(out, item)
	}
	return out
}

func accessBasicAuthPasswordHash(password string) (string, error) {
	if _, err := bcrypt.Cost([]byte(password)); err == nil {
		return password, nil
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

func writeReverseProxyBlock(b *strings.Builder, backend string, _ string, upstreamInsecureSkipVerify bool, indent string) {
	writeUpstreamsReverseProxyBlock(b, nil, "", backend, ReverseProxyAdvancedConfig{}, upstreamInsecureSkipVerify, false, indent)
}

func writeSiteReverseProxyBlock(b *strings.Builder, s Site, indent string) {
	writeUpstreamsReverseProxyBlock(b, s.Upstreams, s.LoadBalancingPolicy, s.Backend, s.ReverseProxy, s.UpstreamInsecureSkipVerify, false, indent)
}

func writeUpstreamsReverseProxyBlock(b *strings.Builder, upstreams []ProxyUpstream, policy string, fallbackBackend string, advanced ReverseProxyAdvancedConfig, upstreamInsecureSkipVerify bool, forceHostHeader bool, indent string) {
	targets := normalizeProxyUpstreams(upstreams, fallbackBackend)
	if len(targets) == 0 {
		return
	}
	args := proxyUpstreamArgs(targets)
	advanced = normalizeReverseProxyAdvancedConfig(advanced)
	needsBlock := reverseProxyNeedsBlock(targets, policy, advanced, upstreamInsecureSkipVerify, forceHostHeader)
	if !needsBlock {
		fmt.Fprintf(b, "%sreverse_proxy %s\n", indent, strings.Join(args, " "))
		return
	}
	fmt.Fprintf(b, "%sreverse_proxy %s {\n", indent, strings.Join(args, " "))
	if policyLine := proxyLoadBalancingPolicyLine(policy, targets); policyLine != "" {
		fmt.Fprintf(b, "%s    lb_policy %s\n", indent, policyLine)
	}
	writeReverseProxyHealthCheckDirectives(b, advanced.HealthCheck, indent+"    ")
	writeReverseProxyRetryDirectives(b, advanced.Retry, indent+"    ")
	forcedHostHeader := ""
	if forceHostHeader {
		forcedHostHeader = "{upstream_hostport}"
		if len(targets) == 1 {
			forcedHostHeader = proxyUpstreamHostPort(targets[0].Backend)
		}
	}
	writeReverseProxyHeaderDirectives(b, advanced.Headers, forcedHostHeader, indent+"    ")
	writeReverseProxyTransportBlock(b, targets, advanced.Transport, upstreamInsecureSkipVerify, indent+"    ")
	writeReverseProxyInterceptionDirectives(b, advanced.Interception, indent+"    ")
	fmt.Fprintf(b, "%s}\n", indent)
}

func normalizeProxyUpstreams(upstreams []ProxyUpstream, fallbackBackend string) []ProxyUpstream {
	out := make([]ProxyUpstream, 0, len(upstreams)+1)
	seen := map[string]bool{}
	for _, upstream := range upstreams {
		normalized := normalizeProxyUpstream(upstream)
		if strings.TrimSpace(normalized.Backend) == "" || seen[normalized.Backend] {
			continue
		}
		seen[normalized.Backend] = true
		out = append(out, normalized)
	}
	if len(out) == 0 {
		fallback := normalizeProxyUpstream(ProxyUpstream{Backend: fallbackBackend})
		if strings.TrimSpace(fallback.Backend) != "" {
			out = append(out, fallback)
		}
	}
	return out
}

func normalizeProxyUpstream(upstream ProxyUpstream) ProxyUpstream {
	backend := strings.TrimSpace(upstream.Backend)
	scheme := defaultString(upstream.ForwardScheme, "http")
	host := strings.TrimSpace(upstream.ForwardHost)
	port := upstream.ForwardPort
	if backend != "" {
		scheme, host, port = splitBackend(backend)
	} else if host != "" {
		host, _ = splitHostAndPath(host)
	}
	if port <= 0 {
		if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}
	if host == "" {
		return ProxyUpstream{}
	}
	backend = fmt.Sprintf("%s://%s:%d", scheme, host, port)
	cleanBackend, _ := sanitizeBackendURL(backend)
	weight := upstream.Weight
	if weight < 0 {
		weight = 0
	}
	return ProxyUpstream{
		ForwardScheme: scheme,
		ForwardHost:   host,
		ForwardPort:   port,
		Weight:        weight,
		Backend:       cleanBackend,
	}
}

func writeRootRedirectDirective(b *strings.Builder, s Site, indent string) {
	switch strings.TrimSpace(s.Kind) {
	case "", "proxy", "static":
	default:
		return
	}
	target := strings.TrimSpace(s.RootRedirectPath)
	if target == "" {
		return
	}
	code := s.RootRedirectCode
	if code == 0 {
		code = http.StatusFound
	}
	matcher := rootRedirectMatcherName(s)
	fmt.Fprintf(b, "%s%s path /\n", indent, matcher)
	fmt.Fprintf(b, "%sredir %s %s %d\n", indent, matcher, caddyQuote(target), code)
}

func rootRedirectMatcherName(s Site) string {
	seed := strings.TrimSpace(s.Name)
	if seed == "" {
		seed = strings.TrimSpace(s.Domain) + ":" + strings.TrimSpace(s.RootRedirectPath)
	}
	return fmt.Sprintf("@root_path_%d", stableID(seed))
}

func proxyUpstreamArgs(upstreams []ProxyUpstream) []string {
	out := make([]string, 0, len(upstreams))
	for _, upstream := range upstreams {
		if upstream.Backend != "" {
			out = append(out, upstream.Backend)
		}
	}
	return out
}

func reverseProxyNeedsBlock(upstreams []ProxyUpstream, policy string, advanced ReverseProxyAdvancedConfig, upstreamInsecureSkipVerify bool, forceHostHeader bool) bool {
	if proxyLoadBalancingPolicyLine(policy, upstreams) != "" {
		return true
	}
	if reverseProxyAdvancedNeedsBlock(advanced) {
		return true
	}
	if reverseProxyTransportNeedsBlock(upstreams, advanced.Transport, upstreamInsecureSkipVerify) {
		return true
	}
	if forceHostHeader {
		return true
	}
	return false
}

func normalizeReverseProxyAdvancedConfig(cfg ReverseProxyAdvancedConfig) ReverseProxyAdvancedConfig {
	cfg.HealthCheck.URI = strings.TrimSpace(cfg.HealthCheck.URI)
	cfg.HealthCheck.Interval = strings.TrimSpace(cfg.HealthCheck.Interval)
	cfg.HealthCheck.Timeout = strings.TrimSpace(cfg.HealthCheck.Timeout)
	cfg.HealthCheck.Status = strings.TrimSpace(cfg.HealthCheck.Status)
	cfg.HealthCheck.FailDuration = strings.TrimSpace(cfg.HealthCheck.FailDuration)
	cfg.HealthCheck.UnhealthyStatus = strings.TrimSpace(cfg.HealthCheck.UnhealthyStatus)
	if cfg.HealthCheck.MaxFails < 0 {
		cfg.HealthCheck.MaxFails = 0
	}
	cfg.Retry.TryDuration = strings.TrimSpace(cfg.Retry.TryDuration)
	cfg.Retry.TryInterval = strings.TrimSpace(cfg.Retry.TryInterval)
	if cfg.Retry.Retries < 0 {
		cfg.Retry.Retries = 0
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Retry.Methods)) {
	case "get_head":
		cfg.Retry.Methods = "get_head"
	default:
		cfg.Retry.Methods = ""
	}
	cfg.Headers.HostMode = strings.ToLower(strings.TrimSpace(cfg.Headers.HostMode))
	cfg.Headers.HostValue = strings.TrimSpace(cfg.Headers.HostValue)
	switch cfg.Headers.HostMode {
	case "host", "upstream", "custom":
	default:
		cfg.Headers.HostMode = ""
		cfg.Headers.HostValue = ""
	}
	cfg.Headers.Request = normalizeProxyHeaderRules(cfg.Headers.Request)
	cfg.Headers.Response = normalizeProxyHeaderRules(cfg.Headers.Response)
	cfg.Transport.Protocol = strings.ToLower(strings.TrimSpace(cfg.Transport.Protocol))
	switch cfg.Transport.Protocol {
	case "h2c", "http1":
	default:
		cfg.Transport.Protocol = ""
	}
	cfg.Transport.TLSServerName = strings.TrimSpace(cfg.Transport.TLSServerName)
	cfg.Transport.DialTimeout = strings.TrimSpace(cfg.Transport.DialTimeout)
	cfg.Transport.ResponseHeaderTimeout = strings.TrimSpace(cfg.Transport.ResponseHeaderTimeout)
	cfg.Transport.ReadTimeout = strings.TrimSpace(cfg.Transport.ReadTimeout)
	cfg.Transport.WriteTimeout = strings.TrimSpace(cfg.Transport.WriteTimeout)
	cfg.Interception = normalizeReverseProxyInterceptionConfig(cfg.Interception)
	return cfg
}

func effectiveReverseProxyAdvancedConfig(cfg ReverseProxyAdvancedConfig, legacyInsecureSkipVerify bool) ReverseProxyAdvancedConfig {
	cfg = normalizeReverseProxyAdvancedConfig(cfg)
	if legacyInsecureSkipVerify {
		cfg.Transport.TLSInsecureSkipVerify = true
	}
	return cfg
}

func normalizeProxyHeaderRules(rules []ProxyHeaderRule) []ProxyHeaderRule {
	out := make([]ProxyHeaderRule, 0, len(rules))
	for _, rule := range rules {
		action := strings.ToLower(strings.TrimSpace(rule.Action))
		if action != "delete" {
			action = "set"
		}
		name := strings.TrimSpace(rule.Name)
		value := strings.TrimSpace(rule.Value)
		if name == "" {
			continue
		}
		if action == "delete" {
			value = ""
		}
		out = append(out, ProxyHeaderRule{Action: action, Name: name, Value: value})
	}
	return out
}

func normalizeReverseProxyInterceptionConfig(cfg ReverseProxyInterceptionConfig) ReverseProxyInterceptionConfig {
	if !cfg.Enabled {
		return ReverseProxyInterceptionConfig{}
	}
	out := ReverseProxyInterceptionConfig{Enabled: true, Rules: make([]ReverseProxyInterceptionRule, 0, len(cfg.Rules))}
	for idx, rule := range cfg.Rules {
		out.Rules = append(out.Rules, normalizeReverseProxyInterceptionRule(rule, idx+1))
	}
	return out
}

func normalizeReverseProxyInterceptionRule(rule ReverseProxyInterceptionRule, fallbackID int) ReverseProxyInterceptionRule {
	rule.ID = fallbackID
	statuses := make([]string, 0, len(rule.Statuses))
	seen := map[string]bool{}
	for _, raw := range rule.Statuses {
		status := strings.ToLower(strings.TrimSpace(raw))
		if status == "" || status == "default" {
			continue
		}
		if seen[status] {
			continue
		}
		seen[status] = true
		statuses = append(statuses, status)
	}
	rule.Statuses = statuses
	rule.HeaderName = strings.TrimSpace(rule.HeaderName)
	rule.HeaderValue = strings.TrimSpace(rule.HeaderValue)
	rule.Action = strings.ToLower(strings.TrimSpace(rule.Action))
	if rule.Action == "" {
		rule.Action = "error_page_template"
	}
	rule.RedirectURL = strings.TrimSpace(rule.RedirectURL)
	rule.Body = strings.TrimSpace(rule.Body)
	if rule.RedirectCode == 0 {
		rule.RedirectCode = http.StatusFound
	}
	rule.Headers = normalizeProxyHeaderRules(rule.Headers)
	return rule
}

func reverseProxyInterceptionStatusArgs(statuses []string) string {
	out := []string{}
	for _, status := range statuses {
		status = strings.ToLower(strings.TrimSpace(status))
		if status == "" || status == "default" {
			continue
		}
		out = append(out, status)
	}
	return strings.Join(out, " ")
}

func selectErrorResponseRuleForInterception(rules []ErrorResponseRule, statuses []string) (ErrorResponseRule, bool) {
	if len(rules) == 0 {
		return ErrorResponseRule{}, false
	}
	for _, status := range statuses {
		status = strings.ToLower(strings.TrimSpace(status))
		for _, rule := range rules {
			if errorResponseRuleMatchesStatus(rule, status) {
				return rule, true
			}
		}
	}
	for _, rule := range rules {
		for _, status := range rule.Statuses {
			if status == "default" {
				return rule, true
			}
		}
	}
	return rules[0], true
}

func errorResponseRuleMatchesStatus(rule ErrorResponseRule, status string) bool {
	if status == "" || status == "default" {
		return false
	}
	for _, candidate := range rule.Statuses {
		candidate = strings.ToLower(strings.TrimSpace(candidate))
		if candidate == status {
			return true
		}
		if len(candidate) == 3 && candidate[1:] == "xx" && len(status) == 3 && candidate[0] == status[0] {
			return true
		}
	}
	return false
}

func reverseProxyAdvancedNeedsBlock(cfg ReverseProxyAdvancedConfig) bool {
	hc := cfg.HealthCheck
	if hc.Enabled && (hc.URI != "" || hc.Interval != "" || hc.Timeout != "" || hc.Status != "") {
		return true
	}
	if hc.PassiveEnabled && (hc.FailDuration != "" || hc.MaxFails > 0 || hc.UnhealthyStatus != "") {
		return true
	}
	retry := cfg.Retry
	if retry.Enabled && (retry.TryDuration != "" || retry.TryInterval != "" || retry.Retries > 0 || retry.Methods != "") {
		return true
	}
	headers := cfg.Headers
	if headers.HostMode != "" || len(headers.Request) > 0 || len(headers.Response) > 0 {
		return true
	}
	if cfg.Interception.Enabled && len(cfg.Interception.Rules) > 0 {
		return true
	}
	return false
}

func reverseProxyTransportNeedsBlock(upstreams []ProxyUpstream, cfg ReverseProxyTransportConfig, legacyInsecureSkipVerify bool) bool {
	if cfg.Protocol != "" || cfg.TLSServerName != "" || cfg.DialTimeout != "" || cfg.ResponseHeaderTimeout != "" || cfg.ReadTimeout != "" || cfg.WriteTimeout != "" {
		return true
	}
	if (cfg.TLSInsecureSkipVerify || legacyInsecureSkipVerify) && upstreamsNeedInsecureSkipVerify(upstreams) {
		return true
	}
	return false
}

// caddyDefaultHealthURI 是 Caddy reverse_proxy 主动健康检查未配置 health_uri 时的默认路径。
// 必须在渲染和检测两侧保持一致，否则会出现「配置实际生效、但工具以为没启用」的错配。
const caddyDefaultHealthURI = "/"

// effectiveHealthCheckURI 返回主动健康检查实际会请求的路径。
// 未填路径时显式返回 Caddy 的默认值 "/"，而不是空串。
func effectiveHealthCheckURI(cfg ReverseProxyHealthCheckConfig) string {
	cfg = normalizeReverseProxyAdvancedConfig(ReverseProxyAdvancedConfig{HealthCheck: cfg}).HealthCheck
	if !cfg.Enabled {
		return ""
	}
	if cfg.URI == "" {
		return caddyDefaultHealthURI
	}
	return cfg.URI
}

func writeReverseProxyHealthCheckDirectives(b *strings.Builder, cfg ReverseProxyHealthCheckConfig, indent string) {
	if cfg.Enabled {
		// 显式写出有效路径（未填时即 Caddy 默认的 "/"），
		// 避免配置文件里看不到 health_uri、而 Caddy 却在探测 / 的隐藏行为。
		fmt.Fprintf(b, "%shealth_uri %s\n", indent, effectiveHealthCheckURI(cfg))
		if cfg.Interval != "" {
			fmt.Fprintf(b, "%shealth_interval %s\n", indent, cfg.Interval)
		}
		if cfg.Timeout != "" {
			fmt.Fprintf(b, "%shealth_timeout %s\n", indent, cfg.Timeout)
		}
		if cfg.Status != "" {
			fmt.Fprintf(b, "%shealth_status %s\n", indent, cfg.Status)
		}
	}
	if cfg.PassiveEnabled {
		if cfg.FailDuration != "" {
			fmt.Fprintf(b, "%sfail_duration %s\n", indent, cfg.FailDuration)
		}
		if cfg.MaxFails > 0 {
			fmt.Fprintf(b, "%smax_fails %d\n", indent, cfg.MaxFails)
		}
		if cfg.UnhealthyStatus != "" {
			fmt.Fprintf(b, "%sunhealthy_status %s\n", indent, cfg.UnhealthyStatus)
		}
	}
}

func writeReverseProxyRetryDirectives(b *strings.Builder, cfg ReverseProxyRetryConfig, indent string) {
	if !cfg.Enabled {
		return
	}
	if cfg.TryDuration != "" {
		fmt.Fprintf(b, "%slb_try_duration %s\n", indent, cfg.TryDuration)
	}
	if cfg.TryInterval != "" {
		fmt.Fprintf(b, "%slb_try_interval %s\n", indent, cfg.TryInterval)
	}
	if cfg.Retries > 0 {
		fmt.Fprintf(b, "%slb_retries %d\n", indent, cfg.Retries)
	}
	if cfg.Methods == "get_head" {
		fmt.Fprintf(b, "%slb_retry_match method GET HEAD\n", indent)
	}
}

func writeReverseProxyHeaderDirectives(b *strings.Builder, cfg ReverseProxyHeadersConfig, forcedHostHeader string, indent string) {
	if cfg.HostMode != "" {
		switch cfg.HostMode {
		case "host":
			fmt.Fprintf(b, "%sheader_up Host {host}\n", indent)
		case "upstream":
			fmt.Fprintf(b, "%sheader_up Host {upstream_hostport}\n", indent)
		case "custom":
			if cfg.HostValue != "" {
				fmt.Fprintf(b, "%sheader_up Host %s\n", indent, caddyQuote(cfg.HostValue))
			}
		}
	} else if forcedHostHeader != "" {
		fmt.Fprintf(b, "%sheader_up Host %s\n", indent, forcedHostHeader)
	}
	for _, rule := range cfg.Request {
		writeProxyHeaderRule(b, "header_up", rule, indent)
	}
	for _, rule := range cfg.Response {
		writeProxyHeaderRule(b, "header_down", rule, indent)
	}
}

func writeProxyHeaderRule(b *strings.Builder, directive string, rule ProxyHeaderRule, indent string) {
	if directive == "" {
		if rule.Action == "delete" {
			fmt.Fprintf(b, "%s-%s\n", indent, rule.Name)
			return
		}
		fmt.Fprintf(b, "%s%s %s\n", indent, rule.Name, caddyQuote(rule.Value))
		return
	}
	if rule.Action == "delete" {
		fmt.Fprintf(b, "%s%s -%s\n", indent, directive, rule.Name)
		return
	}
	fmt.Fprintf(b, "%s%s %s %s\n", indent, directive, rule.Name, caddyQuote(rule.Value))
}

func mergeProxyHeaderRules(rules []ProxyHeaderRule) []ProxyHeaderRule {
	out := []ProxyHeaderRule{}
	indexByName := map[string]int{}
	for _, rule := range normalizeProxyHeaderRules(rules) {
		name := strings.TrimSpace(rule.Name)
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		if idx, ok := indexByName[key]; ok {
			out[idx] = rule
			continue
		}
		indexByName[key] = len(out)
		out = append(out, rule)
	}
	return out
}

func writeReverseProxyTransportBlock(b *strings.Builder, upstreams []ProxyUpstream, cfg ReverseProxyTransportConfig, legacyInsecureSkipVerify bool, indent string) {
	if !reverseProxyTransportNeedsBlock(upstreams, cfg, legacyInsecureSkipVerify) {
		return
	}
	fmt.Fprintf(b, "%stransport http {\n", indent)
	switch cfg.Protocol {
	case "h2c":
		fmt.Fprintf(b, "%s    versions h2c 2\n", indent)
	case "http1":
		fmt.Fprintf(b, "%s    versions 1.1\n", indent)
	}
	if cfg.TLSServerName != "" {
		fmt.Fprintf(b, "%s    tls_server_name %s\n", indent, caddyQuote(cfg.TLSServerName))
	}
	if (cfg.TLSInsecureSkipVerify || legacyInsecureSkipVerify) && upstreamsNeedInsecureSkipVerify(upstreams) {
		fmt.Fprintf(b, "%s    tls_insecure_skip_verify\n", indent)
	}
	if cfg.DialTimeout != "" {
		fmt.Fprintf(b, "%s    dial_timeout %s\n", indent, cfg.DialTimeout)
	}
	if cfg.ResponseHeaderTimeout != "" {
		fmt.Fprintf(b, "%s    response_header_timeout %s\n", indent, cfg.ResponseHeaderTimeout)
	}
	if cfg.ReadTimeout != "" {
		fmt.Fprintf(b, "%s    read_timeout %s\n", indent, cfg.ReadTimeout)
	}
	if cfg.WriteTimeout != "" {
		fmt.Fprintf(b, "%s    write_timeout %s\n", indent, cfg.WriteTimeout)
	}
	fmt.Fprintf(b, "%s}\n", indent)
}

func writeReverseProxyInterceptionDirectives(b *strings.Builder, cfg ReverseProxyInterceptionConfig, indent string) {
	cfg = normalizeReverseProxyInterceptionConfig(cfg)
	if !cfg.Enabled || len(cfg.Rules) == 0 {
		return
	}
	for idx, rule := range cfg.Rules {
		if len(rule.Statuses) == 0 && rule.HeaderName == "" {
			continue
		}
		matcher := fmt.Sprintf("rp_intercept_%d", idx+1)
		fmt.Fprintf(b, "%s@%s {\n", indent, matcher)
		if statusArgs := reverseProxyInterceptionStatusArgs(rule.Statuses); statusArgs != "" {
			fmt.Fprintf(b, "%s    status %s\n", indent, statusArgs)
		}
		if rule.HeaderName != "" {
			headerValue := rule.HeaderValue
			if headerValue == "" {
				headerValue = "*"
			}
			fmt.Fprintf(b, "%s    header %s %s\n", indent, rule.HeaderName, caddyQuote(headerValue))
		}
		fmt.Fprintf(b, "%s}\n", indent)
		fmt.Fprintf(b, "%shandle_response @%s {\n", indent, matcher)
		writeReverseProxyInterceptionAction(b, rule, indent+"    ")
		fmt.Fprintf(b, "%s}\n", indent)
	}
}

func writeReverseProxyInterceptionAction(b *strings.Builder, rule ReverseProxyInterceptionRule, indent string) {
	switch rule.Action {
	case "error_page_template":
		writeReverseProxyInterceptionTemplateAction(b, rule, indent)
	case "redirect":
		fmt.Fprintf(b, "%sredir %s %d\n", indent, caddyQuote(rule.RedirectURL), rule.RedirectCode)
	case "respond":
		statusCode := rule.StatusCode
		if statusCode == 0 {
			statusCode = http.StatusOK
		}
		fmt.Fprintf(b, "%srespond %s %d\n", indent, caddyQuote(rule.Body), statusCode)
	case "headers":
		writeReverseProxyInterceptionHeaderAction(b, rule.Headers, indent)
	default:
		writeReverseProxyInterceptionHeaderAction(b, nil, indent)
	}
}

func writeReverseProxyInterceptionTemplateAction(b *strings.Builder, rule ReverseProxyInterceptionRule, indent string) {
	template, ok, err := errorResponseTemplateByID(rule.TemplateID)
	if err != nil || !ok || !template.Enabled {
		return
	}
	template = normalizeErrorResponseTemplate(template)
	if selected, ok := selectErrorResponseRuleForInterception(template.Rules, rule.Statuses); ok {
		writeErrorResponseRuleAction(b, template, selected, indent, "{rp.status_code}")
	}
}

func writeReverseProxyInterceptionHeaderAction(b *strings.Builder, rules []ProxyHeaderRule, indent string) {
	for _, rule := range rules {
		writeProxyHeaderRule(b, "header", rule, indent)
	}
	fmt.Fprintf(b, "%scopy_response\n", indent)
}

func upstreamsNeedInsecureSkipVerify(upstreams []ProxyUpstream) bool {
	for _, upstream := range upstreams {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(upstream.Backend)), "https://") {
			return true
		}
	}
	return false
}

func proxyUpstreamHostPort(backend string) string {
	cleanBackend, _ := sanitizeBackendURL(backend)
	if idx := strings.Index(cleanBackend, "://"); idx != -1 {
		return cleanBackend[idx+3:]
	}
	return cleanBackend
}

func normalizeLoadBalancingPolicy(policy string) string {
	switch strings.ToLower(strings.TrimSpace(policy)) {
	case "random", "round_robin", "weighted_round_robin", "least_conn", "first", "ip_hash", "client_ip_hash", "uri_hash":
		return strings.ToLower(strings.TrimSpace(policy))
	default:
		return ""
	}
}

func proxyLoadBalancingPolicyLine(policy string, upstreams []ProxyUpstream) string {
	normalized := normalizeLoadBalancingPolicy(policy)
	if normalized == "" {
		return ""
	}
	if normalized != "weighted_round_robin" {
		return normalized
	}
	weights := make([]string, 0, len(upstreams))
	for _, upstream := range upstreams {
		weight := upstream.Weight
		if weight <= 0 {
			weight = 1
		}
		weights = append(weights, strconv.Itoa(weight))
	}
	if len(weights) == 0 {
		return ""
	}
	return normalized + " " + strings.Join(weights, " ")
}

func normalizeSiteProxyConfig(s *Site) {
	if s == nil {
		return
	}
	s.Response = normalizeResponseOptimizationConfig(s.Response)
	s.AccessLog = normalizeAccessLogConfig(s.AccessLog, s.Name)
	s.ErrorHandling = normalizeErrorHandlingConfig(s.ErrorHandling)
	s.WAF = normalizeWAFConfig(s.WAF)
	normalizeRootRedirectConfig(s)
	s.ReverseProxy = normalizeReverseProxyAdvancedConfig(s.ReverseProxy)
	s.Upstreams = normalizeProxyUpstreams(s.Upstreams, s.Backend)
	if len(s.Upstreams) > 0 {
		s.Backend = s.Upstreams[0].Backend
	}
	s.LoadBalancingPolicy = normalizeLoadBalancingPolicy(s.LoadBalancingPolicy)
	for i := range s.Locations {
		loc := &s.Locations[i]
		fallback := loc.Backend
		if fallback == "" {
			fallback = s.Backend
		}
		loc.Upstreams = normalizeProxyUpstreams(loc.Upstreams, fallback)
		if len(loc.Upstreams) > 0 {
			loc.ForwardScheme = loc.Upstreams[0].ForwardScheme
			loc.ForwardHost = loc.Upstreams[0].ForwardHost
			loc.ForwardPort = loc.Upstreams[0].ForwardPort
			if loc.Backend == "" {
				loc.Backend = loc.Upstreams[0].Backend
			}
		}
		loc.LoadBalancingPolicy = normalizeLoadBalancingPolicy(loc.LoadBalancingPolicy)
		loc.ReverseProxyMode = strings.ToLower(strings.TrimSpace(loc.ReverseProxyMode))
		if loc.ReverseProxyMode != "custom" {
			loc.ReverseProxyMode = "inherit"
			loc.ReverseProxy = ReverseProxyAdvancedConfig{}
		} else {
			loc.ReverseProxy = normalizeReverseProxyAdvancedConfig(loc.ReverseProxy)
		}
	}
}

func normalizeSiteStaticConfig(s *Site) {
	if s == nil {
		return
	}
	mode := normalizeStaticMode(s.StaticMode)
	s.RootPath = strings.TrimSpace(s.RootPath)
	s.StaticMode = mode
	s.IndexFile = normalizeStaticIndexFile(mode, s.IndexFile)
	s.Response = normalizeResponseOptimizationConfig(s.Response)
	s.AccessLog = normalizeAccessLogConfig(s.AccessLog, s.Name)
	s.ErrorHandling = normalizeErrorHandlingConfig(s.ErrorHandling)
	s.WAF = normalizeWAFConfig(s.WAF)
	normalizeRootRedirectConfig(s)
	if mode != "static" {
		s.DirectoryBrowsing = false
	}
	s.Backend = ""
	s.Upstreams = nil
	s.LoadBalancingPolicy = ""
	s.Locations = nil
	s.ReverseProxy = ReverseProxyAdvancedConfig{}
	s.UpstreamInsecureSkipVerify = false
	s.ForwardAuth = ForwardAuthConfig{}
}

func normalizeRootRedirectConfig(s *Site) {
	if s == nil {
		return
	}
	s.RootRedirectPath = strings.TrimSpace(s.RootRedirectPath)
	if s.RootRedirectPath == "" {
		s.RootRedirectCode = 0
		return
	}
	if s.RootRedirectCode == 0 {
		s.RootRedirectCode = http.StatusFound
	}
}

func validateRootRedirectConfig(s Site) error {
	target := strings.TrimSpace(s.RootRedirectPath)
	if target == "" {
		return nil
	}
	if hasControlChars(target) || strings.ContainsAny(target, " \t\r\n{}\\") {
		return errors.New("首页跳转路径包含无效字符")
	}
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") {
		return errors.New("首页跳转路径必须以单个 / 开头，例如 /d")
	}
	parsed, err := url.ParseRequestURI(target)
	if err != nil || parsed.IsAbs() || parsed.Host != "" {
		return errors.New("首页跳转路径无效，例如应填写 /d")
	}
	if path.Clean(parsed.Path) == "/" {
		return errors.New("首页跳转路径不能是 /，否则会形成重定向循环")
	}
	switch s.RootRedirectCode {
	case 0, http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return nil
	default:
		return errors.New("首页跳转状态码必须为 301、302、307 或 308")
	}
}

func validateHTTPOnlyListenPorts(s Site) error {
	if !s.NoTLS {
		return nil
	}
	for _, domain := range splitDomains(s.Domain) {
		if _, port, ok := splitHostListenPort(domain); ok && port == 443 {
			return errors.New("仅 HTTP 模式不能监听 443；请留空/使用 80，或启用 SSL")
		}
	}
	return nil
}

func validateSiteProxyConfig(s Site) error {
	if strings.TrimSpace(s.Backend) == "" && len(s.Upstreams) == 0 {
		return errors.New("后端地址不能为空")
	}
	if err := validateHTTPOnlyListenPorts(s); err != nil {
		return err
	}
	if err := validateRootRedirectConfig(s); err != nil {
		return err
	}
	if err := validateResponseOptimizationConfig(s.Response, "响应优化"); err != nil {
		return err
	}
	if err := validateAccessLogConfig(s.AccessLog, s.Name, "访问日志"); err != nil {
		return err
	}
	if err := validateErrorHandlingConfig(s.ErrorHandling, "错误处理"); err != nil {
		return err
	}
	if err := validateProxyUpstreams(normalizeProxyUpstreams(s.Upstreams, s.Backend), s.LoadBalancingPolicy, "默认上游"); err != nil {
		return err
	}
	if err := validateReverseProxyAdvancedConfig(s.ReverseProxy, "默认反代高级"); err != nil {
		return err
	}
	for _, loc := range s.Locations {
		label := "路径规则"
		if strings.TrimSpace(loc.Path) != "" {
			label = fmt.Sprintf("路径规则 %s", strings.TrimSpace(loc.Path))
		}
		fallback := loc.Backend
		if fallback == "" {
			fallback = s.Backend
		}
		if err := validateProxyUpstreams(normalizeProxyUpstreams(loc.Upstreams, fallback), loc.LoadBalancingPolicy, label); err != nil {
			return err
		}
		mode := strings.ToLower(strings.TrimSpace(loc.ReverseProxyMode))
		if mode != "" && mode != "inherit" && mode != "custom" {
			return fmt.Errorf("%s 的反代高级模式无效", label)
		}
		if mode == "custom" {
			if err := validateReverseProxyAdvancedConfig(loc.ReverseProxy, label+" 反代高级"); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateSiteStaticConfig(s Site) error {
	if err := validateHTTPOnlyListenPorts(s); err != nil {
		return err
	}
	if err := validateRootRedirectConfig(s); err != nil {
		return err
	}
	if err := validateResponseOptimizationConfig(s.Response, "响应优化"); err != nil {
		return err
	}
	if err := validateAccessLogConfig(s.AccessLog, s.Name, "访问日志"); err != nil {
		return err
	}
	if err := validateErrorHandlingConfig(s.ErrorHandling, "错误处理"); err != nil {
		return err
	}
	rootPath := strings.TrimSpace(s.RootPath)
	if rootPath == "" {
		return errors.New("静态站点目录不能为空")
	}
	if hasControlChars(rootPath) {
		return errors.New("静态站点目录不能包含控制字符")
	}
	if !strings.HasPrefix(rootPath, "/") && !filepath.IsAbs(rootPath) {
		return errors.New("静态站点目录必须是容器内绝对路径，例如 /srv/sites/app")
	}
	mode := normalizeStaticMode(s.StaticMode)
	if mode == "spa" {
		if err := validateStaticFallbackPath(normalizeStaticIndexFile(mode, s.IndexFile)); err != nil {
			return err
		}
	}
	return nil
}

func validateStaticFallbackPath(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return errors.New("SPA fallback 文件不能为空")
	}
	if !strings.HasPrefix(value, "/") {
		return errors.New("SPA fallback 文件必须以 / 开头")
	}
	if hasControlChars(value) || strings.ContainsAny(value, " \t\r\n") {
		return errors.New("SPA fallback 文件不能包含空白或控制字符")
	}
	if strings.ContainsAny(value, "{}") {
		return errors.New("SPA fallback 文件不能包含 Caddy 占位符")
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == ".." {
			return errors.New("SPA fallback 文件不能包含 .. 路径段")
		}
	}
	return nil
}

func normalizeResponseOptimizationConfig(cfg ResponseOptimizationConfig) ResponseOptimizationConfig {
	cfg.CacheControlValue = strings.TrimSpace(cfg.CacheControlValue)
	if cfg.CacheControlEnabled && cfg.CacheControlValue == "" {
		cfg.CacheControlValue = defaultCacheControlValue
	}
	if !cfg.CacheControlEnabled {
		cfg.CacheControlValue = ""
	}
	if cfg.PolicyTemplateID < 0 {
		// Built-in templates intentionally use stable negative IDs.
		return cfg
	}
	return cfg
}

func validateResponseOptimizationConfig(cfg ResponseOptimizationConfig, label string) error {
	normalized := normalizeResponseOptimizationConfig(cfg)
	value := strings.TrimSpace(normalized.CacheControlValue)
	if cfg.CacheControlEnabled && value == "" {
		return fmt.Errorf("%s Cache-Control 不能为空", label)
	}
	if value != "" && hasControlChars(value) {
		return fmt.Errorf("%s Cache-Control 不能包含控制字符", label)
	}
	if normalized.PolicyTemplateID != 0 {
		template, ok, err := headerPolicyTemplateByID(normalized.PolicyTemplateID)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%s 策略模板不存在", label)
		}
		if !template.Enabled {
			return fmt.Errorf("%s 策略模板已停用", label)
		}
	}
	return nil
}

func normalizeAccessLogConfig(cfg AccessLogConfig, siteName string) AccessLogConfig {
	cfg.Format = strings.ToLower(strings.TrimSpace(cfg.Format))
	if cfg.Format == "" {
		cfg.Format = defaultAccessLogFormat
	}
	cfg.OutputFile = normalizeAccessLogOutputFile(cfg.OutputFile, siteName)
	cfg.RollSize = strings.TrimSpace(cfg.RollSize)
	if cfg.RollSize == "" {
		cfg.RollSize = defaultAccessLogRollSize
	}
	if cfg.RollKeep <= 0 {
		cfg.RollKeep = defaultAccessLogRollKeep
	}
	if cfg.RollKeepDays < 0 {
		cfg.RollKeepDays = 0
	}
	if cfg.RollKeepDays == 0 {
		cfg.RollKeepDays = defaultAccessLogRollKeepDays
	}
	return cfg
}

func normalizeAccessLogOutputFile(value string, siteName string) string {
	value = strings.TrimSpace(filepath.ToSlash(value))
	if value == "" {
		return defaultAccessLogOutputFile(siteName)
	}
	clean := path.Clean(value)
	if clean == "." || clean == "/" {
		return defaultAccessLogOutputFile(siteName)
	}
	hasWindowsDrive := len(clean) >= 3 && clean[1] == ':' && clean[2] == '/'
	if !strings.HasPrefix(clean, "/") && !hasWindowsDrive {
		clean = "/" + clean
	}
	return clean
}

func defaultAccessLogOutputFile(siteName string) string {
	name := strings.TrimSpace(siteName)
	if name == "" {
		name = "site"
	}
	return normalizedAccessLogDir() + "/" + sanitizeAccessLogFileName(name) + ".log"
}

func normalizedAccessLogDir() string {
	dir := path.Clean(filepath.ToSlash(strings.TrimSpace(accessLogDir)))
	if dir == "." || dir == "/" {
		return "/config/access-logs"
	}
	hasWindowsDrive := len(dir) >= 3 && dir[1] == ':' && dir[2] == '/'
	if !strings.HasPrefix(dir, "/") && !hasWindowsDrive {
		dir = "/" + dir
	}
	return strings.TrimRight(dir, "/")
}

func sanitizeAccessLogFileName(value string) string {
	var b strings.Builder
	for _, r := range value {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
			continue
		}
		b.WriteByte('_')
	}
	out := strings.Trim(b.String(), "._-")
	if out == "" {
		return "site"
	}
	return out
}

func validateAccessLogConfig(cfg AccessLogConfig, siteName string, label string) error {
	normalized := normalizeAccessLogConfig(cfg, siteName)
	if normalized.Format != "json" && normalized.Format != "console" {
		return fmt.Errorf("%s格式无效", label)
	}
	if hasControlChars(normalized.OutputFile) {
		return fmt.Errorf("%s输出文件不能包含控制字符", label)
	}
	prefix := normalizedAccessLogDir() + "/"
	if !strings.HasPrefix(normalized.OutputFile, prefix) {
		return fmt.Errorf("%s输出文件必须位于 %s", label, accessLogDir)
	}
	rel := strings.TrimPrefix(normalized.OutputFile, prefix)
	if rel == "" || strings.Contains(rel, "/") || strings.Contains(rel, "\\") {
		return fmt.Errorf("%s输出文件必须是 %s 下的直接文件", label, accessLogDir)
	}
	if !accessLogRollSizeRe.MatchString(normalized.RollSize) {
		return fmt.Errorf("%s单文件大小必须类似 10MiB、100MB", label)
	}
	if normalized.RollKeep <= 0 {
		return fmt.Errorf("%s保留文件数必须大于 0", label)
	}
	if normalized.RollKeepDays < 0 {
		return fmt.Errorf("%s保留天数不能小于 0", label)
	}
	return nil
}

func normalizeErrorHandlingConfig(cfg ErrorHandlingConfig) ErrorHandlingConfig {
	if !cfg.Enabled {
		return ErrorHandlingConfig{}
	}
	if cfg.TemplateID <= 0 {
		return ErrorHandlingConfig{Enabled: true}
	}
	return cfg
}

func validateErrorHandlingConfig(cfg ErrorHandlingConfig, label string) error {
	cfg = normalizeErrorHandlingConfig(cfg)
	if !cfg.Enabled {
		return nil
	}
	if cfg.TemplateID <= 0 {
		return fmt.Errorf("%s模板不能为空", label)
	}
	templates, err := loadErrorResponseTemplates()
	if err != nil {
		return err
	}
	for _, tmpl := range templates {
		if tmpl.ID == cfg.TemplateID {
			return nil
		}
	}
	return fmt.Errorf("%s模板不存在", label)
}

func normalizedErrorPagesDir() string {
	dir := path.Clean(filepath.ToSlash(strings.TrimSpace(errorPagesDir)))
	if dir == "." || dir == "/" {
		return "/config/error-pages"
	}
	hasWindowsDrive := len(dir) >= 3 && dir[1] == ':' && dir[2] == '/'
	if !strings.HasPrefix(dir, "/") && !hasWindowsDrive {
		dir = "/" + dir
	}
	return strings.TrimRight(dir, "/")
}

func defaultErrorResponseStaticRoot(item *ErrorResponseTemplate) string {
	id := item.ID
	if id <= 0 {
		id = stableID(defaultString(item.Name, "default"))
	}
	return normalizedErrorPagesDir() + "/" + sanitizeAccessLogFileName(fmt.Sprintf("%d", id))
}

func normalizeErrorResponseStaticRoot(value string) string {
	value = strings.TrimSpace(filepath.ToSlash(value))
	if value == "" {
		return normalizedErrorPagesDir()
	}
	clean := path.Clean(value)
	if clean == "." || clean == "/" {
		return normalizedErrorPagesDir()
	}
	hasWindowsDrive := len(clean) >= 3 && clean[1] == ':' && clean[2] == '/'
	if !strings.HasPrefix(clean, "/") && !hasWindowsDrive {
		clean = "/" + clean
	}
	return strings.TrimRight(clean, "/")
}

func normalizeErrorResponseRule(rule ErrorResponseRule, fallbackID int) ErrorResponseRule {
	rule.ID = fallbackID
	rule.Action = strings.ToLower(strings.TrimSpace(rule.Action))
	if rule.Action == "" {
		rule.Action = "static_file"
	}
	statuses := make([]string, 0, len(rule.Statuses))
	seen := map[string]bool{}
	for _, raw := range rule.Statuses {
		status := strings.ToLower(strings.TrimSpace(raw))
		if status == "" || status == "default" {
			status = "default"
		}
		if seen[status] {
			continue
		}
		seen[status] = true
		statuses = append(statuses, status)
	}
	if len(statuses) == 0 {
		statuses = []string{"default"}
	}
	rule.Statuses = statuses
	rule.StaticFile = normalizeErrorResponseStaticFile(rule.StaticFile)
	rule.RedirectURL = strings.TrimSpace(rule.RedirectURL)
	rule.Upstream = strings.TrimSpace(rule.Upstream)
	rule.Body = strings.TrimSpace(rule.Body)
	if rule.RedirectCode == 0 {
		rule.RedirectCode = http.StatusFound
	}
	return rule
}

func normalizeErrorResponseStaticFile(value string) string {
	value = strings.TrimSpace(filepath.ToSlash(value))
	if value == "" {
		return "/default.html"
	}
	clean := path.Clean(value)
	if clean == "." || clean == "/" {
		return "/default.html"
	}
	if !strings.HasPrefix(clean, "/") {
		clean = "/" + clean
	}
	return clean
}

func validateErrorResponseTemplate(item ErrorResponseTemplate) error {
	item = normalizeErrorResponseTemplate(item)
	if strings.TrimSpace(item.Name) == "" {
		return errors.New("模板名称不能为空")
	}
	if hasControlChars(item.Name) || hasControlChars(item.Description) {
		return errors.New("模板名称和描述不能包含控制字符")
	}
	if len(item.Rules) == 0 {
		return errors.New("至少需要一条错误响应规则")
	}
	if err := validateErrorResponseStaticRoot(item.StaticRoot); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, rule := range item.Rules {
		if err := validateErrorResponseRule(rule); err != nil {
			return err
		}
		for _, status := range rule.Statuses {
			if seen[status] {
				return fmt.Errorf("状态 %s 不能配置多条规则", status)
			}
			seen[status] = true
		}
	}
	return nil
}

func normalizeErrorResponseTemplate(item ErrorResponseTemplate) ErrorResponseTemplate {
	stampErrorResponseTemplate(&item, "", false)
	return item
}

func validateErrorResponseStaticRoot(value string) error {
	root := normalizeErrorResponseStaticRoot(value)
	if hasControlChars(root) {
		return errors.New("错误页目录不能包含控制字符")
	}
	prefix := normalizedErrorPagesDir() + "/"
	if root != normalizedErrorPagesDir() && !strings.HasPrefix(root, prefix) {
		return fmt.Errorf("错误页目录必须位于 %s", errorPagesDir)
	}
	for _, segment := range strings.Split(strings.Trim(root, "/"), "/") {
		if segment == ".." {
			return errors.New("错误页目录不能包含 .. 路径段")
		}
	}
	return nil
}

func validateErrorResponseRule(rule ErrorResponseRule) error {
	for _, status := range rule.Statuses {
		if !validErrorResponseStatus(status) {
			return fmt.Errorf("错误状态 %s 无效", status)
		}
	}
	switch rule.Action {
	case "static_file":
		if err := validateErrorResponseStaticFile(rule.StaticFile); err != nil {
			return err
		}
	case "redirect":
		if rule.RedirectURL == "" {
			return errors.New("跳转地址不能为空")
		}
		if hasControlChars(rule.RedirectURL) {
			return errors.New("跳转地址不能包含控制字符")
		}
		u, err := url.Parse(rule.RedirectURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return errors.New("跳转地址必须是完整 URL")
		}
		if rule.RedirectCode < 300 || rule.RedirectCode > 399 {
			return errors.New("跳转状态码必须是 3xx")
		}
	case "reverse_proxy":
		if rule.Upstream == "" {
			return errors.New("错误页反代地址不能为空")
		}
		if hasControlChars(rule.Upstream) {
			return errors.New("错误页反代地址不能包含控制字符")
		}
		u, err := url.Parse(rule.Upstream)
		if err != nil || u.Scheme == "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return errors.New("错误页反代地址必须是 http/https URL")
		}
	case "respond":
		if rule.Body == "" {
			return errors.New("响应内容不能为空")
		}
		if hasDisallowedTextControlChars(rule.Body) {
			return errors.New("响应内容不能包含控制字符")
		}
	default:
		return errors.New("错误响应动作无效")
	}
	return nil
}

func validateErrorResponseStaticFile(value string) error {
	value = normalizeErrorResponseStaticFile(value)
	if hasControlChars(value) || strings.ContainsAny(value, " \t\r\n") {
		return errors.New("错误页文件不能包含空白或控制字符")
	}
	if strings.ContainsAny(value, "{}") {
		return errors.New("错误页文件不能包含 Caddy 占位符")
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == ".." {
			return errors.New("错误页文件不能包含 .. 路径段")
		}
	}
	return nil
}

func validErrorResponseStatus(value string) bool {
	switch value {
	case "default", "4xx", "5xx":
		return true
	}
	if len(value) != 3 {
		return false
	}
	code, err := strconv.Atoi(value)
	return err == nil && code >= 400 && code <= 599
}

func validateReverseProxyAdvancedConfig(cfg ReverseProxyAdvancedConfig, label string) error {
	rawRetryMethods := strings.ToLower(strings.TrimSpace(cfg.Retry.Methods))
	if rawRetryMethods != "" && rawRetryMethods != "get_head" {
		return fmt.Errorf("%s 重试方法无效", label)
	}
	rawHostMode := strings.ToLower(strings.TrimSpace(cfg.Headers.HostMode))
	if rawHostMode != "" && rawHostMode != "host" && rawHostMode != "upstream" && rawHostMode != "custom" {
		return fmt.Errorf("%s Host 头策略无效", label)
	}
	rawProtocol := strings.ToLower(strings.TrimSpace(cfg.Transport.Protocol))
	if rawProtocol != "" && rawProtocol != "h2c" && rawProtocol != "http1" {
		return fmt.Errorf("%s Transport 协议无效", label)
	}
	if cfg.HealthCheck.MaxFails < 0 {
		return fmt.Errorf("%s 最大失败次数不能小于 0", label)
	}
	if cfg.Retry.Retries < 0 {
		return fmt.Errorf("%s 重试次数不能小于 0", label)
	}
	cfg = normalizeReverseProxyAdvancedConfig(cfg)
	hc := cfg.HealthCheck
	if hc.Enabled {
		if hc.URI == "" {
			return fmt.Errorf("%s 启用主动健康检查时必须填写检查路径", label)
		}
		if hc.URI != "" && (!strings.HasPrefix(hc.URI, "/") || hasControlChars(hc.URI)) {
			return fmt.Errorf("%s 的健康检查路径必须以 / 开头且不能包含控制字符", label)
		}
		if err := validateOptionalCaddyDuration(hc.Interval, label+" 健康检查间隔"); err != nil {
			return err
		}
		if err := validateOptionalCaddyDuration(hc.Timeout, label+" 健康检查超时"); err != nil {
			return err
		}
		if err := validateHealthCheckStatus(hc.Status, label+" 健康检查状态码"); err != nil {
			return err
		}
		// 探测频率直接决定「路径配错时错误日志堆积的速度」，这里拦住两类放大配置。
		if err := validateHealthCheckProbeSafety(hc, label); err != nil {
			return err
		}
	}
	if hc.PassiveEnabled {
		if hc.FailDuration == "" {
			return fmt.Errorf("%s 启用被动健康检查时必须填写失败窗口", label)
		}
		if err := validateOptionalCaddyDuration(hc.FailDuration, label+" 被动失败窗口"); err != nil {
			return err
		}
		if err := validateHealthCheckStatus(hc.UnhealthyStatus, label+" 被动失败状态码"); err != nil {
			return err
		}
	}
	retry := cfg.Retry
	if retry.Enabled {
		if err := validateOptionalCaddyDuration(retry.TryDuration, label+" 重试总时长"); err != nil {
			return err
		}
		if err := validateOptionalCaddyDuration(retry.TryInterval, label+" 重试间隔"); err != nil {
			return err
		}
	}
	headers := cfg.Headers
	if headers.HostValue != "" && hasControlChars(headers.HostValue) {
		return fmt.Errorf("%s 自定义 Host 不能包含控制字符", label)
	}
	if headers.HostMode == "custom" && strings.TrimSpace(headers.HostValue) == "" {
		return fmt.Errorf("%s 自定义 Host 不能为空", label)
	}
	if err := validateProxyHeaderRules(headers.Request, label+" 请求头"); err != nil {
		return err
	}
	if err := validateProxyHeaderRules(headers.Response, label+" 响应头"); err != nil {
		return err
	}
	if err := validateReverseProxyInterceptionConfig(cfg.Interception, label+" 响应拦截"); err != nil {
		return err
	}
	transport := cfg.Transport
	if transport.TLSServerName != "" && hasControlChars(transport.TLSServerName) {
		return fmt.Errorf("%s TLS Server Name 不能包含控制字符", label)
	}
	for _, item := range []struct {
		value string
		name  string
	}{
		{transport.DialTimeout, "连接超时"},
		{transport.ResponseHeaderTimeout, "响应头超时"},
		{transport.ReadTimeout, "读超时"},
		{transport.WriteTimeout, "写超时"},
	} {
		if err := validateOptionalCaddyDuration(item.value, label+" "+item.name); err != nil {
			return err
		}
	}
	return nil
}

func validateReverseProxyInterceptionConfig(cfg ReverseProxyInterceptionConfig, label string) error {
	rawRules := cfg.Rules
	if cfg.Enabled {
		for idx, rawRule := range rawRules {
			rule := normalizeReverseProxyInterceptionRule(rawRule, idx+1)
			if len(rule.Statuses) == 0 && rule.HeaderName == "" {
				return fmt.Errorf("%s 规则必须配置状态码或 Header 条件", label)
			}
		}
	}
	cfg = normalizeReverseProxyInterceptionConfig(cfg)
	if !cfg.Enabled {
		return nil
	}
	if len(rawRules) > 0 && len(cfg.Rules) == 0 {
		return fmt.Errorf("%s 至少需要一条有效规则", label)
	}
	templates, err := loadErrorResponseTemplates()
	if err != nil {
		return err
	}
	templateIDs := map[int]bool{}
	for _, tmpl := range templates {
		if tmpl.Enabled {
			templateIDs[tmpl.ID] = true
		}
	}
	for _, rule := range cfg.Rules {
		for _, status := range rule.Statuses {
			if !validReverseProxyInterceptionStatus(status) {
				return fmt.Errorf("%s 状态 %s 无效", label, status)
			}
		}
		if rule.HeaderName != "" && !headerNameRe.MatchString(rule.HeaderName) {
			return fmt.Errorf("%s Header 名称无效: %s", label, rule.HeaderName)
		}
		if hasControlChars(rule.HeaderValue) {
			return fmt.Errorf("%s Header 值不能包含控制字符", label)
		}
		switch rule.Action {
		case "error_page_template":
			if rule.TemplateID <= 0 {
				return fmt.Errorf("%s 错误页模板不能为空", label)
			}
			if !templateIDs[rule.TemplateID] {
				return fmt.Errorf("%s 错误页模板不存在或已停用", label)
			}
		case "redirect":
			if rule.RedirectURL == "" {
				return fmt.Errorf("%s 跳转地址不能为空", label)
			}
			if hasControlChars(rule.RedirectURL) {
				return fmt.Errorf("%s 跳转地址不能包含控制字符", label)
			}
			u, err := url.Parse(rule.RedirectURL)
			if err != nil || u.Scheme == "" || u.Host == "" {
				return fmt.Errorf("%s 跳转地址必须是完整 URL", label)
			}
			if rule.RedirectCode < 300 || rule.RedirectCode > 399 {
				return fmt.Errorf("%s 跳转状态码必须是 3xx", label)
			}
		case "respond":
			if rule.Body == "" {
				return fmt.Errorf("%s 固定响应内容不能为空", label)
			}
			if hasDisallowedTextControlChars(rule.Body) {
				return fmt.Errorf("%s 固定响应内容不能包含控制字符", label)
			}
			if rule.StatusCode != 0 && (rule.StatusCode < 100 || rule.StatusCode > 599) {
				return fmt.Errorf("%s 固定响应状态码必须是 100-599", label)
			}
		case "headers":
			if len(rule.Headers) == 0 {
				return fmt.Errorf("%s 改 Header 动作至少需要一条 Header 规则", label)
			}
			if err := validateProxyHeaderRules(rule.Headers, label+" 改 Header"); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s 动作无效", label)
		}
	}
	return nil
}

func validReverseProxyInterceptionStatus(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "default" {
		return true
	}
	if len(value) == 3 && value[1:] == "xx" {
		return value[0] >= '1' && value[0] <= '5'
	}
	if len(value) != 3 {
		return false
	}
	code, err := strconv.Atoi(value)
	return err == nil && code >= 100 && code <= 599
}

func validateOptionalCaddyDuration(value string, label string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if hasControlChars(value) {
		return fmt.Errorf("%s 不能包含控制字符", label)
	}
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 {
		return fmt.Errorf("%s 必须是有效时长，例如 250ms、5s、1m", label)
	}
	return nil
}

// minHealthCheckInterval 是主动健康检查允许的最小间隔。
// 间隔决定「路径配错时错误日志的堆积速率」：1s 间隔一天就是 8.6 万条。
const minHealthCheckInterval = time.Second

// validateHealthCheckProbeSafety 校验健康检查的探测频率组合。
//
// 两类配置会在检查路径配错时显著放大错误日志，这里直接拦在保存前：
//   - 间隔过密：产生速率成倍上升；
//   - 超时大于等于间隔：探测会首尾重叠，形成持续压力。
func validateHealthCheckProbeSafety(cfg ReverseProxyHealthCheckConfig, label string) error {
	intervalText := strings.TrimSpace(cfg.Interval)
	timeoutText := strings.TrimSpace(cfg.Timeout)
	interval, intervalErr := time.ParseDuration(intervalText)
	timeout, timeoutErr := time.ParseDuration(timeoutText)

	if intervalText != "" && intervalErr == nil && interval < minHealthCheckInterval {
		return fmt.Errorf("%s 的健康检查间隔不能小于 %s，过密探测会在路径配错时快速堆积日志",
			label, minHealthCheckInterval)
	}
	if intervalText != "" && timeoutText != "" && intervalErr == nil && timeoutErr == nil && timeout >= interval {
		return fmt.Errorf("%s 的健康检查超时（%s）必须小于检查间隔（%s），否则探测会重叠执行",
			label, timeoutText, intervalText)
	}
	return nil
}

// validateHealthCheckStatus 校验健康检查的状态码或区间。
// Caddy 的 health_status 支持精确码（200）与 2xx 风格区间，两者都接受。
func validateHealthCheckStatus(value string, label string) error {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return nil
	}
	if reverseProxyStatusRe.MatchString(value) {
		return nil
	}
	if len(value) == 3 && value[1] == 'x' && value[2] == 'x' && value[0] >= '1' && value[0] <= '5' {
		return nil
	}
	return fmt.Errorf("%s 必须是三位状态码（如 200）或区间（如 2xx）", label)
}

func validateProxyHeaderRules(rules []ProxyHeaderRule, label string) error {
	for _, rawRule := range rules {
		action := strings.ToLower(strings.TrimSpace(rawRule.Action))
		if action != "" && action != "set" && action != "delete" {
			return fmt.Errorf("%s %s 操作无效", label, strings.TrimSpace(rawRule.Name))
		}
		name := strings.TrimSpace(rawRule.Name)
		if name == "" {
			continue
		}
		if !headerNameRe.MatchString(name) {
			return fmt.Errorf("%s %s 名称无效", label, name)
		}
		if hasControlChars(rawRule.Value) {
			return fmt.Errorf("%s %s 值不能包含控制字符", label, name)
		}
	}
	return nil
}

func hasControlChars(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func hasDisallowedTextControlChars(value string) bool {
	for _, r := range value {
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validateProxyUpstreams(upstreams []ProxyUpstream, policy string, label string) error {
	if normalizeLoadBalancingPolicy(policy) == "" && strings.TrimSpace(policy) != "" {
		return fmt.Errorf("%s 的负载均衡策略无效", label)
	}
	if len(upstreams) == 0 {
		return fmt.Errorf("%s 不能为空", label)
	}
	firstScheme := ""
	for _, upstream := range upstreams {
		if strings.TrimSpace(upstream.ForwardHost) == "" || upstream.ForwardPort <= 0 || upstream.ForwardPort > 65535 {
			return fmt.Errorf("%s 包含无效上游", label)
		}
		if upstream.Weight < 0 {
			return fmt.Errorf("%s 的权重不能小于 0", label)
		}
		scheme := strings.ToLower(strings.TrimSpace(upstream.ForwardScheme))
		if scheme != "http" && scheme != "https" {
			return fmt.Errorf("%s 的协议必须为 http 或 https", label)
		}
		if firstScheme == "" {
			firstScheme = scheme
		} else if firstScheme != scheme {
			return fmt.Errorf("%s 不能混用 http 和 https 上游", label)
		}
	}
	return nil
}

// sanitizeBackendURL 从可能包含路径的 backend 中提取 scheme://host:port 部分，
// 并返回需要在 reverse_proxy 中附加的 uri rewrite 指令（如果有路径的话）。
func sanitizeBackendURL(raw string) (clean string, upstreamPath string) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		return raw, ""
	}
	schemeEnd := strings.Index(raw, "://")
	scheme := raw[:schemeEnd]
	rest := raw[schemeEnd+3:]

	// 将 rest 拆为 host[:port] + path
	hostPort := rest
	upstreamPath = ""
	if slash := strings.Index(rest, "/"); slash != -1 {
		hostPort = rest[:slash]
		upstreamPath = strings.TrimRight(rest[slash:], "/")
	}

	return scheme + "://" + hostPort, upstreamPath
}

// splitHostAndPath 从可能包含路径的 host 字段中分离出纯 host 和路径部分。
// 例如 "10.0.0.1/environments" → ("10.0.0.1", "/environments")
func splitHostAndPath(raw string) (host string, path string) {
	raw = strings.TrimSpace(raw)
	if slash := strings.Index(raw, "/"); slash != -1 {
		return raw[:slash], strings.TrimRight(raw[slash:], "/")
	}
	return raw, ""
}

func writeProtectedReverseProxyBlock(b *strings.Builder, s Site, indent string, pathScoped bool) error {
	cfg, global, err := resolveForwardAuthConfig(s.ForwardAuth)
	if err != nil {
		return err
	}
	if !cfg.Enabled {
		writeSiteReverseProxyBlock(b, s, indent)
		return nil
	}
	loginURL := global.LoginURL
	if cfg.Provider == "authelia" && loginURL == "" {
		if gc, err := loadAutheliaConfig(); err == nil {
			loginURL = gc.LoginURL
		}
	}
	if cfg.Provider == "authentik" && !pathScoped {
		writeAuthentikProtectedReverseProxyBlock(b, cfg, s, indent)
		return nil
	}
	if cfg.UseGlobal && global.FailOpen {
		writeForwardAuthFailOpenBlock(b, cfg, s, loginURL, indent)
		return nil
	}
	writeForwardAuthBlock(b, cfg, s, loginURL, indent)
	writeSiteReverseProxyBlock(b, s, indent)
	return nil
}

func writeForwardAuthPublicRoutes(b *strings.Builder, s Site, indent string) error {
	cfg, _, err := resolveForwardAuthConfig(s.ForwardAuth)
	if err != nil {
		return err
	}
	if !cfg.Enabled || cfg.Provider != "authentik" {
		return nil
	}
	writeAuthentikOutpostRoute(b, cfg, indent)
	return nil
}

func writeForwardAuthBlock(b *strings.Builder, cfg ForwardAuthConfig, s Site, loginURL string, indent string) error {
	cfg, err := normalizeForwardAuthConfig(cfg)
	if err != nil {
		return err
	}
	if !cfg.Enabled {
		return nil
	}
	if cfg.Provider == "authentik" {
		fmt.Fprintf(b, "%sforward_auth %s {\n", indent, cfg.Upstream)
		fmt.Fprintf(b, "%s    uri %s\n", indent, cfg.URI)
		fmt.Fprintf(b, "%s    copy_headers %s\n", indent, strings.Join(cfg.CopyHeaders, " "))
		fmt.Fprintf(b, "%s}\n", indent)
		return nil
	}

	loginPath := strings.TrimRight(loginURL, "/")
	sameSite := strings.HasPrefix(loginURL, "/")

	if sameSite {
		// Same-site proxy: Authelia UI served under the same domain
		fmt.Fprintf(b, "%sroute {\n", indent)
		inner := indent + "    "

		// Authelia login page
		fmt.Fprintf(b, "%shandle /authelia/* {\n", inner)
		fmt.Fprintf(b, "%suri strip_prefix /authelia\n", inner+"    ")
		fmt.Fprintf(b, "%sreverse_proxy %s\n", inner+"    ", cfg.Upstream)
		fmt.Fprintf(b, "%s}\n", inner)

		// Authelia static assets (404 fallback to backend)
		for _, prefix := range []string{"/static/*", "/locales/*"} {
			tag := strings.Trim(prefix, "/*")
			fmt.Fprintf(b, "%shandle %s {\n", inner, prefix)
			fmt.Fprintf(b, "%sreverse_proxy %s {\n", inner+"    ", cfg.Upstream)
			fmt.Fprintf(b, "%s@%s_404 status 404\n", inner+"        ", tag)
			fmt.Fprintf(b, "%shandle_response @%s_404 {\n", inner+"        ", tag)
			writeSiteReverseProxyBlock(b, s, inner+"            ")
			fmt.Fprintf(b, "%s}\n", inner+"        ")
			fmt.Fprintf(b, "%s}\n", inner+"    ")
			fmt.Fprintf(b, "%s}\n", inner)
		}

		// Authelia API endpoints (listed individually to avoid intercepting backend APIs)
		apiPaths := []string{
			"/api/firstfactor",
			"/api/secondfactor*",
			"/api/user/*",
			"/api/state",
			"/api/configuration*",
			"/api/checks/*",
			"/api/logout",
			"/api/reset-password*",
			"/api/oidc/*",
		}
		for _, p := range apiPaths {
			fmt.Fprintf(b, "%shandle %s {\n", inner, p)
			fmt.Fprintf(b, "%sreverse_proxy %s\n", inner+"    ", cfg.Upstream)
			fmt.Fprintf(b, "%s}\n", inner)
		}

		// forward_auth check
		fmt.Fprintf(b, "%sforward_auth %s {\n", inner, cfg.Upstream)
		fmt.Fprintf(b, "%suri %s\n", inner+"    ", cfg.URI)
		fmt.Fprintf(b, "%scopy_headers %s\n", inner+"    ", strings.Join(cfg.CopyHeaders, " "))
		fmt.Fprintf(b, "%sheader_up X-Forwarded-Method {method}\n", inner+"    ")
		fmt.Fprintf(b, "%sheader_up X-Forwarded-Uri {uri}\n", inner+"    ")
		fmt.Fprintf(b, "%sheader_up X-Forwarded-Proto {scheme}\n", inner+"    ")
		fmt.Fprintf(b, "%sheader_up X-Forwarded-Host {host}\n", inner+"    ")
		fmt.Fprintf(b, "%sheader_up X-Real-IP {remote_host}\n", inner+"    ")
		fmt.Fprintf(b, "%s@auth_error status 401 403\n", inner+"    ")
		fmt.Fprintf(b, "%shandle_response @auth_error {\n", inner+"    ")
		fmt.Fprintf(b, "%sredir * %s/?rd={scheme}://{host}{uri} 302\n", inner+"        ", loginPath)
		fmt.Fprintf(b, "%s}\n", inner+"    ")
		fmt.Fprintf(b, "%s}\n", inner)

		fmt.Fprintf(b, "%s}\n", indent)
	} else {
		// Cross-domain redirect: simple forward_auth block
		fmt.Fprintf(b, "%sforward_auth %s {\n", indent, cfg.Upstream)
		fmt.Fprintf(b, "%s    uri %s\n", indent, cfg.URI)
		fmt.Fprintf(b, "%s    copy_headers %s\n", indent, strings.Join(cfg.CopyHeaders, " "))
		fmt.Fprintf(b, "%s    header_up X-Forwarded-Method {method}\n", indent)
		fmt.Fprintf(b, "%s    header_up X-Forwarded-Uri {uri}\n", indent)
		fmt.Fprintf(b, "%s    header_up X-Forwarded-Proto {scheme}\n", indent)
		fmt.Fprintf(b, "%s    header_up X-Forwarded-Host {host}\n", indent)
		fmt.Fprintf(b, "%s    header_up X-Real-IP {remote_host}\n", indent)
		if loginPath != "" {
			fmt.Fprintf(b, "%s    @auth_error status 401 403\n", indent)
			fmt.Fprintf(b, "%s    handle_response @auth_error {\n", indent)
			fmt.Fprintf(b, "%s        redir * %s?rd={scheme}://{host}{uri} 302\n", indent, loginPath)
			fmt.Fprintf(b, "%s    }\n", indent)
		}
		fmt.Fprintf(b, "%s}\n", indent)
	}
	return nil
}

func writeAuthentikProtectedReverseProxyBlock(b *strings.Builder, cfg ForwardAuthConfig, s Site, indent string) {
	fmt.Fprintf(b, "%sroute {\n", indent)
	writeAuthentikOutpostRoute(b, cfg, indent+"    ")
	fmt.Fprintf(b, "%s    forward_auth %s {\n", indent, cfg.Upstream)
	fmt.Fprintf(b, "%s        uri %s\n", indent, cfg.URI)
	fmt.Fprintf(b, "%s        copy_headers %s\n", indent, strings.Join(cfg.CopyHeaders, " "))
	fmt.Fprintf(b, "%s    }\n", indent)
	writeSiteReverseProxyBlock(b, s, indent+"    ")
	fmt.Fprintf(b, "%s}\n", indent)
}

func writeAuthentikOutpostRoute(b *strings.Builder, cfg ForwardAuthConfig, indent string) {
	fmt.Fprintf(b, "%shandle /outpost.goauthentik.io/* {\n", indent)
	if strings.HasPrefix(cfg.Upstream, "https://") {
		fmt.Fprintf(b, "%s    reverse_proxy %s {\n", indent, cfg.Upstream)
		fmt.Fprintf(b, "%s        header_up Host {upstream_hostport}\n", indent)
		fmt.Fprintf(b, "%s    }\n", indent)
	} else {
		fmt.Fprintf(b, "%s    reverse_proxy %s\n", indent, cfg.Upstream)
	}
	fmt.Fprintf(b, "%s}\n", indent)
}

func writeForwardAuthFailOpenBlock(b *strings.Builder, cfg ForwardAuthConfig, s Site, loginURL string, indent string) {
	fmt.Fprintf(b, "%sroute {\n", indent)
	fmt.Fprintf(b, "%s    vars authelia_phase true\n", indent)
	fmt.Fprintf(b, "%s    reverse_proxy %s {\n", indent, cfg.Upstream)
	fmt.Fprintf(b, "%s        method GET\n", indent)
	fmt.Fprintf(b, "%s        rewrite %s\n", indent, cfg.URI)
	fmt.Fprintf(b, "%s        header_up X-Forwarded-Method {method}\n", indent)
	fmt.Fprintf(b, "%s        header_up X-Forwarded-Uri {uri}\n", indent)
	fmt.Fprintf(b, "%s        header_up X-Forwarded-Host {host}\n", indent)
	fmt.Fprintf(b, "%s        @auth_ok status 2xx\n", indent)
	fmt.Fprintf(b, "%s        handle_response @auth_ok {\n", indent)
	for _, header := range cfg.CopyHeaders {
		fmt.Fprintf(b, "%s            request_header %s {rp.header.%s}\n", indent, header, header)
	}
	fmt.Fprintf(b, "%s            vars authelia_phase false\n", indent)
	writeSiteReverseProxyBlock(b, s, indent+"            ")
	fmt.Fprintf(b, "%s        }\n", indent)
	if loginURL != "" {
		fmt.Fprintf(b, "%s        @auth_error status 401 403\n", indent)
		fmt.Fprintf(b, "%s        handle_response @auth_error {\n", indent)
		fmt.Fprintf(b, "%s            redir * %s?rd={scheme}://{host}{uri} 302\n", indent, strings.TrimRight(loginURL, "/"))
		fmt.Fprintf(b, "%s        }\n", indent)
	}
	fmt.Fprintf(b, "%s    }\n", indent)
	fmt.Fprintf(b, "%s    vars authelia_phase false\n", indent)
	fmt.Fprintf(b, "%s}\n", indent)
	fmt.Fprintf(b, "%shandle_errors {\n", indent)
	fmt.Fprintf(b, "%s    @authelia_unavailable expression `{http.vars.authelia_phase} == true && {err.status_code} >= 500`\n", indent)
	fmt.Fprintf(b, "%s    handle @authelia_unavailable {\n", indent)
	writeSiteReverseProxyBlock(b, s, indent+"        ")
	fmt.Fprintf(b, "%s    }\n", indent)
	fmt.Fprintf(b, "%s}\n", indent)
}

func accessClientAddresses(access npmAccessList, directive string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, client := range access.Clients {
		if !strings.EqualFold(strings.TrimSpace(client.Directive), directive) {
			continue
		}
		addr := strings.TrimSpace(client.Address)
		if addr == "" || seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, addr)
	}
	return out
}

func writeOptionalTLSBlock(b *strings.Builder, s Site, creds []Credential) error {
	if s.CustomCertFile != "" || s.CustomKeyFile != "" {
		if s.CustomCertFile == "" || s.CustomKeyFile == "" {
			return errors.New("自定义证书文件不完整")
		}
		fmt.Fprintf(b, "    tls %s %s\n", caddyQuote(s.CustomCertFile), caddyQuote(s.CustomKeyFile))
		return nil
	}
	if s.ChallengePref != "dns" && !s.Wildcard {
		if issuerNeedsTLSBlock(s.Issuer) {
			b.WriteString(renderTLSBlock(Credential{}, s.Issuer, "    "))
		}
		return nil
	}
	credentialID := s.CredentialID
	issuer := s.Issuer
	if strings.TrimSpace(credentialID) == "" && s.Wildcard {
		for _, domain := range splitDomains(s.Domain) {
			wildcardDomain, ok := wildcardForDomain(certDomainName(domain))
			if !ok {
				continue
			}
			cfg, ok := certificateRequestConfigForDomain(wildcardDomain, creds)
			if !ok || strings.TrimSpace(cfg.CredentialID) == "" {
				continue
			}
			credentialID = cfg.CredentialID
			if issuer.Provider == "" || issuer.Provider == "auto" {
				issuer = cfg.Issuer
			}
			break
		}
	}
	cred, ok := findCredential(credentialID, creds)
	if !ok {
		return fmt.Errorf("凭据 %s 不存在", credentialID)
	}
	if !isDNSCredentialProvider(cred.Provider) {
		return fmt.Errorf("凭据 %s 不是 ACME DNS 凭据", credentialID)
	}
	b.WriteString(renderTLSBlock(cred, issuer, "    "))
	return nil
}

func autoCertificateSiteForDomain(s Site, domain string) Site {
	out := s
	out.Domain = domain
	out.CertificateMode = ""
	out.CertificateBindings = nil
	out.CustomCertFile = ""
	out.CustomKeyFile = ""
	if cfg, ok := certificateConfigForDomain(domain); ok {
		out.Issuer = cfg.Issuer
		out.CredentialID = cfg.CredentialID
		out.ChallengePref = cfg.ChallengePref
		out.Wildcard = strings.HasPrefix(certDomainName(cfg.Domain), "*.")
	}
	return out
}

func certificateBoundSiteForDomain(s Site, domain string) Site {
	return certificateBoundSiteForDomainWithCredentials(s, domain, nil)
}

func certificateBoundSiteForDomainWithCredentials(s Site, domain string, creds []Credential) Site {
	out := s
	out.Domain = domain
	out.CertificateMode = ""
	out.CertificateBindings = nil
	binding, ok := certificateBindingForDomain(s.CertificateBindings, domain)
	if !ok {
		return autoCertificateSiteForDomain(out, domain)
	}
	if cfg, ok := wildcardSiteCertificateConfig(s, domain, binding, creds); ok {
		out.Issuer = cfg.Issuer
		out.CredentialID = cfg.CredentialID
		out.ChallengePref = cfg.ChallengePref
		out.Wildcard = true
		out.CustomCertFile = ""
		out.CustomKeyFile = ""
		return out
	}
	if binding.Mode == "auto" || binding.CertificateID == 0 {
		if cfg, ok := certificateRequestConfigForDomain(domain, creds); ok {
			out.Issuer = cfg.Issuer
			out.CredentialID = cfg.CredentialID
			out.ChallengePref = "http"
			if cfg.SignMethod == "DNS-01" {
				out.ChallengePref = "dns"
			}
			out.Wildcard = strings.HasPrefix(certDomainName(domain), "*.")
			return out
		}
		return autoCertificateSiteForDomain(out, domain)
	}
	if cfg, ok := selectedBindingCertificateConfig(binding); ok {
		out.Issuer = cfg.Issuer
		out.CredentialID = cfg.CredentialID
		out.ChallengePref = cfg.ChallengePref
		out.Wildcard = strings.HasPrefix(certDomainName(cfg.Domain), "*.")
		out.CustomCertFile = cfg.CustomCertFile
		out.CustomKeyFile = cfg.CustomKeyFile
		return out
	}
	if cfg, ok := certificateConfigFromBinding(binding); ok {
		out.Issuer = cfg.Issuer
		out.CredentialID = cfg.CredentialID
		out.ChallengePref = cfg.ChallengePref
		out.Wildcard = strings.HasPrefix(certDomainName(cfg.Domain), "*.")
		if !out.Wildcard && binding.CertificateID > 0 {
			if certCfg, ok := certificateConfigForID(binding.CertificateID); ok {
				out.Wildcard = strings.HasPrefix(certDomainName(certCfg.Domain), "*.")
			}
		}
		return out
	}
	if cfg, ok := certificateConfigForID(binding.CertificateID); ok {
		out.Issuer = cfg.Issuer
		out.CredentialID = cfg.CredentialID
		out.ChallengePref = cfg.ChallengePref
		out.Wildcard = strings.HasPrefix(certDomainName(cfg.Domain), "*.")
		out.CustomCertFile = cfg.CustomCertFile
		out.CustomKeyFile = cfg.CustomKeyFile
		return out
	}
	return autoCertificateSiteForDomain(out, domain)
}

func wildcardSiteCertificateConfig(s Site, domain string, binding CertificateBinding, creds []Credential) (domainCertificateConfig, bool) {
	if !s.Wildcard {
		return domainCertificateConfig{}, false
	}
	wildcardDomain, ok := wildcardForDomain(certDomainName(domain))
	if !ok {
		return domainCertificateConfig{}, false
	}
	if cfg, ok := certificateConfigForDomain(wildcardDomain); ok && strings.HasPrefix(certDomainName(cfg.Domain), "*.") {
		if cfg.CredentialID == "" {
			if requestCfg, ok := certificateRequestConfigForDomain(wildcardDomain, creds); ok {
				cfg.CredentialID = requestCfg.CredentialID
				if cfg.Issuer.Provider == "" || cfg.Issuer.Provider == "auto" {
					cfg.Issuer = requestCfg.Issuer
				}
				cfg.ChallengePref = defaultString(requestCfg.SignMethod, cfg.ChallengePref)
				if cfg.ChallengePref == "DNS-01" {
					cfg.ChallengePref = "dns"
				}
			}
		}
		return cfg, true
	}
	issuer := s.Issuer
	if issuer.Provider == "" && binding.Issuer.Provider != "" {
		issuer = binding.Issuer
	} else if issuer.Provider == "" && binding.Provider != "" {
		issuer.Provider = binding.Provider
	}
	cfg := domainCertificateConfig{
		Domain:        wildcardDomain,
		ChallengePref: defaultString(firstNonEmpty(s.ChallengePref, binding.ChallengePref), "dns"),
		CredentialID:  firstNonEmpty(s.CredentialID, binding.CredentialID),
		Issuer:        issuer,
	}
	if cfg.CredentialID == "" {
		if requestCfg, ok := certificateRequestConfigForDomain(wildcardDomain, creds); ok {
			cfg.CredentialID = requestCfg.CredentialID
			if cfg.Issuer.Provider == "" || cfg.Issuer.Provider == "auto" {
				cfg.Issuer = requestCfg.Issuer
			}
		}
	}
	return cfg, true
}

func selectedBindingCertificateConfig(binding CertificateBinding) (domainCertificateConfig, bool) {
	if binding.Mode != "selected" || binding.CertificateID <= 0 {
		return domainCertificateConfig{}, false
	}
	if cfg, ok := certificateConfigFromSelectedBinding(binding); ok {
		return cfg, true
	}
	cfg, ok := certificateConfigForID(binding.CertificateID)
	if !ok {
		return domainCertificateConfig{}, false
	}
	return mergeBindingCertificateConfig(cfg, binding), true
}

func selectedBindingCertificateConfigFromRows(binding CertificateBinding, rows []CertOverview, sanMap map[string]certSAN) (domainCertificateConfig, bool) {
	if binding.Mode != "selected" || binding.CertificateID <= 0 {
		return domainCertificateConfig{}, false
	}
	if cfg, ok := certificateConfigFromSelectedBinding(binding); ok {
		return cfg, true
	}
	for _, row := range rows {
		if stableID("cert:"+certDomainName(row.Domain)) != binding.CertificateID {
			continue
		}
		return mergeBindingCertificateConfig(domainCertificateConfigFromRow(row), binding), true
	}
	for domain, info := range sanMap {
		if stableID("cert:"+certDomainName(domain)) != binding.CertificateID {
			continue
		}
		cfg := domainCertificateConfig{
			Domain:        domain,
			ChallengePref: defaultCertificateChallengePref(domain, ""),
			Issuer:        IssuerConfig{Provider: info.Provider},
		}
		return mergeBindingCertificateConfig(cfg, binding), true
	}
	return domainCertificateConfig{}, false
}

func certificateConfigFromSelectedBinding(binding CertificateBinding) (domainCertificateConfig, bool) {
	domain := certDomainName(binding.CertificateDomain)
	if domain == "" && binding.NiceName != "" && stableID("cert:"+certDomainName(binding.NiceName)) == binding.CertificateID {
		domain = certDomainName(binding.NiceName)
	}
	if domain == "" || stableID("cert:"+domain) != binding.CertificateID {
		return domainCertificateConfig{}, false
	}
	return mergeBindingCertificateConfig(domainCertificateConfig{
		Domain:        domain,
		ChallengePref: defaultCertificateChallengePref(domain, binding.ChallengePref),
		CredentialID:  binding.CredentialID,
		Issuer:        binding.Issuer,
	}, binding), true
}

func defaultCertificateChallengePref(domain string, preferred string) string {
	if strings.TrimSpace(preferred) != "" {
		return preferred
	}
	if strings.HasPrefix(certDomainName(domain), "*.") {
		return "dns"
	}
	return "http"
}

func mergeBindingCertificateConfig(cfg domainCertificateConfig, binding CertificateBinding) domainCertificateConfig {
	if cfg.ChallengePref == "" || cfg.ChallengePref == "http" {
		if strings.TrimSpace(binding.ChallengePref) != "" {
			cfg.ChallengePref = binding.ChallengePref
		}
	}
	if cfg.CredentialID == "" {
		cfg.CredentialID = binding.CredentialID
	}
	if cfg.Issuer.Provider == "" || cfg.Issuer.Provider == "auto" {
		if binding.Issuer.Provider != "" {
			cfg.Issuer = binding.Issuer
		} else if binding.Provider != "" {
			cfg.Issuer.Provider = binding.Provider
		}
	}
	return cfg
}

func certificateRequestConfigForDomain(domain string, creds []Credential) (certRequestConfig, bool) {
	if creds == nil {
		creds, _ = loadCredentials()
	}
	cfg, ok := loadCertificateRequestConfigs(creds)[stableID("cert:"+certDomainName(domain))]
	return cfg, ok
}

func certificateConfigFromBinding(binding CertificateBinding) (domainCertificateConfig, bool) {
	issuer := binding.Issuer
	if issuer.Provider == "" {
		issuer.Provider = binding.Provider
	}
	hasConfig := issuer.Provider != "" || binding.CredentialID != "" || binding.ChallengePref != ""
	if !hasConfig {
		return domainCertificateConfig{}, false
	}
	return domainCertificateConfig{
		Domain:        binding.Domain,
		ChallengePref: defaultString(binding.ChallengePref, "http"),
		CredentialID:  binding.CredentialID,
		Issuer:        issuer,
	}, true
}

func certificateBindingForDomain(bindings []CertificateBinding, domain string) (CertificateBinding, bool) {
	key := certDomainKey(domain)
	for _, binding := range bindings {
		if certDomainKey(binding.Domain) == key {
			return binding, true
		}
	}
	return CertificateBinding{}, false
}

type domainCertificateConfig struct {
	Domain         string
	ChallengePref  string
	CredentialID   string
	Issuer         IssuerConfig
	CustomCertFile string
	CustomKeyFile  string
}

func certificateConfigForID(id int) (domainCertificateConfig, bool) {
	cert, ok := npmCertificateByID(id)
	if !ok {
		return domainCertificateConfig{}, false
	}
	if cert.Provider == "other" {
		for _, rec := range mustLoadCustomCertRecords() {
			if rec.ID == id && rec.CertFile != "" && rec.KeyFile != "" {
				return domainCertificateConfig{
					Domain:         firstDomain(cert.DomainNames),
					ChallengePref:  "http",
					CustomCertFile: rec.CertFile,
					CustomKeyFile:  rec.KeyFile,
				}, true
			}
		}
		return domainCertificateConfig{}, false
	}
	issuer, err := issuerFromNPM(cert.Provider, cert.Meta)
	if err != nil {
		issuer = IssuerConfig{Provider: cert.Provider}
	}
	challenge := "http"
	if v, ok := cert.Meta["sign_method"].(string); ok && v == "DNS-01" {
		challenge = "dns"
	}
	credentialID := ""
	if v, ok := cert.Meta["credential_id"].(string); ok {
		credentialID = v
	}
	return domainCertificateConfig{
		Domain:        firstDomain(cert.DomainNames),
		ChallengePref: challenge,
		CredentialID:  credentialID,
		Issuer:        issuer,
	}, true
}

func certificateConfigForDomain(domain string) (domainCertificateConfig, bool) {
	domain = certDomainName(domain)
	rows := certOverviewRows()
	var exact *CertOverview
	var wildcard *CertOverview
	for i := range rows {
		rowDomain := certDomainName(rows[i].Domain)
		if strings.EqualFold(rowDomain, domain) {
			exact = &rows[i]
			continue
		}
		if !strings.HasPrefix(rowDomain, "*.") || !certCoversHost(rowDomain, domain) {
			continue
		}
		if wildcard == nil || len(rows[i].LinkedSites) > len(wildcard.LinkedSites) {
			wildcard = &rows[i]
		}
	}
	if exact != nil {
		if wildcard != nil && !strings.HasPrefix(domain, "*.") && len(exact.LinkedSites) == 0 {
			return domainCertificateConfigFromRow(*wildcard), true
		}
		return domainCertificateConfigFromRow(*exact), true
	}
	if wildcard != nil {
		return domainCertificateConfigFromRow(*wildcard), true
	}
	return domainCertificateConfig{}, false
}

func domainCertificateConfigFromRow(row CertOverview) domainCertificateConfig {
	challenge := "http"
	if row.SignMethod == "DNS-01" {
		challenge = "dns"
	}
	issuer := row.IssuerConfig
	if issuer.Provider == "" {
		issuer.Provider = row.Provider
	}
	return domainCertificateConfig{
		Domain:        row.Domain,
		ChallengePref: challenge,
		CredentialID:  row.CredentialID,
		Issuer:        issuer,
	}
}

func certificateOverviewDomainsForSite(s Site) []string {
	if s.CustomCertFile != "" || s.CustomKeyFile != "" {
		for _, rec := range mustLoadCustomCertRecords() {
			if rec.CertFile == s.CustomCertFile && rec.KeyFile == s.CustomKeyFile {
				return certDomainNames(rec.DomainNames)
			}
		}
		return nil
	}
	if s.Wildcard {
		out := []string{}
		seen := map[string]bool{}
		for _, domain := range splitDomains(s.Domain) {
			wildcardDomain, ok := wildcardForDomain(domain)
			if !ok {
				continue
			}
			key := certDomainKey(wildcardDomain)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, wildcardDomain)
		}
		if len(out) > 0 {
			return out
		}
	}
	return splitDomains(s.Domain)
}

func certificateConfigForSite(s Site) (domainCertificateConfig, bool) {
	if s.CustomCertFile != "" || s.CustomKeyFile != "" {
		for _, rec := range mustLoadCustomCertRecords() {
			if rec.CertFile == s.CustomCertFile && rec.KeyFile == s.CustomKeyFile {
				return domainCertificateConfig{
					Domain:         firstDomain(rec.DomainNames),
					ChallengePref:  defaultString(s.ChallengePref, "http"),
					CustomCertFile: rec.CertFile,
					CustomKeyFile:  rec.KeyFile,
				}, true
			}
		}
		return domainCertificateConfig{}, false
	}
	return domainCertificateConfig{
		Domain:        firstDomain(splitDomains(s.Domain)),
		ChallengePref: s.ChallengePref,
		CredentialID:  s.CredentialID,
		Issuer:        s.Issuer,
	}, true
}

func issuerNeedsTLSBlock(issuer IssuerConfig) bool {
	normalized, _ := normalizeIssuerConfig(issuer)
	return normalized.Provider != "auto" || normalized.CADirectory != "" || normalized.EABKeyID != "" || normalized.ZeroSSLAPIKey != ""
}

func renderTLSBlock(c Credential, issuer IssuerConfig, indent string) string {
	issuer, _ = normalizeIssuerConfig(issuer)
	var b strings.Builder
	if issuerNeedsContactEmail(issuer) {
		settings, _ := loadSystemSettings()
		fmt.Fprintf(&b, "%stls %s {\n", indent, caddyQuote(settings.ACMEContactEmail))
	} else {
		fmt.Fprintf(&b, "%stls {\n", indent)
	}
	hasDNSProvider := false
	if spec := providerSpecByID(c.Provider); spec != nil && spec.DNS && spec.renderACMEDNS != nil {
		hasDNSProvider = true
	}
	if issuer.Provider == "internal" {
		fmt.Fprintf(&b, "%s    issuer internal\n", indent)
	} else if issuer.Provider == "auto" {
		// Use Caddy's default automatic HTTPS issuer chain.
	} else if issuer.Provider == "zerossl" && !hasDNSProvider && issuer.ZeroSSLAPIKey != "" {
		fmt.Fprintf(&b, "%s    issuer zerossl %s\n", indent, caddyQuote(issuer.ZeroSSLAPIKey))
	} else {
		if issuer.CADirectory != "" {
			fmt.Fprintf(&b, "%s    ca %s\n", indent, caddyQuote(issuer.CADirectory))
		}
		if issuer.EABKeyID != "" && issuer.EABMACKey != "" {
			fmt.Fprintf(&b, "%s    eab %s %s\n", indent, caddyQuote(issuer.EABKeyID), caddyQuote(issuer.EABMACKey))
		}
	}
	if spec := providerSpecByID(c.Provider); spec != nil && spec.DNS && spec.renderACMEDNS != nil {
		spec.renderACMEDNS(&b, indent, c)
	}
	if hasDNSProvider {
		// 强制走公共递归 DNS 做 propagation check，避免 Docker embedded DNS 影响 SOA/NS 查询。
		fmt.Fprintf(&b, "%s    resolvers 1.1.1.1 8.8.8.8 223.5.5.5\n", indent)
		// certmagic 默认 2min 超时偏短，慢 NS 给到 10min。
		fmt.Fprintf(&b, "%s    propagation_timeout 10m\n", indent)
	}
	fmt.Fprintf(&b, "%s}\n", indent)
	return b.String()
}

func issuerNeedsContactEmail(issuer IssuerConfig) bool {
	issuer, _ = normalizeIssuerConfig(issuer)
	return issuer.Provider == "google" || issuer.Provider == "zerossl" || issuer.Provider == "custom"
}

func caddyQuote(value string) string {
	return strconv.Quote(value)
}

func renderPlaceholder(wildcardDomain string, cred Credential, issuer IssuerConfig) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s {\n", wildcardDomain)
	b.WriteString("    respond 404\n")
	b.WriteString(renderTLSBlock(cred, issuer, "    "))
	b.WriteString("}\n")
	return b.String()
}

func saveRenderedSite(s Site, creds []Credential) error {
	if s.Name == "" {
		return errors.New("站点名称不能为空")
	}
	conf, err := renderSite(s, creds)
	if err != nil {
		return err
	}
	confPath := filepath.Join(sitesDir, s.Name+confSuffix)
	metaPath := filepath.Join(sitesDir, s.Name+metaSuffix)
	if err := os.WriteFile(confPath, []byte(conf), 0644); err != nil {
		return err
	}
	stampSiteForSave(&s, metaPath)
	meta, _ := json.MarshalIndent(s, "", "  ")
	return os.WriteFile(metaPath, meta, 0644)
}

func findTLSManagedSite(domain string) (Site, bool, error) {
	sites, err := readAllSites()
	if err != nil {
		return Site{}, false, err
	}
	for _, s := range sites {
		if s.NoTLS {
			continue
		}
		if certDomainMatchesSite(domain, s) {
			return s, true, nil
		}
	}
	return Site{}, false, nil
}

func removeManagedCertPlaceholder(domain string) {
	baseName := managedCertPrefix + strings.TrimPrefix(certDomainName(domain), "*.")
	metaPath := filepath.Join(sitesDir, baseName+metaSuffix)
	data, err := os.ReadFile(metaPath)
	if err == nil {
		var p placeholderMeta
		if json.Unmarshal(data, &p) == nil {
			p.Disabled = true
			meta, _ := json.MarshalIndent(p, "", "  ")
			_ = os.WriteFile(metaPath, meta, 0644)
		}
	}
	_ = os.Remove(filepath.Join(sitesDir, baseName+confSuffix))
}

func deleteManagedCertPlaceholder(domain string) {
	baseName := managedCertPrefix + strings.TrimPrefix(certDomainName(domain), "*.")
	_ = os.Remove(filepath.Join(sitesDir, baseName+confSuffix))
	_ = os.Remove(filepath.Join(sitesDir, baseName+metaSuffix))
}

func cleanupManagedCertConflicts() error {
	sites, err := readAllSites()
	if err != nil {
		return err
	}
	covered := map[string]bool{}
	for _, s := range sites {
		if s.Disabled || s.NoTLS {
			continue
		}
		if s.CustomCertFile != "" || s.CustomKeyFile != "" {
			continue
		}
		for _, d := range splitDomains(s.Domain) {
			covered[certDomainKey(d)] = true
		}
		for _, d := range renderedWildcardDomainsForSite(s) {
			covered[certDomainKey(d)] = true
		}
	}
	entries, err := os.ReadDir(sitesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), metaSuffix) {
			continue
		}
		baseName := strings.TrimSuffix(e.Name(), metaSuffix)
		if !strings.HasPrefix(baseName, managedCertPrefix) {
			continue
		}
		metaPath := filepath.Join(sitesDir, e.Name())
		data, err := os.ReadFile(metaPath)
		if err != nil {
			continue
		}
		var p placeholderMeta
		if json.Unmarshal(data, &p) != nil {
			continue
		}
		if covered[certDomainKey(p.Domain)] {
			p.Disabled = true
			meta, _ := json.MarshalIndent(p, "", "  ")
			_ = os.WriteFile(metaPath, meta, 0644)
			_ = os.Remove(filepath.Join(sitesDir, baseName+confSuffix))
		}
	}
	return nil
}

func cleanupLegacyExactManagedCertPlaceholders() error {
	creds, err := loadCredentials()
	if err != nil {
		return err
	}
	acmeExactCreds := map[string]bool{}
	for _, cred := range creds {
		if !strings.HasPrefix(cred.Name, "ACME ") {
			continue
		}
		domain := certDomainName(strings.TrimPrefix(cred.Name, "ACME "))
		if domain != "" && !strings.HasPrefix(domain, "*.") {
			acmeExactCreds[strings.ToLower(domain)] = true
		}
	}
	if len(acmeExactCreds) == 0 {
		return nil
	}
	entries, err := os.ReadDir(sitesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), metaSuffix) {
			continue
		}
		baseName := strings.TrimSuffix(e.Name(), metaSuffix)
		if !strings.HasPrefix(baseName, managedCertPrefix) {
			continue
		}
		metaPath := filepath.Join(sitesDir, e.Name())
		data, err := os.ReadFile(metaPath)
		if err != nil {
			continue
		}
		var p placeholderMeta
		if json.Unmarshal(data, &p) != nil {
			continue
		}
		if strings.HasPrefix(certDomainName(p.Domain), "*.") {
			continue
		}
		domainKey := strings.ToLower(certDomainName(p.Domain))
		if !acmeExactCreds[domainKey] {
			continue
		}
		linked, err := domainLinkedBy(p.Domain)
		if err != nil || len(linked) > 0 {
			continue
		}
		_ = os.Remove(filepath.Join(sitesDir, baseName+confSuffix))
		_ = os.Remove(metaPath)
	}
	return nil
}

// 将所有 site .json 用当前凭据重新渲染为 .conf
func renderAllSiteConfs(creds []Credential) error {
	entries, err := os.ReadDir(sitesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return syncWAFGlobalConf()
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasPrefix(e.Name(), wildcardGroupPrefix) && strings.HasSuffix(e.Name(), confSuffix) {
			_ = os.Remove(filepath.Join(sitesDir, e.Name()))
		}
	}
	wildcardGroups, groupedBaseNames := wildcardRouteGroupsForEntries(entries, creds)
	wildcardAddressCounts := map[string]int{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), metaSuffix) {
			continue
		}
		baseName := strings.TrimSuffix(e.Name(), metaSuffix)
		if strings.HasPrefix(baseName, managedCertPrefix) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(sitesDir, e.Name()))
		if err != nil {
			continue
		}
		var s Site
		if json.Unmarshal(data, &s) != nil || s.Disabled {
			continue
		}
		for _, key := range renderedWildcardSiteAddressKeys(s, creds) {
			wildcardAddressCounts[key]++
		}
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), metaSuffix) {
			continue
		}
		baseName := strings.TrimSuffix(e.Name(), metaSuffix)
		metaPath := filepath.Join(sitesDir, e.Name())
		confPath := filepath.Join(sitesDir, baseName+confSuffix)
		if groupedBaseNames[baseName] {
			_ = os.Remove(confPath)
			continue
		}
		data, err := os.ReadFile(metaPath)
		if err != nil {
			continue
		}
		if strings.HasPrefix(baseName, managedCertPrefix) {
			var p placeholderMeta
			if json.Unmarshal(data, &p) != nil {
				continue
			}
			if p.Disabled {
				_ = os.Remove(confPath)
				continue
			}
			cred := Credential{}
			if strings.TrimSpace(p.CredentialID) != "" {
				var ok bool
				cred, ok = findCredential(p.CredentialID, creds)
				if !ok {
					log.Printf("warn: placeholder %s 凭据 %s 不存在，跳过渲染", baseName, p.CredentialID)
					continue
				}
				if !isDNSCredentialProvider(cred.Provider) {
					log.Printf("warn: placeholder %s 凭据 %s 不是 ACME DNS 凭据，跳过渲染", baseName, p.CredentialID)
					continue
				}
			}
			os.WriteFile(confPath, []byte(renderPlaceholder(p.Domain, cred, p.Issuer)), 0644)
		} else {
			var s Site
			if json.Unmarshal(data, &s) != nil {
				continue
			}
			if s.Disabled {
				_ = os.Remove(confPath)
				continue
			}
			useWildcardSiteAddress := true
			for _, key := range renderedWildcardSiteAddressKeys(s, creds) {
				if wildcardAddressCounts[key] > 1 {
					useWildcardSiteAddress = false
					break
				}
			}
			conf, err := renderSiteWithOptions(s, creds, renderSiteOptions{UseWildcardSiteAddress: useWildcardSiteAddress})
			if err != nil {
				log.Printf("warn: render site %s: %v", baseName, err)
				continue
			}
			os.WriteFile(confPath, []byte(conf), 0644)
		}
	}
	for _, group := range wildcardGroups {
		conf, err := renderWildcardRouteGroup(group, creds)
		if err != nil {
			log.Printf("warn: render wildcard group %s: %v", group.Address, err)
			continue
		}
		name := wildcardGroupPrefix + strconv.Itoa(stableID(group.Address)) + confSuffix
		os.WriteFile(filepath.Join(sitesDir, name), []byte(conf), 0644)
	}
	return syncWAFGlobalConf()
}

func wildcardRouteGroupsForEntries(entries []os.DirEntry, creds []Credential) (map[string]wildcardRouteGroup, map[string]bool) {
	type candidate struct {
		address string
		items   []namedSite
	}
	candidates := map[string]candidate{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), metaSuffix) {
			continue
		}
		baseName := strings.TrimSuffix(e.Name(), metaSuffix)
		if strings.HasPrefix(baseName, managedCertPrefix) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(sitesDir, e.Name()))
		if err != nil {
			continue
		}
		var s Site
		if json.Unmarshal(data, &s) != nil || s.Disabled {
			continue
		}
		leaves := expandSiteRenderLeaves(s, creds)
		if len(leaves) != 1 {
			continue
		}
		leaf := leaves[0]
		if strings.TrimSpace(leaf.Name) == "" {
			leaf.Name = baseName
		}
		address, ok := wildcardRouteGroupAddress(leaf)
		if !ok {
			continue
		}
		key := address + "\x00" + wildcardTLSCompatibilityKey(leaf)
		item := namedSite{BaseName: baseName, Site: leaf}
		current := candidates[key]
		current.address = address
		current.items = append(current.items, item)
		candidates[key] = current
	}
	groupKeysByAddress := map[string][]string{}
	for key, item := range candidates {
		if len(item.items) <= 1 {
			continue
		}
		groupKeysByAddress[item.address] = append(groupKeysByAddress[item.address], key)
	}
	groups := map[string]wildcardRouteGroup{}
	groupedBaseNames := map[string]bool{}
	for address, keys := range groupKeysByAddress {
		if len(keys) != 1 {
			continue
		}
		item := candidates[keys[0]]
		groups[address] = wildcardRouteGroup{Address: address, Items: item.items}
		for _, named := range item.items {
			groupedBaseNames[named.BaseName] = true
		}
	}
	return groups, groupedBaseNames
}

func recoverOrphanCertificateRequests(creds []Credential) error {
	issued := scanIssuedCerts()
	for _, cred := range creds {
		if !isDNSCredentialProvider(cred.Provider) {
			continue
		}
		if !strings.HasPrefix(cred.Name, "ACME ") {
			continue
		}
		domain := certDomainName(strings.TrimPrefix(cred.Name, "ACME "))
		if domain == "" || !strings.HasPrefix(domain, "*.") {
			continue
		}
		if _, ok := issued[strings.ToLower(domain)]; ok {
			continue
		}
		baseName := managedCertPrefix + strings.TrimPrefix(domain, "*.")
		metaPath := filepath.Join(sitesDir, baseName+metaSuffix)
		if _, err := os.Stat(metaPath); err == nil {
			continue
		}
		issuer := cred.Issuer
		if issuer.Provider == "" {
			issuer = inferIssuerForDomain(domain)
		}
		meta := placeholderMeta{Domain: domain, CredentialID: cred.ID, Issuer: issuer}
		stampPlaceholderForSave(&meta, metaPath)
		metaBytes, _ := json.MarshalIndent(meta, "", "  ")
		if err := os.WriteFile(metaPath, metaBytes, 0644); err != nil {
			return err
		}
	}
	return nil
}

func inferIssuerForDomain(domain string) IssuerConfig {
	// 只需要在最近的日志里找线索，按尾部窗口扫描，
	// 避免为了一个子串把数百 MB 的日志读进内存。
	lines, err := tailFileLines(logFile, logTailDefaultMaxLines, logTailDefaultMaxBytes)
	if err != nil {
		return IssuerConfig{}
	}
	for _, line := range lines {
		if strings.Contains(line, domain) && strings.Contains(line, "dv.acme-v02.api.pki.goog") {
			if cfg, ok := loadSavedIssuerConfig("google"); ok {
				return cfg
			}
			return IssuerConfig{Provider: "google"}
		}
	}
	return IssuerConfig{}
}

// ============================================================
// 通配符占位同步
// ============================================================

// collectNeededWildcards 返回仍需要独立占位站点管理的 parent wildcard -> credential_id。
// active 代理/重定向/404 站点会直接用 *.example.com 作为 Caddy site address，
// 不再额外生成 __cert_ 占位块，否则 Caddy 会同时看到两个 wildcard 站点。
func collectNeededWildcards(creds []Credential) (map[string]string, error) {
	_ = creds
	return map[string]string{}, nil
}

func renderedWildcardDomainsForSite(s Site) []string {
	if s.Disabled || s.NoTLS {
		return nil
	}
	if s.CustomCertFile != "" || s.CustomKeyFile != "" {
		return nil
	}
	out := []string{}
	seen := map[string]bool{}
	add := func(domain string) {
		domain = certDomainName(domain)
		if !strings.HasPrefix(domain, "*.") {
			return
		}
		key := strings.ToLower(domain)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, domain)
	}
	for _, domain := range splitDomains(s.Domain) {
		host := certDomainName(domain)
		if host == "" {
			continue
		}
		if strings.HasPrefix(host, "*.") {
			add(host)
			continue
		}
		if wildcardDomain, ok := wildcardDomainRenderedForHost(s, host); ok {
			add(wildcardDomain)
		}
	}
	return out
}

func wildcardDomainRenderedForHost(s Site, host string) (string, bool) {
	if s.Wildcard {
		return wildcardForDomain(host)
	}
	binding, ok := certificateBindingForDomain(s.CertificateBindings, host)
	if !ok || binding.Mode != "selected" || binding.CertificateID <= 0 {
		return "", false
	}
	for _, candidate := range []string{binding.CertificateDomain, binding.NiceName} {
		candidate = certDomainName(candidate)
		if !strings.HasPrefix(candidate, "*.") || !certCoversHost(candidate, host) {
			continue
		}
		if stableID("cert:"+candidate) == binding.CertificateID {
			return candidate, true
		}
	}
	if wildcardDomain, ok := wildcardForDomain(host); ok && stableID("cert:"+wildcardDomain) == binding.CertificateID {
		return wildcardDomain, true
	}
	return "", false
}

func collectExistingPlaceholders() (map[string]string, error) {
	out := map[string]string{}
	entries, err := os.ReadDir(sitesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), metaSuffix) {
			continue
		}
		baseName := strings.TrimSuffix(e.Name(), metaSuffix)
		if !strings.HasPrefix(baseName, managedCertPrefix) {
			continue
		}
		data, _ := os.ReadFile(filepath.Join(sitesDir, e.Name()))
		var p placeholderMeta
		if json.Unmarshal(data, &p) != nil {
			continue
		}
		if p.Disabled {
			continue
		}
		out[p.Domain] = baseName
	}
	return out, nil
}

type fileBackup struct {
	path string
	data []byte // nil 表示原本不存在
}

func restoreBackups(backups []fileBackup) {
	for _, b := range backups {
		if b.data == nil {
			os.Remove(b.path)
		} else {
			os.WriteFile(b.path, b.data, 0644)
		}
	}
}

func snapshotAll() ([]fileBackup, error) {
	var backups []fileBackup
	entries, err := os.ReadDir(sitesDir)
	if err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			path := filepath.Join(sitesDir, e.Name())
			data, err := os.ReadFile(path)
			if err == nil {
				backups = append(backups, fileBackup{path: path, data: data})
			}
		}
	}
	if data, err := os.ReadFile(credentialPath); err == nil {
		backups = append(backups, fileBackup{path: credentialPath, data: data})
	}
	return backups, nil
}

func syncWildcardPlaceholders(creds []Credential) ([]fileBackup, error) {
	needed, err := collectNeededWildcards(creds)
	if err != nil {
		return nil, err
	}
	existing, err := collectExistingPlaceholders()
	if err != nil {
		return nil, err
	}
	renderedWildcards, err := collectRenderedWildcardDomains()
	if err != nil {
		return nil, err
	}
	var backups []fileBackup
	for w, credID := range needed {
		if _, ok := existing[w]; ok {
			continue
		}
		cred, okC := findCredential(credID, creds)
		if !okC {
			return backups, fmt.Errorf("通配符 %s 关联的凭据 %s 不存在", w, credID)
		}
		if !isDNSCredentialProvider(cred.Provider) {
			return backups, fmt.Errorf("通配符 %s 关联的凭据 %s 不是 ACME DNS 凭据", w, credID)
		}
		baseName := managedCertPrefix + strings.TrimPrefix(w, "*.")
		confPath := filepath.Join(sitesDir, baseName+confSuffix)
		metaPath := filepath.Join(sitesDir, baseName+metaSuffix)
		backups = append(backups, fileBackup{path: confPath, data: nil}, fileBackup{path: metaPath, data: nil})
		conf := renderPlaceholder(w, cred, IssuerConfig{})
		p := placeholderMeta{Domain: w, CredentialID: credID}
		stampPlaceholderForSave(&p, metaPath)
		meta, _ := json.MarshalIndent(p, "", "  ")
		if err := os.WriteFile(confPath, []byte(conf), 0644); err != nil {
			return backups, err
		}
		if err := os.WriteFile(metaPath, meta, 0644); err != nil {
			return backups, err
		}
	}
	for w, baseName := range existing {
		if _, ok := needed[w]; ok {
			continue
		}
		if !renderedWildcards[certDomainKey(w)] {
			continue
		}
		confPath := filepath.Join(sitesDir, baseName+confSuffix)
		metaPath := filepath.Join(sitesDir, baseName+metaSuffix)
		oldConf, _ := os.ReadFile(confPath)
		oldMeta, _ := os.ReadFile(metaPath)
		backups = append(backups, fileBackup{path: confPath, data: oldConf}, fileBackup{path: metaPath, data: oldMeta})
		os.Remove(confPath)
		os.Remove(metaPath)
	}
	return backups, nil
}

func collectRenderedWildcardDomains() (map[string]bool, error) {
	out := map[string]bool{}
	entries, err := os.ReadDir(sitesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), metaSuffix) {
			continue
		}
		baseName := strings.TrimSuffix(e.Name(), metaSuffix)
		if strings.HasPrefix(baseName, managedCertPrefix) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(sitesDir, e.Name()))
		if err != nil {
			continue
		}
		var s Site
		if json.Unmarshal(data, &s) != nil {
			continue
		}
		for _, domain := range renderedWildcardDomainsForSite(s) {
			out[certDomainKey(domain)] = true
		}
	}
	return out, nil
}

func wildcardForDomain(d string) (string, bool) {
	if strings.HasPrefix(d, "*.") {
		return "", false
	}
	parts := strings.Split(d, ".")
	if len(parts) < 2 {
		return "", false
	}
	return "*." + strings.Join(parts[1:], "."), true
}

func rollback(path string, old []byte) {
	if old == nil {
		os.Remove(path)
		return
	}
	os.WriteFile(path, old, 0644)
}

// ============================================================
// 证书全景
// ============================================================

func certsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	out := certOverviewRows()
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	writeJSON(w, http.StatusOK, out)
}

func scanIssuedCerts() map[string]certSAN {
	out := map[string]certSAN{}
	filepath.Walk(caddyCertsDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".crt") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		block, _ := pem.Decode(data)
		if block == nil {
			return nil
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil
		}
		provider := "auto"
		normalizedPath := strings.ToLower(filepath.ToSlash(path))
		switch {
		case strings.Contains(normalizedPath, "dv.acme-v02.api.pki.goog"):
			provider = "google"
		case strings.Contains(normalizedPath, "acme-staging-v02.api.letsencrypt.org"):
			provider = "letsencrypt-staging"
		case strings.Contains(normalizedPath, "acme-v02.api.letsencrypt.org"):
			provider = "letsencrypt"
		case strings.Contains(normalizedPath, "acme.zerossl.com"):
			provider = "zerossl"
		}
		names := append([]string{}, cert.DNSNames...)
		if cert.Subject.CommonName != "" {
			names = append(names, cert.Subject.CommonName)
		}
		seenNames := map[string]bool{}
		for _, d := range names {
			d = certDomainName(d)
			if d == "" {
				continue
			}
			d = strings.ToLower(d)
			if seenNames[d] {
				continue
			}
			seenNames[d] = true
			existing, ok := out[d]
			if !ok || cert.NotAfter.After(existing.NotAfter) {
				out[d] = certSAN{NotAfter: cert.NotAfter, NotBefore: cert.NotBefore, Issuer: certificateIssuerName(cert), Provider: provider}
			}
		}
		return nil
	})
	return out
}

// certFolderName Caddy 把 *.example.com 落到 wildcard_.example.com
func certFolderName(domain string) string {
	if strings.HasPrefix(domain, "*.") {
		return "wildcard_" + strings.TrimPrefix(domain, "*")
	}
	return domain
}

func clearCertFiles(domain string) (int, error) {
	target := strings.ToLower(certFolderName(domain))
	removed := 0
	if _, err := os.Stat(caddyCertsDir); os.IsNotExist(err) {
		return 0, nil
	}
	var toRemove []string
	err := filepath.Walk(caddyCertsDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil {
			return nil
		}
		if info.IsDir() && strings.EqualFold(info.Name(), target) {
			toRemove = append(toRemove, path)
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, p := range toRemove {
		if err := os.RemoveAll(p); err == nil {
			removed++
		}
	}
	return removed, nil
}

func certIssueLockExists(domain string) bool {
	name := "issue_cert_" + strings.ToLower(certFolderName(domain)) + ".lock"
	if _, err := os.Stat(filepath.Join(caddyDataDir, "locks", name)); err == nil {
		return true
	}
	return false
}

func certReissueHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Domain string `json:"domain"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	body.Domain = strings.TrimSpace(body.Domain)
	if body.Domain == "" {
		http.Error(w, "domain required", http.StatusBadRequest)
		return
	}
	removed, err := clearCertFiles(body.Domain)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// 触发 Caddy 重新加载，让自动 HTTPS 引擎重新评估
	if err := validateAndReloadCaddy(); err != nil {
		http.Error(w, "reload failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"removed_dirs": removed})
}

func certDeleteHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Domain string `json:"domain"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	body.Domain = strings.TrimSpace(body.Domain)
	if body.Domain == "" {
		http.Error(w, "domain required", http.StatusBadRequest)
		return
	}
	// 检查是否仍被反代 / 占位引用
	linked, err := domainLinkedBy(body.Domain)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if len(linked) > 0 {
		http.Error(w, fmt.Sprintf("仍被反代引用：%s。请先删除对应反代或取消通配符勾选。", strings.Join(linked, ", ")), http.StatusBadRequest)
		return
	}
	removed, err := clearCertFiles(body.Domain)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	deleteManagedCertPlaceholder(body.Domain)
	writeJSON(w, http.StatusOK, map[string]int{"removed_dirs": removed})
}

func domainLinkedBy(domain string) ([]string, error) {
	var out []string
	entries, err := os.ReadDir(sitesDir)
	if err != nil {
		return nil, err
	}
	target := certDomainName(domain)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), metaSuffix) {
			continue
		}
		baseName := strings.TrimSuffix(e.Name(), metaSuffix)
		data, err := os.ReadFile(filepath.Join(sitesDir, e.Name()))
		if err != nil {
			continue
		}
		if strings.HasPrefix(baseName, managedCertPrefix) {
			continue
		}
		var s Site
		if json.Unmarshal(data, &s) != nil {
			continue
		}
		if siteReferencesCertificateDomain(s, target) {
			out = append(out, s.Name)
		}
	}
	return out, nil
}

func siteReferencesCertificateDomain(s Site, certDomain string) bool {
	if s.NoTLS || s.Disabled {
		return false
	}
	if s.CustomCertFile != "" || s.CustomKeyFile != "" {
		for _, domain := range certificateOverviewDomainsForSite(s) {
			if strings.EqualFold(certDomainName(domain), certDomain) {
				return true
			}
		}
		return false
	}
	for _, siteDomain := range splitDomains(s.Domain) {
		siteDomain = certDomainName(siteDomain)
		if siteDomain == "" {
			continue
		}
		if binding, ok := certificateBindingForDomain(s.CertificateBindings, siteDomain); ok {
			if binding.Mode == "selected" && binding.CertificateID > 0 {
				if cert, ok := npmCertificateByID(binding.CertificateID); ok && certificateHasDomain(cert, certDomain) {
					return true
				}
				continue
			}
			if cfg, ok := certificateConfigForDomain(siteDomain); ok && strings.EqualFold(certDomainName(cfg.Domain), certDomain) {
				return true
			}
			continue
		}
		if s.CertificateMode == "auto" {
			if cfg, ok := certificateConfigForDomain(siteDomain); ok && strings.EqualFold(certDomainName(cfg.Domain), certDomain) {
				return true
			}
			continue
		}
		if s.Wildcard {
			if wildcardDomain, ok := wildcardForDomain(siteDomain); ok && strings.EqualFold(wildcardDomain, certDomain) {
				return true
			}
			continue
		}
		if strings.EqualFold(siteDomain, certDomain) {
			return true
		}
	}
	return false
}

func certificateHasDomain(cert npmCertificate, domain string) bool {
	domain = certDomainName(domain)
	for _, certDomain := range cert.DomainNames {
		if strings.EqualFold(certDomainName(certDomain), domain) {
			return true
		}
	}
	return false
}

// ============================================================
// 探活：DNS 解析 + TCP :80
// ============================================================

func probeHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Domains []string `json:"domains"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	type result struct {
		Domain          string   `json:"domain"`
		Resolvable      bool     `json:"resolvable"`
		ResolvedIPs     []string `json:"resolved_ips,omitempty"`
		Port80Reachable bool     `json:"port80_reachable"`
		Note            string   `json:"note,omitempty"`
	}
	results := []result{}
	for _, d := range req.Domains {
		d = strings.TrimSpace(d)
		if d == "" || strings.HasPrefix(d, "*.") {
			continue
		}
		res := result{Domain: d}
		resolver := &net.Resolver{}
		ctxIPs, _ := resolver.LookupHost(r.Context(), d)
		if len(ctxIPs) > 0 {
			res.Resolvable = true
			res.ResolvedIPs = ctxIPs
			for _, ip := range ctxIPs {
				conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "80"), probeTimeout)
				if err == nil {
					conn.Close()
					res.Port80Reachable = true
					break
				}
			}
			if !res.Port80Reachable {
				res.Note = "80 端口外部不可达（IP 已解析但 TCP 连接超时/被拒）"
			}
		} else {
			res.Note = "DNS 解析失败"
		}
		results = append(results, res)
	}
	writeJSON(w, http.StatusOK, results)
}

// healthStatusMatches 判断实际状态码是否符合 Caddy health_status 配置。
// 未配置时按 Caddy 默认：2xx 视为健康。
func healthStatusMatches(status int, expected string) bool {
	expected = strings.ToLower(strings.TrimSpace(expected))
	if expected == "" {
		return status >= 200 && status < 300
	}
	if reverseProxyStatusRe.MatchString(expected) {
		want, _ := strconv.Atoi(expected)
		return status == want
	}
	// 支持 Caddy 的 "2xx" / "3xx" 风格区间。
	if len(expected) == 3 && expected[1] == 'x' && expected[2] == 'x' &&
		expected[0] >= '1' && expected[0] <= '5' {
		return status/100 == int(expected[0]-'0')
	}
	return false
}

// npmHealthCheckTestHandler 在保存前探测上游的健康检查路径。
//
// 主动健康检查一旦指向后端不返回 2xx 的路径，就会按检查间隔持续产生错误日志
// （长时间累积可达几十万条，把日志和内存同时拖垮），但界面上看不出异常。
// 这个接口让界面在保存前就能看到真实状态码，从源头避免配错。
func npmHealthCheckTestHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Upstream string `json:"upstream"`
		URI      string `json:"uri"`
		Status   string `json:"status"`
		Timeout  string `json:"timeout"`
		Host     string `json:"host"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
		return
	}

	rawUpstream := strings.TrimSpace(req.Upstream)
	if rawUpstream == "" {
		http.Error(w, "上游地址不能为空", http.StatusBadRequest)
		return
	}
	clean, upstreamPath := sanitizeBackendURL(rawUpstream)
	if !strings.Contains(clean, "://") {
		clean = "http://" + clean
	}
	base, err := url.Parse(clean)
	if err != nil || base.Host == "" {
		http.Error(w, "上游地址无效："+rawUpstream, http.StatusBadRequest)
		return
	}

	uri := strings.TrimSpace(req.URI)
	if uri == "" {
		uri = caddyDefaultHealthURI
	}
	if !strings.HasPrefix(uri, "/") || hasControlChars(uri) {
		http.Error(w, "检查路径必须以 / 开头且不能包含控制字符", http.StatusBadRequest)
		return
	}

	timeout := 5 * time.Second
	if v := strings.TrimSpace(req.Timeout); v != "" {
		if d, perr := time.ParseDuration(v); perr == nil && d > 0 {
			timeout = d
		}
	}
	if timeout > 30*time.Second {
		timeout = 30 * time.Second
	}

	probeURL := base.Scheme + "://" + base.Host + strings.TrimRight(upstreamPath, "/") + uri
	httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, probeURL, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	httpReq.Header.Set("User-Agent", "my-caddy-ui/1.0 health-check-probe")
	if host := strings.TrimSpace(req.Host); host != "" {
		if hasControlChars(host) {
			http.Error(w, "Host 头不能包含控制字符", http.StatusBadRequest)
			return
		}
		// 后端常按 Host 路由，探测时带上站点域名更接近真实健康检查。
		httpReq.Host = host
	}

	expected := strings.TrimSpace(req.Status)
	result := map[string]any{
		"url":      probeURL,
		"expected": expected,
		"timeout":  timeout.String(),
	}

	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(httpReq)
	if err != nil {
		result["ok"] = false
		result["error"] = err.Error()
		result["message"] = "无法连接上游：" + err.Error()
		writeJSON(w, http.StatusOK, result)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	status := resp.StatusCode
	healthy := healthStatusMatches(status, expected)
	result["status"] = status
	result["ok"] = healthy
	if healthy {
		result["message"] = fmt.Sprintf("健康检查路径返回 %d，配置可用", status)
	} else if expected == "" {
		result["message"] = fmt.Sprintf(
			"健康检查路径返回 %d，不是 2xx；Caddy 会把它判为不健康并持续产生错误日志",
			status)
	} else {
		result["message"] = fmt.Sprintf(
			"健康检查路径返回 %d，与期望的 %s 不符；Caddy 会把它判为不健康并持续产生错误日志",
			status, expected)
	}
	writeJSON(w, http.StatusOK, result)
}

// ============================================================
// reload / logs
// ============================================================

func reloadHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := validateAndReloadCaddy(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

var validateCaddyConfigExec = validateCaddyConfig

// reloadCaddyFunc 是 reloadCaddy 的可覆盖版本，方便测试注入。
var reloadCaddyFunc = reloadCaddy

func validateAndReloadCaddy() error {
	if err := validateCaddyConfigExec(); err != nil {
		return err
	}
	return reloadCaddyFunc()
}

func validateCaddyConfig() error {
	cmd := exec.Command("caddy", "validate", "--config", caddyfile, "--adapter", "caddyfile")
	out, err := cmd.CombinedOutput()
	if err != nil {
		message := strings.TrimSpace(string(out))
		if message == "" {
			message = err.Error()
		}
		return fmt.Errorf("caddy validate failed: %s", message)
	}
	return nil
}

func reloadCaddy() error {
	cf, err := os.ReadFile(caddyfile)
	if err != nil {
		return fmt.Errorf("read Caddyfile: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, caddyAdmin+"/load", bytes.NewReader(cf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/caddyfile")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("call admin /load: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("admin /load returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// ============================================================
// Nginx Proxy Manager UI compatibility
// ============================================================

type npmUser struct {
	ID         int      `json:"id"`
	CreatedOn  string   `json:"created_on"`
	ModifiedOn string   `json:"modified_on"`
	IsDisabled bool     `json:"is_disabled"`
	Email      string   `json:"email"`
	Name       string   `json:"name"`
	Nickname   string   `json:"nickname"`
	Avatar     string   `json:"avatar"`
	Roles      []string `json:"roles"`
}

type auditEntry struct {
	ID         int            `json:"id"`
	CreatedOn  string         `json:"created_on"`
	ModifiedOn string         `json:"modified_on"`
	UserID     int            `json:"user_id"`
	ObjectType string         `json:"object_type"`
	ObjectID   int            `json:"object_id"`
	Action     string         `json:"action"`
	Meta       map[string]any `json:"meta"`
	User       npmUser        `json:"user,omitempty"`
}

type npmProxyLocation struct {
	Path                string                     `json:"path"`
	ForwardScheme       string                     `json:"forward_scheme"`
	ForwardHost         string                     `json:"forward_host"`
	ForwardPort         int                        `json:"forward_port"`
	ForwardPath         string                     `json:"forward_path,omitempty"`
	Upstreams           []npmProxyUpstream         `json:"upstreams,omitempty"`
	LoadBalancingPolicy string                     `json:"load_balancing_policy,omitempty"`
	ReverseProxyMode    string                     `json:"reverse_proxy_mode,omitempty"`
	ReverseProxy        ReverseProxyAdvancedConfig `json:"reverse_proxy,omitempty"`
}

type npmProxyUpstream struct {
	ForwardScheme string `json:"forward_scheme"`
	ForwardHost   string `json:"forward_host"`
	ForwardPort   int    `json:"forward_port"`
	Weight        int    `json:"weight,omitempty"`
}

type npmProxyHost struct {
	ID                         int                        `json:"id"`
	CreatedOn                  string                     `json:"created_on"`
	ModifiedOn                 string                     `json:"modified_on"`
	OwnerUserID                int                        `json:"owner_user_id"`
	ServiceName                string                     `json:"service_name,omitempty"`
	DomainNames                []string                   `json:"domain_names"`
	ListenPort                 int                        `json:"listen_port"`
	ListenPorts                []int                      `json:"listen_ports,omitempty"`
	ForwardScheme              string                     `json:"forward_scheme"`
	ForwardHost                string                     `json:"forward_host"`
	ForwardPort                int                        `json:"forward_port"`
	Upstreams                  []npmProxyUpstream         `json:"upstreams,omitempty"`
	LoadBalancingPolicy        string                     `json:"load_balancing_policy,omitempty"`
	Locations                  []npmProxyLocation         `json:"locations,omitempty"`
	RootRedirectPath           string                     `json:"root_redirect_path,omitempty"`
	RootRedirectCode           int                        `json:"root_redirect_code,omitempty"`
	AccessListID               int                        `json:"access_list_id"`
	CertificateID              any                        `json:"certificate_id"`
	SSLForced                  bool                       `json:"ssl_forced"`
	Meta                       map[string]any             `json:"meta"`
	AllowWebsocketUpgrade      bool                       `json:"allow_websocket_upgrade"`
	HTTP2Support               bool                       `json:"http2_support"`
	Enabled                    bool                       `json:"enabled"`
	HSTSEnabled                bool                       `json:"hsts_enabled"`
	HSTSSubdomains             bool                       `json:"hsts_subdomains"`
	TrustForwardedProto        bool                       `json:"trust_forwarded_proto"`
	ForwardAuth                ForwardAuthConfig          `json:"forward_auth,omitempty"`
	UpstreamInsecureSkipVerify bool                       `json:"upstream_insecure_skip_verify,omitempty"`
	ReverseProxy               ReverseProxyAdvancedConfig `json:"reverse_proxy,omitempty"`
	Response                   ResponseOptimizationConfig `json:"response,omitempty"`
	AccessLog                  AccessLogConfig            `json:"access_log,omitempty"`
	ErrorHandling              ErrorHandlingConfig        `json:"error_handling,omitempty"`
	WAF                        WAFConfig                  `json:"waf,omitempty"`
	Owner                      npmUser                    `json:"owner,omitempty"`
	Certificate                *npmCertificate            `json:"certificate,omitempty"`
	AccessList                 *npmAccessList             `json:"access_list,omitempty"`
}

type npmStaticHost struct {
	ID                int                        `json:"id"`
	CreatedOn         string                     `json:"created_on"`
	ModifiedOn        string                     `json:"modified_on"`
	OwnerUserID       int                        `json:"owner_user_id"`
	ServiceName       string                     `json:"service_name,omitempty"`
	DomainNames       []string                   `json:"domain_names"`
	ListenPort        int                        `json:"listen_port"`
	ListenPorts       []int                      `json:"listen_ports,omitempty"`
	RootPath          string                     `json:"root_path"`
	Mode              string                     `json:"mode"`
	IndexFile         string                     `json:"index_file,omitempty"`
	DirectoryBrowsing bool                       `json:"directory_browsing"`
	RootRedirectPath  string                     `json:"root_redirect_path,omitempty"`
	RootRedirectCode  int                        `json:"root_redirect_code,omitempty"`
	AccessListID      int                        `json:"access_list_id"`
	CertificateID     any                        `json:"certificate_id"`
	SSLForced         bool                       `json:"ssl_forced"`
	Meta              map[string]any             `json:"meta"`
	HTTP2Support      bool                       `json:"http2_support"`
	Enabled           bool                       `json:"enabled"`
	HSTSEnabled       bool                       `json:"hsts_enabled"`
	HSTSSubdomains    bool                       `json:"hsts_subdomains"`
	Response          ResponseOptimizationConfig `json:"response,omitempty"`
	AccessLog         AccessLogConfig            `json:"access_log,omitempty"`
	ErrorHandling     ErrorHandlingConfig        `json:"error_handling,omitempty"`
	WAF               WAFConfig                  `json:"waf,omitempty"`
	Owner             npmUser                    `json:"owner,omitempty"`
	Certificate       *npmCertificate            `json:"certificate,omitempty"`
	AccessList        *npmAccessList             `json:"access_list,omitempty"`
}

type npmCertificate struct {
	ID               int                  `json:"id"`
	CreatedOn        string               `json:"created_on"`
	ModifiedOn       string               `json:"modified_on"`
	OwnerUserID      int                  `json:"owner_user_id"`
	Provider         string               `json:"provider"`
	NiceName         string               `json:"nice_name"`
	DomainNames      []string             `json:"domain_names"`
	ExpiresOn        string               `json:"expires_on"`
	Meta             map[string]any       `json:"meta"`
	Owner            npmUser              `json:"owner,omitempty"`
	ProxyHosts       []npmProxyHost       `json:"proxy_hosts,omitempty"`
	StaticHosts      []npmStaticHost      `json:"static_hosts,omitempty"`
	RedirectionHosts []npmRedirectionHost `json:"redirection_hosts,omitempty"`
	DeadHosts        []npmDeadHost        `json:"dead_hosts,omitempty"`
	Streams          []npmStream          `json:"streams,omitempty"`
}

type npmRedirectionHost struct {
	ID                int             `json:"id"`
	CreatedOn         string          `json:"created_on"`
	ModifiedOn        string          `json:"modified_on"`
	OwnerUserID       int             `json:"owner_user_id"`
	DomainNames       []string        `json:"domain_names"`
	ForwardDomainName string          `json:"forward_domain_name"`
	PreservePath      bool            `json:"preserve_path"`
	CertificateID     any             `json:"certificate_id"`
	SSLForced         bool            `json:"ssl_forced"`
	Meta              map[string]any  `json:"meta"`
	HTTP2Support      bool            `json:"http2_support"`
	ForwardScheme     string          `json:"forward_scheme"`
	ForwardHTTPCode   int             `json:"forward_http_code"`
	Enabled           bool            `json:"enabled"`
	HSTSEnabled       bool            `json:"hsts_enabled"`
	HSTSSubdomains    bool            `json:"hsts_subdomains"`
	Owner             npmUser         `json:"owner,omitempty"`
	Certificate       *npmCertificate `json:"certificate,omitempty"`
}

type npmDeadHost struct {
	ID             int             `json:"id"`
	CreatedOn      string          `json:"created_on"`
	ModifiedOn     string          `json:"modified_on"`
	OwnerUserID    int             `json:"owner_user_id"`
	DomainNames    []string        `json:"domain_names"`
	CertificateID  any             `json:"certificate_id"`
	SSLForced      bool            `json:"ssl_forced"`
	Meta           map[string]any  `json:"meta"`
	HTTP2Support   bool            `json:"http2_support"`
	Enabled        bool            `json:"enabled"`
	HSTSEnabled    bool            `json:"hsts_enabled"`
	HSTSSubdomains bool            `json:"hsts_subdomains"`
	Owner          npmUser         `json:"owner,omitempty"`
	Certificate    *npmCertificate `json:"certificate,omitempty"`
}

type npmStream struct {
	ID             int            `json:"id"`
	CreatedOn      string         `json:"created_on"`
	ModifiedOn     string         `json:"modified_on"`
	OwnerUserID    int            `json:"owner_user_id"`
	IncomingPort   int            `json:"incoming_port"`
	ForwardingHost string         `json:"forwarding_host"`
	ForwardingPort int            `json:"forwarding_port"`
	TCPForwarding  bool           `json:"tcp_forwarding"`
	UDPForwarding  bool           `json:"udp_forwarding"`
	Meta           map[string]any `json:"meta"`
	Enabled        bool           `json:"enabled"`
	CertificateID  any            `json:"certificate_id"`
	Owner          npmUser        `json:"owner,omitempty"`
}

type npmDynamicDNS struct {
	ID            int            `json:"id"`
	CreatedOn     string         `json:"created_on"`
	ModifiedOn    string         `json:"modified_on"`
	OwnerUserID   int            `json:"owner_user_id"`
	Name          string         `json:"name"`
	DomainNames   []string       `json:"domain_names"`
	CredentialID  string         `json:"credential_id"`
	IPv4          bool           `json:"ipv4"`
	IPv6          bool           `json:"ipv6"`
	CheckInterval string         `json:"check_interval"`
	TTL           string         `json:"ttl"`
	Resolvers     []string       `json:"resolvers"`
	IPServiceURL  string         `json:"ip_service_url"`
	DNSProvider   string         `json:"dns_provider,omitempty"`
	Meta          map[string]any `json:"meta"`
	Enabled       bool           `json:"enabled"`
	Owner         npmUser        `json:"owner,omitempty"`
}

type cloudflareListResponse struct {
	Success bool                  `json:"success"`
	Errors  []cloudflareAPIError  `json:"errors"`
	Result  []cloudflareDNSRecord `json:"result"`
	Info    cloudflareResultInfo  `json:"result_info"`
}

type cloudflareRecordResponse struct {
	Success bool                 `json:"success"`
	Errors  []cloudflareAPIError `json:"errors"`
	Result  cloudflareDNSRecord  `json:"result"`
}

type cloudflareDNSRecord struct {
	ID      string `json:"id"`
	ZoneID  string `json:"zone_id,omitempty"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl,omitempty"`
	Proxied bool   `json:"proxied,omitempty"`
}

type cloudflareAPIError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cloudflareResultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	TotalPages int `json:"total_pages"`
	Count      int `json:"count"`
	TotalCount int `json:"total_count"`
}

type dnspodAPIStatus struct {
	Code    flexibleJSONString `json:"code"`
	Message string             `json:"message"`
}

type dnspodDomainListResponse struct {
	Status  dnspodAPIStatus `json:"status"`
	Domains []dnspodDomain  `json:"domains"`
}

type dnspodRecordListResponse struct {
	Status  dnspodAPIStatus   `json:"status"`
	Records []dnspodDNSRecord `json:"records"`
}

type dnspodRecordResponse struct {
	Status dnspodAPIStatus `json:"status"`
	Record dnspodDNSRecord `json:"record"`
}

type dnspodDomain struct {
	ID   flexibleJSONString `json:"id"`
	Name string             `json:"name"`
}

type dnspodDNSRecord struct {
	ID     flexibleJSONString `json:"id"`
	Name   string             `json:"name"`
	Type   string             `json:"type"`
	Value  string             `json:"value"`
	TTL    flexibleJSONString `json:"ttl"`
	Line   string             `json:"line"`
	LineID flexibleJSONString `json:"line_id"`
}

type dynamicDNSRecordTarget struct {
	Zone string
	RR   string
	Host string
}

type dnspodResolvedRecordTarget struct {
	DomainID   string
	DomainName string
	RR         string
	Host       string
}

type flexibleJSONString string

func (s *flexibleJSONString) UnmarshalJSON(data []byte) error {
	value := strings.TrimSpace(string(data))
	if value == "" || value == "null" {
		*s = ""
		return nil
	}
	if strings.HasPrefix(value, `"`) {
		var out string
		if err := json.Unmarshal(data, &out); err != nil {
			return err
		}
		*s = flexibleJSONString(out)
		return nil
	}
	*s = flexibleJSONString(value)
	return nil
}

func (s flexibleJSONString) String() string {
	return string(s)
}

type aliyunDNSRecordsResponse struct {
	RequestID    string `json:"RequestId"`
	TotalCount   int    `json:"TotalCount"`
	PageNumber   int    `json:"PageNumber"`
	PageSize     int    `json:"PageSize"`
	DomainRecord struct {
		Records []aliyunDNSRecord `json:"Record"`
	} `json:"DomainRecords"`
}

type aliyunDNSRecordResponse struct {
	RequestID string `json:"RequestId"`
	RecordID  string `json:"RecordId"`
}

type aliyunDNSRecord struct {
	RecordID   string `json:"RecordId"`
	RR         string `json:"RR"`
	Type       string `json:"Type"`
	Value      string `json:"Value"`
	TTL        int64  `json:"TTL,omitempty"`
	Line       string `json:"Line,omitempty"`
	Priority   int64  `json:"Priority,omitempty"`
	DomainName string `json:"DomainName,omitempty"`
	Status     string `json:"Status,omitempty"`
}

type npmDomainMonitor struct {
	ID                int            `json:"id"`
	CreatedOn         string         `json:"created_on"`
	ModifiedOn        string         `json:"modified_on"`
	OwnerUserID       int            `json:"owner_user_id"`
	Name              string         `json:"name"`
	DomainNames       []string       `json:"domain_names"`
	CheckSSL          bool           `json:"check_ssl"`
	CheckDNS          bool           `json:"check_dns"`
	CheckDomain       bool           `json:"check_domain"`
	CredentialID      string         `json:"credential_id,omitempty"`
	RegistrarProvider string         `json:"registrar_provider,omitempty"`
	ReminderDays      []int          `json:"reminder_days,omitempty"`
	AutoRenew         bool           `json:"auto_renew,omitempty"`
	RenewBefore       int            `json:"renew_before_days,omitempty"`
	CheckInterval     string         `json:"check_interval"`
	ThresholdDays     int            `json:"threshold_days"`
	Resolvers         []string       `json:"resolvers"`
	Meta              map[string]any `json:"meta"`
	Enabled           bool           `json:"enabled"`
	Owner             npmUser        `json:"owner,omitempty"`
}

type npmWakeDevice struct {
	ID               int            `json:"id"`
	CreatedOn        string         `json:"created_on"`
	ModifiedOn       string         `json:"modified_on"`
	OwnerUserID      int            `json:"owner_user_id"`
	Name             string         `json:"name"`
	MACAddress       string         `json:"mac_address"`
	BroadcastAddress string         `json:"broadcast_address"`
	Port             int            `json:"port"`
	SecureOn         string         `json:"secure_on,omitempty"`
	Host             string         `json:"host,omitempty"`
	Description      string         `json:"description,omitempty"`
	Meta             map[string]any `json:"meta"`
	Enabled          bool           `json:"enabled"`
	Owner            npmUser        `json:"owner,omitempty"`
}

type domainMonitorResult struct {
	Domain                  string   `json:"domain"`
	Status                  string   `json:"status"`
	ResolvedIPs             []string `json:"resolved_ips,omitempty"`
	DomainName              string   `json:"domain_name,omitempty"`
	DomainExpiresOn         string   `json:"domain_expires_on,omitempty"`
	DomainDaysLeft          int      `json:"domain_days_left,omitempty"`
	DomainExpiryUnavailable bool     `json:"domain_expiry_unavailable,omitempty"`
	DomainExpiryReason      string   `json:"domain_expiry_unavailable_reason,omitempty"`
	SSLExpiresOn            string   `json:"ssl_expires_on,omitempty"`
	SSLDaysLeft             int      `json:"ssl_days_left,omitempty"`
	SSLIssuer               string   `json:"ssl_issuer,omitempty"`
	SSLSource               string   `json:"ssl_source,omitempty"`
	Error                   string   `json:"error,omitempty"`
}

type npmAccessList struct {
	ID             int                 `json:"id"`
	CreatedOn      string              `json:"created_on"`
	ModifiedOn     string              `json:"modified_on"`
	OwnerUserID    int                 `json:"owner_user_id"`
	Name           string              `json:"name"`
	Meta           map[string]any      `json:"meta"`
	SatisfyAny     bool                `json:"satisfy_any"`
	PassAuth       bool                `json:"pass_auth"`
	ProxyHostCount int                 `json:"proxy_host_count"`
	Owner          npmUser             `json:"owner,omitempty"`
	Items          []npmAccessListItem `json:"items"`
	Clients        []npmAccessClient   `json:"clients"`
}

type npmAccessListItem struct {
	ID           int            `json:"id,omitempty"`
	CreatedOn    string         `json:"created_on,omitempty"`
	ModifiedOn   string         `json:"modified_on,omitempty"`
	AccessListID int            `json:"access_list_id,omitempty"`
	Username     string         `json:"username"`
	Password     string         `json:"password"`
	Meta         map[string]any `json:"meta,omitempty"`
	Hint         string         `json:"hint,omitempty"`
}

type npmAccessClient struct {
	ID           int            `json:"id,omitempty"`
	CreatedOn    string         `json:"created_on,omitempty"`
	ModifiedOn   string         `json:"modified_on,omitempty"`
	AccessListID int            `json:"access_list_id,omitempty"`
	Address      string         `json:"address"`
	Directive    string         `json:"directive"`
	Meta         map[string]any `json:"meta,omitempty"`
}

type customCertRecord struct {
	ID          int            `json:"id"`
	CreatedOn   string         `json:"created_on,omitempty"`
	ModifiedOn  string         `json:"modified_on,omitempty"`
	Name        string         `json:"name"`
	DomainNames []string       `json:"domain_names"`
	CertFile    string         `json:"cert_file"`
	KeyFile     string         `json:"key_file"`
	Meta        map[string]any `json:"meta,omitempty"`
}

var localNPMUser = npmUser{
	ID:         1,
	CreatedOn:  seedTimestamp(),
	ModifiedOn: seedTimestamp(),
	Email:      "local@my-caddy-ui",
	Name:       "本地管理员",
	Nickname:   "本地管理员",
	Avatar:     "/images/default-avatar.jpg",
	Roles:      []string{"admin"},
}

func npmHealthHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	major, minor, revision := appVersionParts()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "OK",
		"setup":  true,
		"version": map[string]int{
			"major":    major,
			"minor":    minor,
			"revision": revision,
		},
	})
}

func appVersionParts() (int, int, int) {
	value := strings.TrimPrefix(strings.TrimSpace(appVersion), "v")
	if suffix := strings.IndexAny(value, "-+"); suffix >= 0 {
		value = value[:suffix]
	}
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return 0, 0, 0
	}
	major, _ := strconv.Atoi(parts[0])
	minor, _ := strconv.Atoi(parts[1])
	revision, _ := strconv.Atoi(parts[2])
	return major, minor, revision
}

func sortByModifiedOnDesc[T any](items []T, timestamps func(T) (string, string)) {
	sort.SliceStable(items, func(i, j int) bool {
		iModified, iCreated := timestamps(items[i])
		jModified, jCreated := timestamps(items[j])
		return modifiedOnAfter(iModified, iCreated, jModified, jCreated)
	})
}

func modifiedOnAfter(iModified, iCreated, jModified, jCreated string) bool {
	iValue := strings.TrimSpace(defaultString(iModified, iCreated))
	jValue := strings.TrimSpace(defaultString(jModified, jCreated))
	iTime, iOK := parseSortTimestamp(iValue)
	jTime, jOK := parseSortTimestamp(jValue)
	if iOK && jOK && !iTime.Equal(jTime) {
		return iTime.After(jTime)
	}
	if iOK != jOK {
		return iOK
	}
	if iValue == jValue {
		return false
	}
	return iValue > jValue
}

func parseSortTimestamp(value string) (time.Time, bool) {
	if value == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func localTimestamp(t time.Time) string {
	loc := time.FixedZone("CST", 8*60*60)
	if t.IsZero() {
		t = time.Now()
	}
	return t.In(loc).Format(time.RFC3339)
}

func seedTimestamp() string {
	return localTimestamp(time.Now())
}

func timestampFromFile(path string) string {
	if info, err := os.Stat(path); err == nil {
		return localTimestamp(info.ModTime())
	}
	return seedTimestamp()
}

func normalizePersistentTimestamps(createdOn, modifiedOn, fallbackPath string) (string, string) {
	if strings.TrimSpace(createdOn) == "" {
		createdOn = timestampFromFile(fallbackPath)
	}
	if strings.TrimSpace(modifiedOn) == "" {
		modifiedOn = createdOn
	}
	return createdOn, modifiedOn
}

func stampSiteForSave(s *Site, existingMetaPath string) {
	if strings.TrimSpace(s.CreatedOn) == "" {
		if existingMetaPath != "" {
			var old Site
			if data, err := os.ReadFile(existingMetaPath); err == nil && json.Unmarshal(data, &old) == nil {
				s.CreatedOn = old.CreatedOn
			}
		}
		if strings.TrimSpace(s.CreatedOn) == "" {
			s.CreatedOn = timestampFromFile(existingMetaPath)
		}
	}
	s.ModifiedOn = localTimestamp(time.Now())
}

func stampPlaceholderForSave(p *placeholderMeta, existingMetaPath string) {
	if strings.TrimSpace(p.CreatedOn) == "" {
		if existingMetaPath != "" {
			var old placeholderMeta
			if data, err := os.ReadFile(existingMetaPath); err == nil && json.Unmarshal(data, &old) == nil {
				p.CreatedOn = old.CreatedOn
			}
		}
		if strings.TrimSpace(p.CreatedOn) == "" {
			p.CreatedOn = timestampFromFile(existingMetaPath)
		}
	}
	p.ModifiedOn = localTimestamp(time.Now())
}

func stampCreatedModified(createdOn *string, modifiedOn *string, fallback string, touchModified bool) {
	if strings.TrimSpace(*createdOn) == "" {
		if strings.TrimSpace(fallback) != "" {
			*createdOn = fallback
		} else {
			*createdOn = seedTimestamp()
		}
	}
	if touchModified {
		*modifiedOn = localTimestamp(time.Now())
		return
	}
	if strings.TrimSpace(*modifiedOn) == "" {
		*modifiedOn = *createdOn
	}
}

func trimAnyPrefix(path string, prefixes ...string) string {
	for _, prefix := range prefixes {
		if strings.HasPrefix(path, prefix) {
			return strings.TrimPrefix(path, prefix)
		}
	}
	return path
}

func npmHostReportHandler(w http.ResponseWriter, r *http.Request) {
	sites, err := readAllSites()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	streams, _ := loadNPMStreams()
	counts := map[string]int{"proxy": 0, "static": 0, "redirection": 0, "stream": len(streams), "dead": 0}
	for _, s := range sites {
		switch s.Kind {
		case "static":
			counts["static"]++
		case "redirection":
			counts["redirection"]++
		case "dead":
			counts["dead"]++
		default:
			counts["proxy"]++
		}
	}
	writeJSON(w, http.StatusOK, counts)
}

func npmEmptyListHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	logs, err := loadAuditLogs()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, logs)
}

func npmAuditLogItemHandler(w http.ResponseWriter, r *http.Request) {
	idText := strings.TrimPrefix(r.URL.Path, "/audit-log/")
	id, _ := strconv.Atoi(idText)
	logs, err := loadAuditLogs()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for _, item := range logs {
		if item.ID == id {
			writeJSON(w, http.StatusOK, item)
			return
		}
	}
	http.Error(w, "audit log not found", http.StatusNotFound)
}

func npmVersionCheckHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"current":          appVersion,
		"latest":           appVersion,
		"update_available": false,
	})
}

func npmAutheliaSettingsHandler(w http.ResponseWriter, r *http.Request) {
	r.URL.Path = "/caddy/settings/forward-auth/authelia"
	npmForwardAuthSettingsHandler(w, r)
}

func npmAuthentikSettingsHandler(w http.ResponseWriter, r *http.Request) {
	r.URL.Path = "/caddy/settings/forward-auth/authentik"
	npmForwardAuthSettingsHandler(w, r)
}

func npmForwardAuthSettingsHandler(w http.ResponseWriter, r *http.Request) {
	provider := trimAnyPrefix(r.URL.Path, "/caddy/settings/forward-auth/", "/nginx/settings/forward-auth/")
	switch r.Method {
	case http.MethodGet:
		switch provider {
		case "authelia":
			cfg, err := loadAutheliaConfig()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			writeJSON(w, http.StatusOK, cfg)
		case "authentik":
			cfg, err := loadAuthentikConfig()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			writeJSON(w, http.StatusOK, cfg)
		default:
			http.Error(w, "unknown forward_auth provider", http.StatusNotFound)
		}
	case http.MethodPut:
		var err error
		switch provider {
		case "authelia":
			var cfg AutheliaConfig
			if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
				http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
				return
			}
			err = saveAutheliaConfig(cfg)
		case "authentik":
			var cfg AuthentikConfig
			if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
				http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
				return
			}
			err = saveAuthentikConfig(cfg)
		default:
			http.Error(w, "unknown forward_auth provider", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := renderSitesAndReload(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		r.Method = http.MethodGet
		npmForwardAuthSettingsHandler(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func npmProxyHostsHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		sites, err := readSitesByKind("proxy")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		certByDomain := npmCertificatesByDomain()
		out := make([]npmProxyHost, 0, len(sites))
		for _, s := range sites {
			out = append(out, siteToNPMProxyHost(s, certByDomain))
		}
		sortByModifiedOnDesc(out, func(item npmProxyHost) (string, string) { return item.ModifiedOn, item.CreatedOn })
		writeJSON(w, http.StatusOK, out)
	case http.MethodPost:
		var p npmProxyHost
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		p.Enabled = true
		s, err := npmProxyHostToSite(p, "")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.Name = availableSiteName(s.Name)
		if err := saveSiteFromNPM(s); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		appendAuditLog("proxy-host", stableID(s.Name), "created", siteAuditMeta(s))
		writeJSON(w, http.StatusCreated, siteToNPMProxyHost(s, npmCertificatesByDomain()))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func npmProxyHostItemHandler(w http.ResponseWriter, r *http.Request) {
	path := trimAnyPrefix(r.URL.Path, "/caddy/proxy-hosts/", "/nginx/proxy-hosts/")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	id, err := strconv.Atoi(parts[0])
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	site, ok, err := siteByNPMID(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "proxy host not found", http.StatusNotFound)
		return
	}
	if len(parts) >= 2 && parts[1] == "logs" && r.Method == http.MethodGet {
		handleSiteAccessLogRequest(w, r, site, "proxy-host")
		return
	}
	if len(parts) == 2 && r.Method == http.MethodPost {
		switch parts[1] {
		case "enable", "disable":
			next := site
			next.Disabled = parts[1] == "disable"
			if err := saveSiteFromNPM(next); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			appendAuditLog("proxy-host", stableID(next.Name), parts[1]+"d", siteAuditMeta(next))
			writeJSON(w, http.StatusOK, true)
			return
		}
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, siteToNPMProxyHost(site, npmCertificatesByDomain()))
	case http.MethodPut:
		var p npmProxyHost
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		p.Enabled = !site.Disabled
		next, err := npmProxyHostToSite(p, site.Name)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		next.CreatedOn = site.CreatedOn
		if err := saveSiteFromNPM(next); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		appendAuditLog("proxy-host", stableID(next.Name), "updated", siteAuditMeta(next))
		writeJSON(w, http.StatusOK, siteToNPMProxyHost(next, npmCertificatesByDomain()))
	case http.MethodDelete:
		deleteSite(w, site.Name)
		appendAuditLog("proxy-host", stableID(site.Name), "deleted", siteAuditMeta(site))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func npmStaticHostsHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		sites, err := readSitesByKind("static")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		certByDomain := npmCertificatesByDomain()
		out := make([]npmStaticHost, 0, len(sites))
		for _, s := range sites {
			out = append(out, siteToNPMStaticHost(s, certByDomain))
		}
		sortByModifiedOnDesc(out, func(item npmStaticHost) (string, string) { return item.ModifiedOn, item.CreatedOn })
		writeJSON(w, http.StatusOK, out)
	case http.MethodPost:
		var item npmStaticHost
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		item.Enabled = true
		s, err := npmStaticHostToSite(item, "")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := saveSiteFromNPM(s); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		appendAuditLog("static-host", stableID(s.Name), "created", siteAuditMeta(s))
		writeJSON(w, http.StatusCreated, siteToNPMStaticHost(s, npmCertificatesByDomain()))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func npmStaticHostItemHandler(w http.ResponseWriter, r *http.Request) {
	handleSiteBackedItem(w, r, trimAnyPrefix(r.URL.Path, "/caddy/static-hosts/", "/nginx/static-hosts/"), "static", func(s Site) any {
		return siteToNPMStaticHost(s, npmCertificatesByDomain())
	}, func(r *http.Request, existing string) (Site, error) {
		var item npmStaticHost
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			return Site{}, err
		}
		return npmStaticHostToSite(item, existing)
	})
}

func npmRedirectionHostsHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		sites, err := readSitesByKind("redirection")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		certByDomain := npmCertificatesByDomain()
		out := make([]npmRedirectionHost, 0, len(sites))
		for _, s := range sites {
			out = append(out, siteToNPMRedirectionHost(s, certByDomain))
		}
		sortByModifiedOnDesc(out, func(item npmRedirectionHost) (string, string) { return item.ModifiedOn, item.CreatedOn })
		writeJSON(w, http.StatusOK, out)
	case http.MethodPost:
		var item npmRedirectionHost
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		item.Enabled = true
		s, err := npmRedirectionHostToSite(item, "")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := saveSiteFromNPM(s); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		appendAuditLog("redirection-host", stableID(s.Name), "created", siteAuditMeta(s))
		writeJSON(w, http.StatusCreated, siteToNPMRedirectionHost(s, npmCertificatesByDomain()))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func npmRedirectionHostItemHandler(w http.ResponseWriter, r *http.Request) {
	handleSiteBackedItem(w, r, trimAnyPrefix(r.URL.Path, "/caddy/redirection-hosts/", "/nginx/redirection-hosts/"), "redirection", func(s Site) any {
		return siteToNPMRedirectionHost(s, npmCertificatesByDomain())
	}, func(r *http.Request, existing string) (Site, error) {
		var item npmRedirectionHost
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			return Site{}, err
		}
		return npmRedirectionHostToSite(item, existing)
	})
}

func npmDeadHostsHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		sites, err := readSitesByKind("dead")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		certByDomain := npmCertificatesByDomain()
		out := make([]npmDeadHost, 0, len(sites))
		for _, s := range sites {
			out = append(out, siteToNPMDeadHost(s, certByDomain))
		}
		sortByModifiedOnDesc(out, func(item npmDeadHost) (string, string) { return item.ModifiedOn, item.CreatedOn })
		writeJSON(w, http.StatusOK, out)
	case http.MethodPost:
		var item npmDeadHost
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		item.Enabled = true
		s, err := npmDeadHostToSite(item, "")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := saveSiteFromNPM(s); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		appendAuditLog("dead-host", stableID(s.Name), "created", siteAuditMeta(s))
		writeJSON(w, http.StatusCreated, siteToNPMDeadHost(s, npmCertificatesByDomain()))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func npmDeadHostItemHandler(w http.ResponseWriter, r *http.Request) {
	handleSiteBackedItem(w, r, trimAnyPrefix(r.URL.Path, "/caddy/dead-hosts/", "/nginx/dead-hosts/"), "dead", func(s Site) any {
		return siteToNPMDeadHost(s, npmCertificatesByDomain())
	}, func(r *http.Request, existing string) (Site, error) {
		var item npmDeadHost
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			return Site{}, err
		}
		return npmDeadHostToSite(item, existing)
	})
}

func errorResponseTemplatesHandler(w http.ResponseWriter, r *http.Request) {
	items, err := loadErrorResponseTemplates()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	switch r.Method {
	case http.MethodGet:
		sortByModifiedOnDesc(items, func(item ErrorResponseTemplate) (string, string) { return item.ModifiedOn, item.CreatedOn })
		writeJSON(w, http.StatusOK, items)
	case http.MethodPost:
		var item ErrorResponseTemplate
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		item.ID = stableID(fmt.Sprintf("error-response-template:%s:%d", item.Name, time.Now().UnixNano()))
		item.Enabled = true
		stampErrorResponseTemplate(&item, "", true)
		if err := validateErrorResponseTemplate(item); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		items = append(items, item)
		if err := saveJSONFile(errorResponseTemplatePath, items); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := renderSitesAndReload(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		appendAuditLog("error-response-template", item.ID, "created", auditMetaForJSONItem(item))
		writeJSON(w, http.StatusCreated, item)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func errorResponseTemplateItemHandler(w http.ResponseWriter, r *http.Request) {
	prefix := trimAnyPrefix(r.URL.Path, "/caddy/error-response-templates/", "/nginx/error-response-templates/")
	if r.Method == http.MethodDelete {
		id, action, ok := parseNPMItemPath(w, r, prefix)
		if !ok {
			return
		}
		if action != "" {
			http.NotFound(w, r)
			return
		}
		count, err := errorResponseTemplateReferenceCount(id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if count > 0 {
			http.Error(w, fmt.Sprintf("错误响应模板仍被 %d 个站点引用，不能删除", count), http.StatusBadRequest)
			return
		}
	}
	handleJSONBackedItem[ErrorResponseTemplate](w, r, prefix, errorResponseTemplatePath, loadErrorResponseTemplates, func(item *ErrorResponseTemplate) {
		stampErrorResponseTemplate(item, "", true)
	}, renderSitesAndReload, validateErrorResponseTemplate)
}

func headerPolicyTemplatesHandler(w http.ResponseWriter, r *http.Request) {
	items, err := loadHeaderPolicyTemplates()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	switch r.Method {
	case http.MethodGet:
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].Builtin != items[j].Builtin {
				return items[i].Builtin
			}
			if items[i].Category != items[j].Category {
				return items[i].Category < items[j].Category
			}
			return items[i].Name < items[j].Name
		})
		writeJSON(w, http.StatusOK, items)
	case http.MethodPost:
		var item HeaderPolicyTemplate
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		item.ID = stableID(fmt.Sprintf("header-policy-template:%s:%d", item.Name, time.Now().UnixNano()))
		item.Enabled = true
		item.Builtin = false
		stampHeaderPolicyTemplate(&item, "", true)
		if err := validateHeaderPolicyTemplate(item); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		userItems, err := loadUserHeaderPolicyTemplates()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		userItems = append(userItems, item)
		if err := saveUserHeaderPolicyTemplates(userItems); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := renderSitesAndReload(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		appendAuditLog("header-policy-template", item.ID, "created", auditMetaForJSONItem(item))
		writeJSON(w, http.StatusCreated, item)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func headerPolicyTemplateItemHandler(w http.ResponseWriter, r *http.Request) {
	prefix := trimAnyPrefix(r.URL.Path, "/caddy/header-policy-templates/", "/nginx/header-policy-templates/")
	id, action, ok := parseNPMItemPath(w, r, prefix)
	if !ok {
		return
	}
	if id < 0 {
		if r.Method == http.MethodGet && action == "" {
			if item, ok, err := headerPolicyTemplateByID(id); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			} else if ok {
				writeJSON(w, http.StatusOK, item)
			} else {
				http.Error(w, "item not found", http.StatusNotFound)
			}
			return
		}
		http.Error(w, "内置策略模板不能修改", http.StatusBadRequest)
		return
	}
	userItems, err := loadUserHeaderPolicyTemplates()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	idx := -1
	for i := range userItems {
		if userItems[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		http.Error(w, "item not found", http.StatusNotFound)
		return
	}
	if action != "" && r.Method == http.MethodPost {
		if action != "enable" && action != "disable" {
			http.NotFound(w, r)
			return
		}
		userItems[idx].Enabled = action == "enable"
		if userItems[idx].Enabled {
			if err := validateHeaderPolicyTemplate(userItems[idx]); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		if err := saveUserHeaderPolicyTemplates(userItems); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := renderSitesAndReload(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		appendAuditLog("header-policy-template", id, action+"d", auditMetaForJSONItem(userItems[idx]))
		writeJSON(w, http.StatusOK, true)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, userItems[idx])
	case http.MethodPut:
		next := userItems[idx]
		if err := json.NewDecoder(r.Body).Decode(&next); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		next.ID = id
		next.Builtin = false
		stampHeaderPolicyTemplate(&next, "", true)
		if err := validateHeaderPolicyTemplate(next); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		userItems[idx] = next
		if err := saveUserHeaderPolicyTemplates(userItems); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := renderSitesAndReload(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		appendAuditLog("header-policy-template", id, "updated", auditMetaForJSONItem(next))
		writeJSON(w, http.StatusOK, next)
	case http.MethodDelete:
		count, err := headerPolicyTemplateReferenceCount(id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if count > 0 {
			http.Error(w, fmt.Sprintf("策略模板仍被 %d 个站点引用，不能删除", count), http.StatusBadRequest)
			return
		}
		deleted := userItems[idx]
		userItems = append(userItems[:idx], userItems[idx+1:]...)
		if err := saveUserHeaderPolicyTemplates(userItems); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := renderSitesAndReload(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		appendAuditLog("header-policy-template", id, "deleted", auditMetaForJSONItem(deleted))
		writeJSON(w, http.StatusOK, true)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func npmStreamsHandler(w http.ResponseWriter, r *http.Request) {
	items, err := loadNPMStreams()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	switch r.Method {
	case http.MethodGet:
		sortByModifiedOnDesc(items, func(item npmStream) (string, string) { return item.ModifiedOn, item.CreatedOn })
		writeJSON(w, http.StatusOK, items)
	case http.MethodPost:
		var item npmStream
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		item.ID = stableID(fmt.Sprintf("stream:%d:%s:%d", item.IncomingPort, item.ForwardingHost, time.Now().UnixNano()))
		item.Enabled = true
		stampNPMStream(&item, "", true)
		items = append(items, item)
		if err := saveJSONFile(streamPath, items); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := syncStreamsAndReload(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		appendAuditLog("stream", item.ID, "created", auditMetaForJSONItem(item))
		writeJSON(w, http.StatusCreated, item)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func npmDynamicDNSHandler(w http.ResponseWriter, r *http.Request) {
	items, err := loadNPMDynamicDNS()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	switch r.Method {
	case http.MethodGet:
		sortByModifiedOnDesc(items, func(item npmDynamicDNS) (string, string) { return item.ModifiedOn, item.CreatedOn })
		writeJSON(w, http.StatusOK, items)
	case http.MethodPost:
		var item npmDynamicDNS
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		item.ID = stableID(fmt.Sprintf("dynamic-dns:%s:%d", item.Name, time.Now().UnixNano()))
		stampNPMDynamicDNS(&item, "", true)
		if err := validateDynamicDNSForSave(item); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		items = append(items, item)
		if err := saveJSONFile(dynamicDNSPath, items); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := syncDynamicDNSAndReload(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if creds, err := loadCredentials(); err == nil {
			item.DNSProvider = effectiveDynamicDNSProvider(item, creds)
		}
		appendAuditLog("dynamic-dns", item.ID, "created", auditMetaForJSONItem(item))
		writeJSON(w, http.StatusCreated, item)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func npmDynamicDNSItemHandler(w http.ResponseWriter, r *http.Request) {
	prefix := trimAnyPrefix(r.URL.Path, "/caddy/dynamic-dns/", "/nginx/dynamic-dns/")
	if strings.HasSuffix(strings.Trim(prefix, "/"), "/check") || strings.Contains(strings.Trim(prefix, "/"), "/check/") {
		id, action, ok := parseNPMItemPath(w, r, prefix)
		if !ok {
			return
		}
		if action != "check" {
			http.NotFound(w, r)
			return
		}
		checkDynamicDNSItem(w, r, id)
		return
	}
	handleJSONBackedItem[npmDynamicDNS](w, r, prefix, dynamicDNSPath, loadNPMDynamicDNS, func(item *npmDynamicDNS) {
		stampNPMDynamicDNS(item, "", true)
	}, syncDynamicDNSAndReload, validateDynamicDNSForSave)
}

func checkDynamicDNSItem(w http.ResponseWriter, r *http.Request, id int) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	items, err := loadNPMDynamicDNS()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	creds, err := loadCredentials()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for i := range items {
		if items[i].ID != id {
			continue
		}
		if err := validateDynamicDNS(items[i]); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if items[i].Meta == nil {
			items[i].Meta = map[string]any{}
		}
		errText, meta := checkDynamicDNSItemStatus(items[i], creds, map[string][]string{})
		now := time.Now().Format(time.RFC3339)
		for key, value := range meta {
			items[i].Meta[key] = value
		}
		items[i].Meta["last_checked"] = now
		if errText == "" {
			dynamicDNSClearStatusError(&items[i])
		} else {
			items[i].Meta["last_error"] = errText
			items[i].Meta["last_error_at"] = now
		}
		items[i].DNSProvider = effectiveDynamicDNSProvider(items[i], creds)
		if err := saveJSONFile(dynamicDNSPath, items); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		appendAuditLog("dynamic-dns", id, "checked", auditMetaForJSONItem(items[i]))
		if errText != "" {
			http.Error(w, errText, http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, items[i])
		return
	}
	http.Error(w, "item not found", http.StatusNotFound)
}

func npmDomainMonitorsHandler(w http.ResponseWriter, r *http.Request) {
	items, err := loadNPMDomainMonitors()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	switch r.Method {
	case http.MethodGet:
		sortByModifiedOnDesc(items, func(item npmDomainMonitor) (string, string) { return item.ModifiedOn, item.CreatedOn })
		writeJSON(w, http.StatusOK, items)
	case http.MethodPost:
		var item npmDomainMonitor
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		item.ID = stableID(fmt.Sprintf("domain-monitor:%s:%d", item.Name, time.Now().UnixNano()))
		item.Enabled = true
		stampNPMDomainMonitor(&item, "", true)
		if err := validateDomainMonitor(item); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		items = append(items, item)
		if err := saveJSONFile(domainMonitorPath, items); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		appendAuditLog("domain-monitor", item.ID, "created", auditMetaForJSONItem(item))
		writeJSON(w, http.StatusCreated, item)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func npmDomainMonitorItemHandler(w http.ResponseWriter, r *http.Request) {
	prefix := trimAnyPrefix(r.URL.Path, "/caddy/domain-monitor/", "/nginx/domain-monitor/")
	if strings.HasSuffix(strings.Trim(prefix, "/"), "/check") || strings.Contains(strings.Trim(prefix, "/"), "/check/") {
		id, action, ok := parseNPMItemPath(w, r, prefix)
		if !ok {
			return
		}
		if action != "check" {
			http.NotFound(w, r)
			return
		}
		checkDomainMonitorItem(w, r, id)
		return
	}
	if strings.HasSuffix(strings.Trim(prefix, "/"), "/renew") || strings.Contains(strings.Trim(prefix, "/"), "/renew/") {
		id, action, ok := parseNPMItemPath(w, r, prefix)
		if !ok {
			return
		}
		if action != "renew" {
			http.NotFound(w, r)
			return
		}
		renewDomainMonitorItem(w, r, id)
		return
	}
	handleJSONBackedItem[npmDomainMonitor](w, r, prefix, domainMonitorPath, loadNPMDomainMonitors, func(item *npmDomainMonitor) {
		stampNPMDomainMonitor(item, "", true)
	}, nil, validateDomainMonitor)
}

func checkDomainMonitorItem(w http.ResponseWriter, r *http.Request, id int) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	items, err := loadNPMDomainMonitors()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for i := range items {
		if items[i].ID != id {
			continue
		}
		if err := validateDomainMonitor(items[i]); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		runDomainMonitorCheck(&items[i])
		if err := saveJSONFile(domainMonitorPath, items); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		appendAuditLog("domain-monitor", id, "checked", auditMetaForJSONItem(items[i]))
		writeJSON(w, http.StatusOK, items[i])
		return
	}
	http.Error(w, "item not found", http.StatusNotFound)
}

func npmWakeDevicesHandler(w http.ResponseWriter, r *http.Request) {
	items, err := loadNPMWakeDevices()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	switch r.Method {
	case http.MethodGet:
		sortByModifiedOnDesc(items, func(item npmWakeDevice) (string, string) { return item.ModifiedOn, item.CreatedOn })
		writeJSON(w, http.StatusOK, items)
	case http.MethodPost:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
			return
		}
		var item npmWakeDevice
		if err := json.Unmarshal(body, &item); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		var raw map[string]json.RawMessage
		if json.Unmarshal(body, &raw) == nil {
			if _, ok := raw["enabled"]; !ok {
				item.Enabled = true
			}
		}
		item.ID = stableID(fmt.Sprintf("wake-device:%s:%s:%d", item.Name, item.MACAddress, time.Now().UnixNano()))
		stampNPMWakeDevice(&item, "", true)
		if err := validateWakeDevice(item); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		items = append(items, item)
		if err := saveJSONFile(wakeDevicePath, items); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		appendAuditLog("wake-device", item.ID, "created", auditMetaForJSONItem(item))
		writeJSON(w, http.StatusCreated, item)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func npmWakeDeviceItemHandler(w http.ResponseWriter, r *http.Request) {
	prefix := trimAnyPrefix(r.URL.Path, "/caddy/wake-devices/", "/nginx/wake-devices/")
	if strings.Contains(strings.Trim(prefix, "/"), "/wake") {
		id, action, ok := parseNPMItemPath(w, r, prefix)
		if !ok {
			return
		}
		if action != "wake" {
			http.NotFound(w, r)
			return
		}
		wakeDeviceItem(w, r, id)
		return
	}
	handleJSONBackedItem[npmWakeDevice](w, r, prefix, wakeDevicePath, loadNPMWakeDevices, func(item *npmWakeDevice) {
		stampNPMWakeDevice(item, "", true)
	}, nil, validateWakeDevice)
}

func wakeDeviceItem(w http.ResponseWriter, r *http.Request, id int) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	items, err := loadNPMWakeDevices()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for i := range items {
		if items[i].ID != id {
			continue
		}
		var err error
		if !items[i].Enabled {
			err = errors.New("网络唤醒设备已禁用")
		} else if validateErr := validateWakeDevice(items[i]); validateErr != nil {
			err = validateErr
		} else {
			err = sendWakePacket(items[i])
		}
		if items[i].Meta == nil {
			items[i].Meta = map[string]any{}
		}
		now := localTimestamp(time.Now())
		if err != nil {
			items[i].Meta["last_error"] = err.Error()
			items[i].Meta["last_error_at"] = now
			stampNPMWakeDevice(&items[i], "", true)
			if saveErr := saveJSONFile(wakeDevicePath, items); saveErr != nil {
				http.Error(w, saveErr.Error(), http.StatusInternalServerError)
				return
			}
			appendAuditLog("wake-device", id, "wake-failed", auditMetaForJSONItem(items[i]))
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		items[i].Meta["last_woken_at"] = now
		delete(items[i].Meta, "last_error")
		delete(items[i].Meta, "last_error_at")
		stampNPMWakeDevice(&items[i], "", true)
		if err := saveJSONFile(wakeDevicePath, items); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		appendAuditLog("wake-device", id, "woken", auditMetaForJSONItem(items[i]))
		writeJSON(w, http.StatusOK, items[i])
		return
	}
	http.Error(w, "item not found", http.StatusNotFound)
}

func npmStreamItemHandler(w http.ResponseWriter, r *http.Request) {
	handleJSONBackedItem[npmStream](w, r, trimAnyPrefix(r.URL.Path, "/caddy/streams/", "/nginx/streams/"), streamPath, loadNPMStreams, func(item *npmStream) {
		stampNPMStream(item, "", true)
	}, syncStreamsAndReload)
}

func npmAccessListsHandler(w http.ResponseWriter, r *http.Request) {
	items, err := loadNPMAccessLists()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	switch r.Method {
	case http.MethodGet:
		sortByModifiedOnDesc(items, func(item npmAccessList) (string, string) { return item.ModifiedOn, item.CreatedOn })
		writeJSON(w, http.StatusOK, items)
	case http.MethodPost:
		var item npmAccessList
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		item.ID = stableID(fmt.Sprintf("access:%s:%d", item.Name, time.Now().UnixNano()))
		stampNPMAccessList(&item, "", true)
		items = append(items, item)
		if err := saveJSONFile(accessListPath, items); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := renderSitesAndReload(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		appendAuditLog("access-list", item.ID, "created", auditMetaForJSONItem(item))
		writeJSON(w, http.StatusCreated, item)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func npmAccessListItemHandler(w http.ResponseWriter, r *http.Request) {
	handleJSONBackedItem[npmAccessList](w, r, trimAnyPrefix(r.URL.Path, "/caddy/access-lists/", "/nginx/access-lists/"), accessListPath, loadNPMAccessLists, func(item *npmAccessList) {
		stampNPMAccessList(item, "", true)
	}, renderSitesAndReload)
}

func npmCertificatesHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		certs := npmCertificates()
		sortByModifiedOnDesc(certs, func(item npmCertificate) (string, string) { return item.ModifiedOn, item.CreatedOn })
		writeJSON(w, http.StatusOK, certs)
	case http.MethodPost:
		var item npmCertificate
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		cert, err := createCertificateFromNPM(item)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusCreated, cert)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func createCertificateFromNPM(item npmCertificate) (npmCertificate, error) {
	item.DomainNames = certDomainNames(item.DomainNames)
	if item.Provider == "other" {
		if item.NiceName == "" {
			item.NiceName = "自定义证书"
		}
		now := localTimestamp(time.Now())
		rec := customCertRecord{
			ID:          stableID(fmt.Sprintf("custom:%s:%d", item.NiceName, time.Now().UnixNano())),
			CreatedOn:   now,
			ModifiedOn:  now,
			Name:        item.NiceName,
			DomainNames: item.DomainNames,
			Meta:        map[string]any{},
		}
		records, _ := loadCustomCertRecords()
		records = append(records, rec)
		if err := saveJSONFile(customCertMeta, records); err != nil {
			return npmCertificate{}, err
		}
		return customCertToNPM(rec), nil
	}
	if item.Meta != nil {
		if dnsChallenge, _ := item.Meta["dns_challenge"].(bool); dnsChallenge {
			return createACMECertificateFromNPM(item)
		}
		if dnsChallenge, _ := item.Meta["dnsChallenge"].(bool); dnsChallenge {
			return createACMECertificateFromNPM(item)
		}
	}
	return createHTTPACMECertificateFromNPM(item)
}

func createHTTPACMECertificateFromNPM(item npmCertificate) (npmCertificate, error) {
	if len(item.DomainNames) == 0 {
		return npmCertificate{}, errors.New("域名不能为空")
	}
	issuer, err := issuerFromNPM(item.Provider, item.Meta)
	if err != nil {
		return npmCertificate{}, err
	}
	rememberIssuerConfig(issuer)
	for _, domain := range item.DomainNames {
		domain = strings.TrimSpace(domain)
		if domain == "" {
			continue
		}
		baseName := managedCertPrefix + strings.TrimPrefix(domain, "*.")
		if strings.HasPrefix(domain, "*.") {
			return npmCertificate{}, errors.New("HTTP-01 不支持通配符证书，请使用 DNS-01")
		}
		if site, ok, err := findTLSManagedSite(domain); err != nil {
			return npmCertificate{}, err
		} else if ok {
			site.Issuer = issuer
			if site.ChallengePref == "" {
				site.ChallengePref = "http"
			}
			applyCertificateRequestToSite(&site, domain, issuer, "http", "")
			site.NoTLS = false
			site.LastError = ""
			site.LastErrorAt = time.Time{}
			creds, _ := loadCredentials()
			if err := saveRenderedSite(site, creds); err != nil {
				return npmCertificate{}, err
			}
			removeManagedCertPlaceholder(domain)
			continue
		}
		confPath := filepath.Join(sitesDir, baseName+confSuffix)
		metaPath := filepath.Join(sitesDir, baseName+metaSuffix)
		var b strings.Builder
		fmt.Fprintf(&b, "%s {\n    respond 404\n", domain)
		if issuerNeedsTLSBlock(issuer) {
			b.WriteString(renderTLSBlock(Credential{}, issuer, "    "))
		}
		b.WriteString("}\n")
		meta := placeholderMeta{Domain: domain, Issuer: issuer}
		stampPlaceholderForSave(&meta, metaPath)
		metaBytes, _ := json.MarshalIndent(meta, "", "  ")
		if err := os.WriteFile(confPath, []byte(b.String()), 0644); err != nil {
			return npmCertificate{}, err
		}
		if err := os.WriteFile(metaPath, metaBytes, 0644); err != nil {
			return npmCertificate{}, err
		}
	}
	if err := cleanupManagedCertConflicts(); err != nil {
		return npmCertificate{}, err
	}
	if err := validateAndReloadCaddy(); err != nil {
		return npmCertificate{}, fmt.Errorf("reload failed: %w", err)
	}
	return certOverviewToNPM(CertOverview{
		Domain:       item.DomainNames[0],
		Status:       "pending",
		Provider:     issuer.Provider,
		SignMethod:   "HTTP-01",
		IssuerConfig: issuer,
	}), nil
}

// npmProvidersHandler 返回全部 provider 的 schema（DNS 与域名商），供前端按表渲染表单。
func npmProvidersHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, providerSpecViews())
}

func npmDNSProvidersHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// 未保存的内置提供商：顺序与字段模板全部来自 providers.go 注册表。
	out := []map[string]any{}
	for _, spec := range dnsProviderSpecs() {
		out = append(out, map[string]any{
			"id":          spec.ID,
			"name":        spec.Name,
			"credentials": credentialTemplate(spec),
			"fields":      providerFieldViews(spec.ID),
			"saved":       false,
		})
	}
	if creds, err := loadCredentials(); err == nil {
		seen := map[string]int{}
		counts := map[string]int{}
		names := map[string][]string{}
		for _, c := range creds {
			if !isDNSCredentialProvider(c.Provider) {
				continue
			}
			key := credentialReuseKey(c)
			if key == "" {
				continue
			}
			if idx, ok := seen[key]; ok {
				counts[key]++
				names[key] = append(names[key], c.Name)
				out[idx]["name"] = savedCredentialLabel(fmt.Sprint(out[idx]["provider_name"]), counts[key], names[key], fmt.Sprint(out[idx]["credential_id"]))
				continue
			}
			providerName := dnsProviderDisplayName(c.Provider)
			seen[key] = len(out)
			counts[key] = 1
			names[key] = []string{c.Name}
			out = append(out, map[string]any{
				"id":            "saved:" + c.ID,
				"name":          savedCredentialLabel(providerName, 1, names[key], c.ID),
				"provider_name": providerName,
				"provider":      c.Provider,
				"credentials":   "",
				"credential_id": c.ID,
				"saved":         true,
			})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func savedCredentialLabel(providerName string, count int, names []string, id string) string {
	if len(id) > 6 {
		id = id[len(id)-6:]
	}
	shown := names
	if len(shown) > 2 {
		shown = shown[:2]
	}
	suffix := strings.Join(shown, "、")
	if count > len(shown) {
		suffix = fmt.Sprintf("%s 等 %d 条", suffix, count)
	}
	return fmt.Sprintf("复用：%s #%s（%s）", providerName, id, suffix)
}

// credentialReuseKey 用于「复用凭据」分组，字段定义见 providers.go。
func credentialReuseKey(c Credential) string {
	return credentialReuseKeyBySpec(c)
}

func npmCertificateAuthoritiesHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	saved, err := loadIssuerCredentials()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	order := []string{"auto", "letsencrypt", "letsencrypt-staging", "zerossl", "google", "custom", "internal"}
	out := make([]map[string]any, 0, len(order))
	for _, id := range order {
		spec, ok := certificateAuthorities[id]
		if !ok {
			continue
		}
		cfg := IssuerConfig{Provider: id}
		_, hasSaved := saved[id]
		if savedCfg, ok := saved[id]; ok {
			cfg = savedCfg
			cfg.Provider = id
		}
		item := publicIssuerMeta(cfg)
		item["id"] = spec.ID
		item["name"] = spec.Name
		if strings.TrimSpace(fmt.Sprint(item["ca_directory"])) == "" || item["ca_directory"] == nil {
			item["ca_directory"] = spec.CADirectory
		}
		item["needs_url"] = spec.NeedsURL
		item["supports_eab"] = spec.SupportsEAB
		item["internal"] = spec.Internal
		item["saved"] = hasSaved
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, out)
}

func npmTestHTTPCertificateHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Domains []string `json:"domains"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	out := map[string]string{}
	for _, d := range req.Domains {
		d = certDomainName(d)
		if d == "" {
			continue
		}
		ips, err := net.LookupHost(d)
		if err != nil || len(ips) == 0 {
			out[d] = "no-host"
			continue
		}
		out[d] = "ok"
	}
	writeJSON(w, http.StatusOK, out)
}

func npmValidateCertificateHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
		return
	}
	_, certHeader, err := r.FormFile("certificate")
	if err != nil || certHeader == nil {
		http.Error(w, "certificate required", http.StatusBadRequest)
		return
	}
	_, keyHeader, err := r.FormFile("certificate_key")
	if err != nil || keyHeader == nil {
		http.Error(w, "certificate key required", http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"certificate":     map[string]any{},
		"certificate_key": true,
	})
}

func createACMECertificateFromNPM(item npmCertificate) (npmCertificate, error) {
	if len(item.DomainNames) == 0 {
		return npmCertificate{}, errors.New("域名不能为空")
	}
	if item.Meta == nil {
		item.Meta = map[string]any{}
	}
	provider, _ := item.Meta["dns_provider"].(string)
	if provider == "" {
		provider, _ = item.Meta["dnsProvider"].(string)
	}
	rawCreds, _ := item.Meta["dns_provider_credentials"].(string)
	if rawCreds == "" {
		rawCreds, _ = item.Meta["dnsProviderCredentials"].(string)
	}
	creds, err := loadCredentials()
	if err != nil {
		return npmCertificate{}, err
	}
	issuer, err := issuerFromNPM(item.Provider, item.Meta)
	if err != nil {
		return npmCertificate{}, err
	}
	rememberIssuerConfig(issuer)
	var cred Credential
	credID := ""
	if v, ok := item.Meta["credential_id"].(string); ok {
		credID = strings.TrimSpace(v)
	}
	if credID == "" {
		if v, ok := item.Meta["credentialId"].(string); ok {
			credID = strings.TrimSpace(v)
		}
	}
	if strings.TrimSpace(rawCreds) == "" && len(extractMetaCredentialSecrets(item.Meta)) == 0 && credID != "" {
		var ok bool
		cred, ok = findCredential(credID, creds)
		if !ok {
			return npmCertificate{}, errors.New("原 DNS 凭据不存在，请重新选择 DNS 提供商并填写凭据")
		}
	} else {
		var err error
		cred, err = credentialFromDNSProviderMeta(provider, rawCreds, item.Meta)
		if err != nil {
			return npmCertificate{}, err
		}
		cred.ID = newCredID()
		cred.Name = "ACME " + strings.Join(item.DomainNames, ", ")
		cred.Issuer = issuer
		creds = append(creds, cred)
		if err := saveCredentials(creds); err != nil {
			return npmCertificate{}, err
		}
	}
	for _, domain := range item.DomainNames {
		domain = strings.TrimSpace(domain)
		if domain == "" {
			continue
		}
		baseName := managedCertPrefix + strings.TrimPrefix(domain, "*.")
		if site, ok, err := findTLSManagedSite(domain); err != nil {
			return npmCertificate{}, err
		} else if ok {
			site.Issuer = issuer
			site.ChallengePref = "dns"
			site.CredentialID = cred.ID
			applyCertificateRequestToSite(&site, domain, issuer, "dns", cred.ID)
			site.NoTLS = false
			site.LastError = ""
			site.LastErrorAt = time.Time{}
			if strings.HasPrefix(domain, "*.") {
				site.Wildcard = true
			}
			if err := saveRenderedSite(site, creds); err != nil {
				return npmCertificate{}, err
			}
			removeManagedCertPlaceholder(domain)
			continue
		}
		confPath := filepath.Join(sitesDir, baseName+confSuffix)
		metaPath := filepath.Join(sitesDir, baseName+metaSuffix)
		meta := placeholderMeta{Domain: domain, CredentialID: cred.ID, Issuer: issuer}
		stampPlaceholderForSave(&meta, metaPath)
		metaBytes, _ := json.MarshalIndent(meta, "", "  ")
		if err := os.WriteFile(confPath, []byte(renderPlaceholder(domain, cred, issuer)), 0644); err != nil {
			return npmCertificate{}, err
		}
		if err := os.WriteFile(metaPath, metaBytes, 0644); err != nil {
			return npmCertificate{}, err
		}
	}
	if err := cleanupManagedCertConflicts(); err != nil {
		return npmCertificate{}, err
	}
	if err := validateAndReloadCaddy(); err != nil {
		return npmCertificate{}, fmt.Errorf("reload failed: %w", err)
	}
	return certOverviewToNPM(CertOverview{
		Domain:         item.DomainNames[0],
		IsWildcard:     strings.HasPrefix(item.DomainNames[0], "*."),
		Status:         "pending",
		Provider:       issuer.Provider,
		SignMethod:     "DNS-01",
		CredentialID:   cred.ID,
		CredentialName: cred.Name,
		IssuerConfig:   issuer,
	}), nil
}

func parseCredentialLines(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		value := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
		out[key] = value
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func npmCertificateItemHandler(w http.ResponseWriter, r *http.Request) {
	path := trimAnyPrefix(r.URL.Path, "/caddy/certificates/", "/nginx/certificates/")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	id, err := strconv.Atoi(parts[0])
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	cert, ok := npmCertificateByID(id)
	if !ok {
		http.Error(w, "certificate not found", http.StatusNotFound)
		return
	}
	if len(parts) == 2 && r.Method == http.MethodPost && parts[1] == "upload" {
		updated, err := uploadCustomCertificate(id, r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, updated)
		return
	}
	if len(parts) == 2 && r.Method == http.MethodGet && parts[1] == "download" {
		downloadCertificateFiles(w, cert)
		return
	}
	if len(parts) == 2 && r.Method == http.MethodPost && parts[1] == "renew" {
		removed := 0
		hasActiveIssue := false
		for _, d := range cert.DomainNames {
			if certIssueLockExists(d) {
				hasActiveIssue = true
			}
			n, err := clearCertFiles(d)
			if err != nil {
				http.Error(w, "clear certificate files failed: "+err.Error(), http.StatusBadRequest)
				return
			}
			removed += n
			if err := clearCertError(d); err != nil {
				http.Error(w, "clear certificate error failed: "+err.Error(), http.StatusBadRequest)
				return
			}
		}
		// If Caddy is already issuing this certificate, reloading cancels the in-flight
		// ACME job and turns a retry into "context canceled". Clear the visible error
		// and let the existing automation continue.
		if removed > 0 || !hasActiveIssue {
			if err := validateAndReloadCaddy(); err != nil {
				http.Error(w, "reload failed: "+err.Error(), http.StatusBadRequest)
				return
			}
		}
		if updated, ok := npmCertificateByID(id); ok {
			writeJSON(w, http.StatusOK, updated)
		} else {
			writeJSON(w, http.StatusOK, cert)
		}
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, cert)
	case http.MethodDelete:
		for _, d := range cert.DomainNames {
			if linked, err := domainLinkedBy(d); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			} else if len(linked) > 0 {
				http.Error(w, fmt.Sprintf("仍被反代引用：%s", strings.Join(linked, ", ")), http.StatusBadRequest)
				return
			}
		}
		for _, d := range cert.DomainNames {
			_, _ = clearCertFiles(d)
			deleteManagedCertPlaceholder(d)
		}
		writeJSON(w, http.StatusOK, true)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func uploadCustomCertificate(id int, r *http.Request) (npmCertificate, error) {
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		return npmCertificate{}, err
	}
	records, err := loadCustomCertRecords()
	if err != nil {
		return npmCertificate{}, err
	}
	idx := -1
	for i := range records {
		if records[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return npmCertificate{}, errors.New("custom certificate not found")
	}
	dir := filepath.Join(customCertsDir, strconv.Itoa(id))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return npmCertificate{}, err
	}
	certPath := filepath.Join(dir, "certificate.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := saveUploadedFile(r, "certificate", certPath); err != nil {
		return npmCertificate{}, err
	}
	if err := saveUploadedFile(r, "certificate_key", keyPath); err != nil {
		return npmCertificate{}, err
	}
	if _, header, err := r.FormFile("intermediate_certificate"); err == nil && header != nil {
		_ = saveUploadedFile(r, "intermediate_certificate", filepath.Join(dir, "intermediate.pem"))
	}
	if names, err := certificateDomainNamesFromFile(certPath); err == nil && len(names) > 0 {
		records[idx].DomainNames = names
	}
	records[idx].CertFile = certPath
	records[idx].KeyFile = keyPath
	if err := saveJSONFile(customCertMeta, records); err != nil {
		return npmCertificate{}, err
	}
	return customCertToNPM(records[idx]), nil
}

func certificateDomainNamesFromFile(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := []string{}
	seen := map[string]bool{}
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		for _, name := range append(cert.DNSNames, cert.Subject.CommonName) {
			name = certDomainName(name)
			if name == "" {
				continue
			}
			key := strings.ToLower(name)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, name)
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	return out, nil
}

func saveUploadedFile(r *http.Request, field string, target string) error {
	file, _, err := r.FormFile(field)
	if err != nil {
		return err
	}
	defer file.Close()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, file)
	return err
}

func downloadCertificateFiles(w http.ResponseWriter, cert npmCertificate) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="certificate-%d.pem"`, cert.ID))
	for _, rec := range mustLoadCustomCertRecords() {
		if rec.ID == cert.ID {
			if rec.CertFile != "" {
				data, _ := os.ReadFile(rec.CertFile)
				_, _ = w.Write(data)
			}
			if rec.KeyFile != "" {
				data, _ := os.ReadFile(rec.KeyFile)
				_, _ = w.Write([]byte("\n"))
				_, _ = w.Write(data)
			}
			return
		}
	}
	_, _ = w.Write([]byte("# Managed by Caddy UI\n"))
	for _, d := range cert.DomainNames {
		_, _ = w.Write([]byte("# " + d + "\n"))
	}
}

func readAllSites() ([]Site, error) {
	entries, err := os.ReadDir(sitesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []Site{}, nil
		}
		return nil, err
	}
	sites := []Site{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), metaSuffix) {
			continue
		}
		baseName := strings.TrimSuffix(e.Name(), metaSuffix)
		if strings.HasPrefix(baseName, managedCertPrefix) {
			continue
		}
		metaPath := filepath.Join(sitesDir, e.Name())
		data, err := os.ReadFile(metaPath)
		if err != nil {
			continue
		}
		var s Site
		if json.Unmarshal(data, &s) != nil {
			continue
		}
		if s.Name == "" {
			s.Name = baseName
		}
		s.CreatedOn, s.ModifiedOn = normalizePersistentTimestamps(s.CreatedOn, s.ModifiedOn, metaPath)
		if s.ChallengePref == "" {
			s.ChallengePref = "http"
		}
		sites = append(sites, s)
	}
	sort.Slice(sites, func(i, j int) bool { return sites[i].Name < sites[j].Name })
	return sites, nil
}

func siteByNPMID(id int) (Site, bool, error) {
	sites, err := readAllSites()
	if err != nil {
		return Site{}, false, err
	}
	for _, s := range sites {
		if stableID(s.Name) == id {
			return s, true, nil
		}
	}
	return Site{}, false, nil
}

func readSitesByKind(kind string) ([]Site, error) {
	sites, err := readAllSites()
	if err != nil {
		return nil, err
	}
	out := []Site{}
	for _, s := range sites {
		if kind == "proxy" && s.Kind == "" {
			out = append(out, s)
			continue
		}
		if s.Kind == kind {
			out = append(out, s)
		}
	}
	return out, nil
}

func siteByNPMIDAndKind(id int, kind string) (Site, bool, error) {
	sites, err := readSitesByKind(kind)
	if err != nil {
		return Site{}, false, err
	}
	for _, s := range sites {
		if stableID(s.Name) == id {
			return s, true, nil
		}
	}
	return Site{}, false, nil
}

func handleSiteBackedItem(w http.ResponseWriter, r *http.Request, prefix string, kind string, toNPM func(Site) any, fromNPM func(*http.Request, string) (Site, error)) {
	path := prefix
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	id, err := strconv.Atoi(parts[0])
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	site, ok, err := siteByNPMIDAndKind(id, kind)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "host not found", http.StatusNotFound)
		return
	}
	if len(parts) >= 2 && parts[1] == "logs" && r.Method == http.MethodGet {
		handleSiteAccessLogRequest(w, r, site, kind+"-host")
		return
	}
	if len(parts) == 2 && r.Method == http.MethodPost {
		switch parts[1] {
		case "enable", "disable":
			next := site
			next.Disabled = parts[1] == "disable"
			if err := saveSiteFromNPM(next); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			appendAuditLog(kind+"-host", stableID(next.Name), parts[1]+"d", siteAuditMeta(next))
			writeJSON(w, http.StatusOK, true)
			return
		}
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, toNPM(site))
	case http.MethodPut:
		next, err := fromNPM(r, site.Name)
		if err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		next.CreatedOn = site.CreatedOn
		next.Disabled = site.Disabled
		if err := saveSiteFromNPM(next); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		appendAuditLog(kind+"-host", stableID(next.Name), "updated", siteAuditMeta(next))
		writeJSON(w, http.StatusOK, toNPM(next))
	case http.MethodDelete:
		deleteSite(w, site.Name)
		appendAuditLog(kind+"-host", stableID(site.Name), "deleted", siteAuditMeta(site))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

type siteAccessLogPayload struct {
	Enabled bool     `json:"enabled"`
	Path    string   `json:"path"`
	Lines   []string `json:"lines"`
}

func handleSiteAccessLogRequest(w http.ResponseWriter, r *http.Request, s Site, objectLabel string) {
	pathParts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	download := len(pathParts) > 0 && pathParts[len(pathParts)-1] == "download"
	cfg := normalizeAccessLogConfig(s.AccessLog, s.Name)
	if err := validateAccessLogConfig(cfg, s.Name, "访问日志"); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if download {
		downloadSiteAccessLog(w, cfg, objectLabel, stableID(s.Name))
		return
	}
	n := 300
	if raw := r.URL.Query().Get("n"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= 5000 {
			n = parsed
		}
	}
	lines, err := readSiteAccessLogLines(cfg.OutputFile, n)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, siteAccessLogPayload{Enabled: cfg.Enabled, Path: cfg.OutputFile, Lines: lines})
}

func readSiteAccessLogLines(caddyPath string, n int) ([]string, error) {
	// 访问日志可能被公网扫描灌到很大（例如站点直接暴露在公网），
	// 只读取尾部窗口，避免每个站点一次全量读把内存打满。
	lines, err := tailFileLines(filepath.FromSlash(caddyPath), n, logTailDefaultMaxBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return []string{}, nil
		}
		return nil, err
	}
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out, nil
}

func downloadSiteAccessLog(w http.ResponseWriter, cfg AccessLogConfig, objectLabel string, id int) {
	f, err := os.Open(filepath.FromSlash(cfg.OutputFile))
	if err != nil {
		if os.IsNotExist(err) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%d-access.log"`, objectLabel, id))
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%d-access.log"`, objectLabel, id))
	// 直接流式拷贝，避免把整个访问日志读进内存。
	_, _ = io.Copy(w, f)
}

func saveSiteFromNPM(s Site) error {
	body, _ := json.Marshal(s)
	req, _ := http.NewRequest(http.MethodPut, "/sites/"+s.Name, bytes.NewReader(body))
	rr := &captureResponse{header: http.Header{}}
	putSite(rr, req, s.Name)
	if rr.status >= 400 {
		return errors.New(strings.TrimSpace(rr.body.String()))
	}
	return nil
}

type captureResponse struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (r *captureResponse) Header() http.Header { return r.header }
func (r *captureResponse) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(b)
}
func (r *captureResponse) WriteHeader(statusCode int) { r.status = statusCode }

func siteToNPMProxyHost(s Site, certByDomain map[string]npmCertificate) npmProxyHost {
	reverseProxy := effectiveReverseProxyAdvancedConfig(s.ReverseProxy, s.UpstreamInsecureSkipVerify)
	scheme, host, port := splitBackend(s.Backend)
	upstreams := siteProxyUpstreamsToNPM(s.Upstreams, s.Backend)
	if len(upstreams) > 0 {
		scheme = upstreams[0].ForwardScheme
		host = upstreams[0].ForwardHost
		port = upstreams[0].ForwardPort
	}
	defaultListenPort := 443
	if s.NoTLS {
		defaultListenPort = 80
	}
	domains, listenPort, listenPorts := splitNPMListenDomains(s.Domain, defaultListenPort)
	bindings := canonicalizeWildcardCertificateBindings(s, domains, s.CertificateBindings, certByDomain)
	certID := 0
	var cert *npmCertificate
	if !s.NoTLS {
		if s.CertificateMode == "auto" {
			if len(bindings) == 0 {
				bindings = inferredCertificateBindings(domains, certByDomain)
			}
			bindings = enrichCertificateBindings(bindings, certByDomain)
			if len(domains) == 1 {
				if binding, ok := certificateBindingForDomain(bindings, domains[0]); ok && binding.Mode == "selected" {
					if selected, ok := certByIDFromDomainMap(certByDomain, binding.CertificateID); ok {
						cert = &selected
					}
				}
			}
			certID = -1
		} else if s.Wildcard {
			if c, ok := wildcardCertificateCoveringAllDomains(domains, certByDomain); ok {
				certID = c.ID
				cert = &c
			} else if c, ok := certCoveringAllDomains(domains, certByDomain); ok {
				certID = c.ID
				cert = &c
			}
		} else if c, ok := certCoveringAllDomains(domains, certByDomain); ok {
			certID = c.ID
			cert = &c
		} else {
			if len(bindings) == 0 {
				bindings = inferredCertificateBindings(domains, certByDomain)
			}
			certID = -1
		}
	}
	var accessList *npmAccessList
	if s.AccessListID > 0 {
		if item, ok := accessListByID(s.AccessListID); ok {
			accessList = &item
		}
	}
	forwardAuth := s.ForwardAuth
	if !forwardAuth.Enabled {
		forwardAuth = ForwardAuthConfig{}
	}
	lastError, lastErrorAt := proxyHostVisibleCertError(s)
	var locations []npmProxyLocation
	if len(s.Locations) > 0 {
		locations = make([]npmProxyLocation, 0, len(s.Locations))
		for _, loc := range s.Locations {
			locUpstreams := proxyUpstreamsToNPM(loc.Upstreams, loc.Backend)
			locScheme := loc.ForwardScheme
			locHost := loc.ForwardHost
			locPort := loc.ForwardPort
			if len(locUpstreams) > 0 {
				locScheme = locUpstreams[0].ForwardScheme
				locHost = locUpstreams[0].ForwardHost
				locPort = locUpstreams[0].ForwardPort
			}
			locations = append(locations, npmProxyLocation{
				Path:                loc.Path,
				ForwardScheme:       locScheme,
				ForwardHost:         locHost,
				ForwardPort:         locPort,
				ForwardPath:         loc.ForwardPath,
				Upstreams:           locUpstreams,
				LoadBalancingPolicy: loc.LoadBalancingPolicy,
				ReverseProxyMode:    defaultString(loc.ReverseProxyMode, "inherit"),
				ReverseProxy:        normalizeReverseProxyAdvancedConfig(loc.ReverseProxy),
			})
		}
	}
	return npmProxyHost{
		ID:                         stableID(s.Name),
		CreatedOn:                  defaultString(s.CreatedOn, seedTimestamp()),
		ModifiedOn:                 defaultString(s.ModifiedOn, defaultString(s.CreatedOn, seedTimestamp())),
		OwnerUserID:                1,
		ServiceName:                s.ServiceName,
		DomainNames:                domains,
		ListenPort:                 listenPort,
		ListenPorts:                listenPorts,
		ForwardScheme:              scheme,
		ForwardHost:                host,
		ForwardPort:                port,
		Upstreams:                  upstreams,
		LoadBalancingPolicy:        s.LoadBalancingPolicy,
		Locations:                  locations,
		RootRedirectPath:           s.RootRedirectPath,
		RootRedirectCode:           s.RootRedirectCode,
		AccessListID:               s.AccessListID,
		CertificateID:              certID,
		SSLForced:                  !s.NoTLS,
		Meta:                       mergeMeta(map[string]any{"caddy_name": s.Name, "challenge_pref": s.ChallengePref, "wildcard": s.Wildcard, "credential_id": s.CredentialID, "certificate_mode": s.CertificateMode, "certificate_bindings": bindings, "last_error": lastError, "last_error_at": lastErrorAt}, issuerMeta(s.Issuer)),
		AllowWebsocketUpgrade:      true,
		HTTP2Support:               true,
		Enabled:                    !s.Disabled,
		HSTSEnabled:                s.HSTSEnabled,
		HSTSSubdomains:             s.HSTSSubdomains,
		TrustForwardedProto:        s.TrustForwardedProto,
		ForwardAuth:                forwardAuth,
		UpstreamInsecureSkipVerify: reverseProxy.Transport.TLSInsecureSkipVerify,
		ReverseProxy:               reverseProxy,
		Response:                   normalizeResponseOptimizationConfig(s.Response),
		AccessLog:                  normalizeAccessLogConfig(s.AccessLog, s.Name),
		ErrorHandling:              normalizeErrorHandlingConfig(s.ErrorHandling),
		WAF:                        normalizeWAFConfig(s.WAF),
		Owner:                      localNPMUser,
		Certificate:                cert,
		AccessList:                 accessList,
	}
}

func siteProxyUpstreamsToNPM(upstreams []ProxyUpstream, fallbackBackend string) []npmProxyUpstream {
	normalized := normalizeProxyUpstreams(upstreams, fallbackBackend)
	if len(normalized) <= 1 && len(upstreams) == 0 {
		return nil
	}
	return proxyUpstreamsToNPM(normalized, "")
}

func proxyUpstreamsToNPM(upstreams []ProxyUpstream, fallbackBackend string) []npmProxyUpstream {
	normalized := normalizeProxyUpstreams(upstreams, fallbackBackend)
	if len(normalized) == 0 {
		return nil
	}
	out := make([]npmProxyUpstream, 0, len(normalized))
	for _, upstream := range normalized {
		out = append(out, npmProxyUpstream{
			ForwardScheme: upstream.ForwardScheme,
			ForwardHost:   upstream.ForwardHost,
			ForwardPort:   upstream.ForwardPort,
			Weight:        upstream.Weight,
		})
	}
	return out
}

func npmProxyUpstreamsToSite(upstreams []npmProxyUpstream, fallbackScheme string, fallbackHost string, fallbackPort int) []ProxyUpstream {
	out := make([]ProxyUpstream, 0, len(upstreams))
	for _, upstream := range upstreams {
		converted := npmProxyUpstreamToSite(upstream)
		if strings.TrimSpace(converted.ForwardHost) == "" {
			continue
		}
		out = append(out, converted)
	}
	if len(out) == 0 && strings.TrimSpace(fallbackHost) != "" {
		out = append(out, npmProxyUpstreamToSite(npmProxyUpstream{
			ForwardScheme: fallbackScheme,
			ForwardHost:   fallbackHost,
			ForwardPort:   fallbackPort,
		}))
	}
	return normalizeProxyUpstreams(out, "")
}

func npmProxyUpstreamToSite(upstream npmProxyUpstream) ProxyUpstream {
	scheme := defaultString(upstream.ForwardScheme, "http")
	hostRaw := strings.TrimSpace(upstream.ForwardHost)
	host, _ := splitHostAndPath(hostRaw)
	port := upstream.ForwardPort
	if port <= 0 {
		if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}
	return normalizeProxyUpstream(ProxyUpstream{
		ForwardScheme: scheme,
		ForwardHost:   host,
		ForwardPort:   port,
		Weight:        upstream.Weight,
	})
}

func npmProxyHostToSite(p npmProxyHost, existingName string) (Site, error) {
	mainUpstreams := npmProxyUpstreamsToSite(p.Upstreams, defaultString(p.ForwardScheme, "http"), strings.TrimSpace(p.ForwardHost), p.ForwardPort)
	backend := ""
	if len(mainUpstreams) > 0 {
		backend = mainUpstreams[0].Backend
	}
	challenge := "http"
	wildcard := false
	credentialID := ""
	customCertFile := ""
	customKeyFile := ""
	bindings := certificateBindingsFromMeta(p.Meta)
	if p.Meta != nil {
		if v, ok := p.Meta["challenge_pref"].(string); ok && v != "" {
			challenge = v
		}
		if v, ok := p.Meta["wildcard"].(bool); ok {
			wildcard = v
		}
		if v, ok := p.Meta["credential_id"].(string); ok {
			credentialID = v
		}
	}
	certificateMode := ""
	if npmNewCertificateRequested(p.CertificateID) {
		if dnsChallenge, provider, rawCreds := dnsCertificateMeta(p.Meta); dnsChallenge {
			cred, err := ensureACMECredential(p.DomainNames, provider, rawCreds)
			if err != nil {
				return Site{}, err
			}
			challenge = "dns"
			credentialID = cred.ID
		} else {
			challenge = "http"
			credentialID = ""
		}
	} else if asInt(p.CertificateID) == -1 {
		challenge = "http"
		credentialID = ""
		certificateMode = "auto"
		if len(bindings) == 0 {
			bindings = certificateBindingsFromDomains(p.DomainNames)
		}
		bindings = hydrateAutoCertificateBindings(bindings)
	}
	issuer, err := issuerFromNPM("", p.Meta)
	if err != nil {
		return Site{}, err
	}
	forwardAuth, err := normalizeProxyHostForwardAuthConfig(p.ForwardAuth)
	if err != nil {
		return Site{}, err
	}
	reverseProxy := effectiveReverseProxyAdvancedConfig(p.ReverseProxy, p.UpstreamInsecureSkipVerify)
	var locations []ProxyLocation
	if len(p.Locations) > 0 {
		locations = make([]ProxyLocation, 0, len(p.Locations))
		for _, loc := range p.Locations {
			scheme := defaultString(loc.ForwardScheme, "http")
			hostRaw := strings.TrimSpace(loc.ForwardHost)
			port := loc.ForwardPort
			if port <= 0 {
				port = 80
			}
			// 分离 host 和 path（兼容用户在 host 字段中输入了 path 的情况）
			host, hostPath := splitHostAndPath(hostRaw)
			// ForwardPath 优先；其次用 host 字段中提取的 path
			upstreamPath := strings.TrimSpace(loc.ForwardPath)
			if upstreamPath == "" && hostPath != "" {
				upstreamPath = hostPath
			}
			locBackend := fmt.Sprintf("%s://%s:%d", scheme, host, port)
			if upstreamPath != "" {
				locBackend += upstreamPath
			}
			locUpstreams := npmProxyUpstreamsToSite(loc.Upstreams, scheme, host, port)
			locations = append(locations, ProxyLocation{
				Path:                strings.TrimSpace(loc.Path),
				ForwardScheme:       scheme,
				ForwardHost:         host,
				ForwardPort:         port,
				ForwardPath:         upstreamPath,
				Backend:             locBackend,
				Upstreams:           locUpstreams,
				LoadBalancingPolicy: strings.TrimSpace(loc.LoadBalancingPolicy),
				ReverseProxyMode:    defaultString(strings.ToLower(strings.TrimSpace(loc.ReverseProxyMode)), "inherit"),
				ReverseProxy:        normalizeReverseProxyAdvancedConfig(loc.ReverseProxy),
			})
		}
	}
	site := Site{
		CreatedOn:                  strings.TrimSpace(p.CreatedOn),
		ModifiedOn:                 strings.TrimSpace(p.ModifiedOn),
		Name:                       defaultString(existingName, uniqueSiteName(firstDomain(p.DomainNames))),
		ServiceName:                strings.TrimSpace(p.ServiceName),
		Domain:                     joinListenDomainsWithPorts(p.DomainNames, p.ListenPort, p.ListenPorts),
		Backend:                    backend,
		Upstreams:                  mainUpstreams,
		LoadBalancingPolicy:        strings.TrimSpace(p.LoadBalancingPolicy),
		Locations:                  locations,
		RootRedirectPath:           strings.TrimSpace(p.RootRedirectPath),
		RootRedirectCode:           p.RootRedirectCode,
		AccessListID:               p.AccessListID,
		Wildcard:                   wildcard,
		NoTLS:                      !p.SSLForced,
		ChallengePref:              challenge,
		CredentialID:               credentialID,
		CertificateMode:            certificateMode,
		CertificateBindings:        bindings,
		Issuer:                     issuer,
		CustomCertFile:             customCertFile,
		CustomKeyFile:              customKeyFile,
		ForwardAuth:                forwardAuth,
		WAF:                        normalizeWAFConfig(p.WAF),
		UpstreamInsecureSkipVerify: reverseProxy.Transport.TLSInsecureSkipVerify,
		ReverseProxy:               reverseProxy,
		Response:                   normalizeResponseOptimizationConfig(p.Response),
		AccessLog:                  normalizeAccessLogConfig(p.AccessLog, defaultString(existingName, uniqueSiteName(firstDomain(p.DomainNames)))),
		ErrorHandling:              normalizeErrorHandlingConfig(p.ErrorHandling),
		HSTSEnabled:                p.HSTSEnabled,
		HSTSSubdomains:             p.HSTSSubdomains,
		TrustForwardedProto:        p.TrustForwardedProto,
		Disabled:                   !p.Enabled,
	}
	if !npmNewCertificateRequested(p.CertificateID) && asInt(p.CertificateID) > 0 {
		if !site.Wildcard || !applyWildcardCertificateConfigToSite(&site) {
			applyCertificateConfigToSite(&site, p.CertificateID)
		}
	}
	if site.Wildcard {
		applyWildcardCertificateConfigToSite(&site)
		site.CertificateBindings = canonicalizeWildcardCertificateBindings(site, p.DomainNames, site.CertificateBindings, npmCertificatesByDomain())
	}
	return site, nil
}

func hydrateAutoCertificateBindings(bindings []CertificateBinding) []CertificateBinding {
	if len(bindings) == 0 {
		return bindings
	}
	out := make([]CertificateBinding, len(bindings))
	copy(out, bindings)
	for i := range out {
		if out[i].Mode != "auto" {
			continue
		}
		cfg, ok := certificateConfigForDomain(out[i].Domain)
		if !ok || cfg.Issuer.Provider == "" || cfg.Issuer.Provider == "auto" {
			continue
		}
		out[i].Mode = "selected"
		out[i].CertificateID = stableID("cert:" + certDomainName(cfg.Domain))
		out[i].ChallengePref = cfg.ChallengePref
		out[i].CredentialID = cfg.CredentialID
		out[i].Issuer = cfg.Issuer
		out[i].Provider = cfg.Issuer.Provider
		out[i].NiceName = certDomainName(cfg.Domain)
	}
	return out
}

func siteToNPMHostCertificateState(s Site, domains []string, certByDomain map[string]npmCertificate) (any, *npmCertificate, []CertificateBinding) {
	bindings := canonicalizeWildcardCertificateBindings(s, domains, s.CertificateBindings, certByDomain)
	certID := any(0)
	var cert *npmCertificate
	if s.NoTLS {
		return certID, cert, bindings
	}
	if s.CertificateMode == "auto" {
		if len(bindings) == 0 {
			bindings = inferredCertificateBindings(domains, certByDomain)
		}
		bindings = enrichCertificateBindings(bindings, certByDomain)
		if len(domains) == 1 {
			if binding, ok := certificateBindingForDomain(bindings, domains[0]); ok && binding.Mode == "selected" {
				if selected, ok := certByIDFromDomainMap(certByDomain, binding.CertificateID); ok {
					cert = &selected
				}
			}
		}
		certID = -1
	} else if s.Wildcard {
		if c, ok := wildcardCertificateCoveringAllDomains(domains, certByDomain); ok {
			certID = c.ID
			cert = &c
		} else if c, ok := certCoveringAllDomains(domains, certByDomain); ok {
			certID = c.ID
			cert = &c
		}
	} else if c, ok := certCoveringAllDomains(domains, certByDomain); ok {
		certID = c.ID
		cert = &c
	} else {
		if len(bindings) == 0 {
			bindings = inferredCertificateBindings(domains, certByDomain)
		}
		certID = -1
	}
	return certID, cert, bindings
}

func npmHostCertificateStateToSite(certificateID any, domainNames []string, meta map[string]any) (string, string, string, []CertificateBinding, error) {
	challenge, credentialID := metaChallenge(meta)
	bindings := certificateBindingsFromMeta(meta)
	certificateMode := ""
	if npmNewCertificateRequested(certificateID) {
		if dnsChallenge, provider, rawCreds := dnsCertificateMeta(meta); dnsChallenge {
			cred, err := ensureACMECredential(domainNames, provider, rawCreds)
			if err != nil {
				return "", "", "", nil, err
			}
			challenge = "dns"
			credentialID = cred.ID
		} else {
			challenge = "http"
			credentialID = ""
		}
	} else if asInt(certificateID) == -1 {
		challenge = "http"
		credentialID = ""
		certificateMode = "auto"
		if len(bindings) == 0 {
			bindings = certificateBindingsFromDomains(domainNames)
		}
		bindings = hydrateAutoCertificateBindings(bindings)
	} else {
		bindings = nil
	}
	return challenge, credentialID, certificateMode, bindings, nil
}

func normalizeStaticMode(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "spa":
		return "spa"
	default:
		return "static"
	}
}

func normalizeStaticIndexFile(mode string, value string) string {
	value = strings.TrimSpace(value)
	if normalizeStaticMode(mode) == "spa" && value == "" {
		return "/index.html"
	}
	return value
}

func siteToNPMStaticHost(s Site, certByDomain map[string]npmCertificate) npmStaticHost {
	defaultListenPort := 443
	if s.NoTLS {
		defaultListenPort = 80
	}
	domains, listenPort, listenPorts := splitNPMListenDomains(s.Domain, defaultListenPort)
	certID, cert, bindings := siteToNPMHostCertificateState(s, domains, certByDomain)
	var accessList *npmAccessList
	if s.AccessListID > 0 {
		if item, ok := accessListByID(s.AccessListID); ok {
			accessList = &item
		}
	}
	mode := normalizeStaticMode(s.StaticMode)
	lastError, lastErrorAt := proxyHostVisibleCertError(s)
	return npmStaticHost{
		ID:                stableID(s.Name),
		CreatedOn:         defaultString(s.CreatedOn, seedTimestamp()),
		ModifiedOn:        defaultString(s.ModifiedOn, defaultString(s.CreatedOn, seedTimestamp())),
		OwnerUserID:       1,
		ServiceName:       s.ServiceName,
		DomainNames:       domains,
		ListenPort:        listenPort,
		ListenPorts:       listenPorts,
		RootPath:          strings.TrimSpace(s.RootPath),
		Mode:              mode,
		IndexFile:         normalizeStaticIndexFile(mode, s.IndexFile),
		DirectoryBrowsing: mode == "static" && s.DirectoryBrowsing,
		RootRedirectPath:  s.RootRedirectPath,
		RootRedirectCode:  s.RootRedirectCode,
		AccessListID:      s.AccessListID,
		CertificateID:     certID,
		SSLForced:         !s.NoTLS,
		Meta: mergeMeta(map[string]any{
			"caddy_name":           s.Name,
			"challenge_pref":       s.ChallengePref,
			"wildcard":             s.Wildcard,
			"credential_id":        s.CredentialID,
			"certificate_mode":     s.CertificateMode,
			"certificate_bindings": bindings,
			"last_error":           lastError,
			"last_error_at":        lastErrorAt,
		}, issuerMeta(s.Issuer)),
		HTTP2Support:   true,
		Enabled:        !s.Disabled,
		HSTSEnabled:    s.HSTSEnabled,
		HSTSSubdomains: s.HSTSSubdomains,
		Response:       normalizeResponseOptimizationConfig(s.Response),
		AccessLog:      normalizeAccessLogConfig(s.AccessLog, s.Name),
		ErrorHandling:  normalizeErrorHandlingConfig(s.ErrorHandling),
		WAF:            normalizeWAFConfig(s.WAF),
		Owner:          localNPMUser,
		Certificate:    cert,
		AccessList:     accessList,
	}
}

func npmStaticHostToSite(item npmStaticHost, existingName string) (Site, error) {
	challenge, credentialID, certificateMode, bindings, err := npmHostCertificateStateToSite(item.CertificateID, item.DomainNames, item.Meta)
	if err != nil {
		return Site{}, err
	}
	issuer, _ := issuerFromNPM("", item.Meta)
	wildcard := metaBool(item.Meta, "wildcard", "Wildcard")
	mode := normalizeStaticMode(item.Mode)
	site := Site{
		CreatedOn:           strings.TrimSpace(item.CreatedOn),
		ModifiedOn:          strings.TrimSpace(item.ModifiedOn),
		Name:                defaultString(existingName, "static-"+uniqueSiteName(firstDomain(item.DomainNames))),
		ServiceName:         strings.TrimSpace(item.ServiceName),
		Kind:                "static",
		Domain:              joinListenDomainsWithPorts(item.DomainNames, item.ListenPort, item.ListenPorts),
		RootPath:            strings.TrimSpace(item.RootPath),
		StaticMode:          mode,
		IndexFile:           normalizeStaticIndexFile(mode, item.IndexFile),
		DirectoryBrowsing:   mode == "static" && item.DirectoryBrowsing,
		RootRedirectPath:    strings.TrimSpace(item.RootRedirectPath),
		RootRedirectCode:    item.RootRedirectCode,
		AccessListID:        item.AccessListID,
		NoTLS:               !item.SSLForced,
		Wildcard:            wildcard,
		ChallengePref:       challenge,
		CredentialID:        credentialID,
		CertificateMode:     certificateMode,
		CertificateBindings: bindings,
		Issuer:              issuer,
		HSTSEnabled:         item.HSTSEnabled,
		HSTSSubdomains:      item.HSTSSubdomains,
		Response:            normalizeResponseOptimizationConfig(item.Response),
		AccessLog:           normalizeAccessLogConfig(item.AccessLog, defaultString(existingName, "static-"+uniqueSiteName(firstDomain(item.DomainNames)))),
		ErrorHandling:       normalizeErrorHandlingConfig(item.ErrorHandling),
		WAF:                 normalizeWAFConfig(item.WAF),
		Disabled:            !item.Enabled,
	}
	if site.Wildcard {
		applyWildcardCertificateConfigToSite(&site)
		site.CertificateBindings = canonicalizeWildcardCertificateBindings(site, item.DomainNames, site.CertificateBindings, npmCertificatesByDomain())
	} else {
		applyCertificateConfigToSite(&site, item.CertificateID)
	}
	return site, nil
}

func siteToNPMRedirectionHost(s Site, certByDomain map[string]npmCertificate) npmRedirectionHost {
	domains := splitDomains(s.Domain)
	certID, cert, bindings := siteToNPMHostCertificateState(s, domains, certByDomain)
	scheme := "http"
	target := s.RedirectURL
	if strings.Contains(target, "://") {
		parts := strings.SplitN(target, "://", 2)
		scheme = parts[0]
		target = parts[1]
	}
	return npmRedirectionHost{
		ID:                stableID(s.Name),
		CreatedOn:         defaultString(s.CreatedOn, seedTimestamp()),
		ModifiedOn:        defaultString(s.ModifiedOn, defaultString(s.CreatedOn, seedTimestamp())),
		OwnerUserID:       1,
		DomainNames:       domains,
		ForwardDomainName: target,
		PreservePath:      s.PreservePath,
		CertificateID:     certID,
		SSLForced:         !s.NoTLS,
		Meta:              mergeMeta(map[string]any{"caddy_name": s.Name, "challenge_pref": s.ChallengePref, "wildcard": s.Wildcard, "credential_id": s.CredentialID, "certificate_mode": s.CertificateMode, "certificate_bindings": bindings}, issuerMeta(s.Issuer)),
		HTTP2Support:      true,
		ForwardScheme:     scheme,
		ForwardHTTPCode:   defaultInt(s.RedirectCode, http.StatusMovedPermanently),
		Enabled:           !s.Disabled,
		HSTSEnabled:       s.HSTSEnabled,
		HSTSSubdomains:    s.HSTSSubdomains,
		Owner:             localNPMUser,
		Certificate:       cert,
	}
}

func npmRedirectionHostToSite(item npmRedirectionHost, existingName string) (Site, error) {
	challenge, credentialID, certificateMode, bindings, err := npmHostCertificateStateToSite(item.CertificateID, item.DomainNames, item.Meta)
	if err != nil {
		return Site{}, err
	}
	issuer, _ := issuerFromNPM("", item.Meta)
	wildcard := metaBool(item.Meta, "wildcard", "Wildcard")
	target := strings.TrimSpace(item.ForwardDomainName)
	if target != "" && !strings.Contains(target, "://") {
		target = defaultString(item.ForwardScheme, "https") + "://" + target
	}
	site := Site{
		CreatedOn:           strings.TrimSpace(item.CreatedOn),
		ModifiedOn:          strings.TrimSpace(item.ModifiedOn),
		Name:                defaultString(existingName, "redir-"+uniqueSiteName(firstDomain(item.DomainNames))),
		Kind:                "redirection",
		Domain:              strings.Join(item.DomainNames, ", "),
		RedirectURL:         target,
		RedirectCode:        defaultInt(item.ForwardHTTPCode, http.StatusMovedPermanently),
		PreservePath:        item.PreservePath,
		NoTLS:               !item.SSLForced,
		Wildcard:            wildcard,
		ChallengePref:       challenge,
		CredentialID:        credentialID,
		CertificateMode:     certificateMode,
		CertificateBindings: bindings,
		Issuer:              issuer,
		HSTSEnabled:         item.HSTSEnabled,
		HSTSSubdomains:      item.HSTSSubdomains,
		Disabled:            !item.Enabled,
	}
	if site.Wildcard {
		applyWildcardCertificateConfigToSite(&site)
		site.CertificateBindings = canonicalizeWildcardCertificateBindings(site, item.DomainNames, site.CertificateBindings, npmCertificatesByDomain())
	} else {
		applyCertificateConfigToSite(&site, item.CertificateID)
	}
	return site, nil
}

func siteToNPMDeadHost(s Site, certByDomain map[string]npmCertificate) npmDeadHost {
	domains := splitDomains(s.Domain)
	certID, cert, bindings := siteToNPMHostCertificateState(s, domains, certByDomain)
	return npmDeadHost{
		ID:             stableID(s.Name),
		CreatedOn:      defaultString(s.CreatedOn, seedTimestamp()),
		ModifiedOn:     defaultString(s.ModifiedOn, defaultString(s.CreatedOn, seedTimestamp())),
		OwnerUserID:    1,
		DomainNames:    domains,
		CertificateID:  certID,
		SSLForced:      !s.NoTLS,
		Meta:           mergeMeta(map[string]any{"caddy_name": s.Name, "challenge_pref": s.ChallengePref, "wildcard": s.Wildcard, "credential_id": s.CredentialID, "certificate_mode": s.CertificateMode, "certificate_bindings": bindings}, issuerMeta(s.Issuer)),
		HTTP2Support:   true,
		Enabled:        !s.Disabled,
		HSTSEnabled:    s.HSTSEnabled,
		HSTSSubdomains: s.HSTSSubdomains,
		Owner:          localNPMUser,
		Certificate:    cert,
	}
}

func npmDeadHostToSite(item npmDeadHost, existingName string) (Site, error) {
	challenge, credentialID, certificateMode, bindings, err := npmHostCertificateStateToSite(item.CertificateID, item.DomainNames, item.Meta)
	if err != nil {
		return Site{}, err
	}
	issuer, _ := issuerFromNPM("", item.Meta)
	wildcard := metaBool(item.Meta, "wildcard", "Wildcard")
	site := Site{
		CreatedOn:           strings.TrimSpace(item.CreatedOn),
		ModifiedOn:          strings.TrimSpace(item.ModifiedOn),
		Name:                defaultString(existingName, "dead-"+uniqueSiteName(firstDomain(item.DomainNames))),
		Kind:                "dead",
		Domain:              strings.Join(item.DomainNames, ", "),
		NoTLS:               !item.SSLForced,
		Wildcard:            wildcard,
		ChallengePref:       challenge,
		CredentialID:        credentialID,
		CertificateMode:     certificateMode,
		CertificateBindings: bindings,
		Issuer:              issuer,
		HSTSEnabled:         item.HSTSEnabled,
		HSTSSubdomains:      item.HSTSSubdomains,
		Disabled:            !item.Enabled,
	}
	if site.Wildcard {
		applyWildcardCertificateConfigToSite(&site)
		site.CertificateBindings = canonicalizeWildcardCertificateBindings(site, item.DomainNames, site.CertificateBindings, npmCertificatesByDomain())
	} else {
		applyCertificateConfigToSite(&site, item.CertificateID)
	}
	return site, nil
}

func certForSite(s Site, certByDomain map[string]npmCertificate) (int, *npmCertificate) {
	if s.CustomCertFile != "" || s.CustomKeyFile != "" {
		for _, rec := range mustLoadCustomCertRecords() {
			if rec.CertFile == s.CustomCertFile && rec.KeyFile == s.CustomKeyFile {
				cert := customCertToNPM(rec)
				return cert.ID, &cert
			}
		}
	}
	for _, d := range splitDomains(s.Domain) {
		if c, ok := certByDomain[certDomainKey(d)]; ok {
			return c.ID, &c
		}
	}
	return 0, nil
}

func applyCertificateConfigToSite(s *Site, certificateID any) bool {
	cfg, ok := certificateConfigForID(asInt(certificateID))
	if !ok {
		s.CustomCertFile = ""
		s.CustomKeyFile = ""
		return false
	}
	s.ChallengePref = cfg.ChallengePref
	s.CredentialID = cfg.CredentialID
	s.Issuer = cfg.Issuer
	s.Wildcard = strings.HasPrefix(certDomainName(cfg.Domain), "*.")
	s.CustomCertFile = cfg.CustomCertFile
	s.CustomKeyFile = cfg.CustomKeyFile
	if cfg.CustomCertFile != "" || cfg.CustomKeyFile != "" {
		s.CredentialID = ""
		s.Issuer = IssuerConfig{}
		s.Wildcard = false
	}
	return true
}

func applyWildcardCertificateConfigToSite(s *Site) bool {
	creds, _ := loadCredentials()
	for _, domain := range splitDomains(s.Domain) {
		wildcardDomain, ok := wildcardForDomain(certDomainName(domain))
		if !ok {
			continue
		}
		if cfg, ok := certificateConfigForDomain(wildcardDomain); ok && strings.HasPrefix(certDomainName(cfg.Domain), "*.") {
			if cfg.CredentialID == "" {
				if requestCfg, ok := certificateRequestConfigForDomain(wildcardDomain, creds); ok {
					cfg.CredentialID = requestCfg.CredentialID
					if cfg.Issuer.Provider == "" || cfg.Issuer.Provider == "auto" {
						cfg.Issuer = requestCfg.Issuer
					}
					if requestCfg.SignMethod == "DNS-01" {
						cfg.ChallengePref = "dns"
					}
				}
			}
			s.ChallengePref = cfg.ChallengePref
			s.CredentialID = cfg.CredentialID
			s.Issuer = cfg.Issuer
			s.Wildcard = true
			s.CustomCertFile = ""
			s.CustomKeyFile = ""
			return true
		}
		if s.CredentialID != "" || s.ChallengePref == "dns" || s.Issuer.Provider != "" {
			if s.ChallengePref == "" || s.ChallengePref == "http" {
				s.ChallengePref = "dns"
			}
			s.Wildcard = true
			s.CustomCertFile = ""
			s.CustomKeyFile = ""
			return true
		}
	}
	return false
}

func applyCertificateRequestToSite(s *Site, domain string, issuer IssuerConfig, challengePref string, credentialID string) {
	domain = certDomainName(domain)
	if domain == "" {
		return
	}
	if challengePref == "" {
		challengePref = "http"
	}
	if len(s.CertificateBindings) == 0 {
		return
	}
	next := make([]CertificateBinding, len(s.CertificateBindings))
	copy(next, s.CertificateBindings)
	for i := range next {
		if certDomainKey(next[i].Domain) != certDomainKey(domain) {
			continue
		}
		next[i].Mode = "selected"
		next[i].CertificateID = stableID("cert:" + domain)
		next[i].CertificateDomain = domain
		next[i].ChallengePref = challengePref
		next[i].CredentialID = credentialID
		next[i].Issuer = issuer
		next[i].Provider = defaultString(issuer.Provider, "auto")
		next[i].NiceName = domain
		next[i].LastError = ""
		next[i].LastErrorAt = time.Time{}
	}
	s.CertificateBindings = next
	s.CertificateMode = "auto"
}

func metaChallenge(meta map[string]any) (string, string) {
	challenge := "http"
	credentialID := ""
	if meta != nil {
		if v, ok := meta["challenge_pref"].(string); ok && v != "" {
			challenge = v
		}
		if v, ok := meta["credential_id"].(string); ok {
			credentialID = v
		}
	}
	return challenge, credentialID
}

func npmCertificateSelected(v any) bool {
	switch x := v.(type) {
	case string:
		return x != "" && x != "0"
	case float64:
		return x > 0
	case int:
		return x > 0
	default:
		return false
	}
}

func npmNewCertificateRequested(v any) bool {
	s, ok := v.(string)
	return ok && s == "new"
}

func dnsCertificateMeta(meta map[string]any) (bool, string, string) {
	if meta == nil {
		return false, "", ""
	}
	dnsChallenge, _ := meta["dns_challenge"].(bool)
	if !dnsChallenge {
		dnsChallenge, _ = meta["dnsChallenge"].(bool)
	}
	provider, _ := meta["dns_provider"].(string)
	if provider == "" {
		provider, _ = meta["dnsProvider"].(string)
	}
	rawCreds, _ := meta["dns_provider_credentials"].(string)
	if rawCreds == "" {
		rawCreds, _ = meta["dnsProviderCredentials"].(string)
	}
	return dnsChallenge, provider, rawCreds
}

func ensureACMECredential(domains []string, provider, rawCreds string) (Credential, error) {
	cred, err := credentialFromDNSProvider(provider, rawCreds)
	if err != nil {
		return Credential{}, err
	}
	creds, err := loadCredentials()
	if err != nil {
		return Credential{}, err
	}
	cred.ID = newCredID()
	cred.Name = "ACME " + strings.Join(certDomainNames(domains), ", ")
	creds = append(creds, cred)
	if err := saveCredentials(creds); err != nil {
		return Credential{}, err
	}
	return cred, nil
}

func asInt(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(x)
		return n
	default:
		return 0
	}
}

func npmCertificates() []npmCertificate {
	certs := []npmCertificate{}
	for _, c := range certOverviewRows() {
		certs = append(certs, certOverviewToNPM(c))
	}
	for _, rec := range mustLoadCustomCertRecords() {
		certs = append(certs, customCertToNPM(rec))
	}
	sort.Slice(certs, func(i, j int) bool { return certs[i].NiceName < certs[j].NiceName })
	populateCertificateUsage(certs)
	return certs
}

func populateCertificateUsage(certs []npmCertificate) {
	if len(certs) == 0 {
		return
	}
	byID := map[int]*npmCertificate{}
	for i := range certs {
		certs[i].ProxyHosts = []npmProxyHost{}
		certs[i].StaticHosts = []npmStaticHost{}
		certs[i].RedirectionHosts = []npmRedirectionHost{}
		certs[i].DeadHosts = []npmDeadHost{}
		certs[i].Streams = []npmStream{}
		byID[certs[i].ID] = &certs[i]
	}
	certByDomain := map[string]npmCertificate{}
	for _, c := range certs {
		for _, d := range c.DomainNames {
			certByDomain[certDomainKey(d)] = c
		}
	}
	if sites, err := readSitesByKind("proxy"); err == nil {
		for _, s := range sites {
			host := siteToNPMProxyHost(s, certByDomain)
			for _, id := range certificateUsageIDs(host.CertificateID, host.Certificate, host.Meta) {
				cert, ok := byID[id]
				if !ok {
					continue
				}
				hostForCert := host
				hostForCert.Certificate = nil
				cert.ProxyHosts = append(cert.ProxyHosts, hostForCert)
			}
		}
	}
	if sites, err := readSitesByKind("static"); err == nil {
		for _, s := range sites {
			host := siteToNPMStaticHost(s, certByDomain)
			for _, id := range certificateUsageIDs(host.CertificateID, host.Certificate, host.Meta) {
				cert, ok := byID[id]
				if !ok {
					continue
				}
				hostForCert := host
				hostForCert.Certificate = nil
				cert.StaticHosts = append(cert.StaticHosts, hostForCert)
			}
		}
	}
	if sites, err := readSitesByKind("redirection"); err == nil {
		for _, s := range sites {
			host := siteToNPMRedirectionHost(s, certByDomain)
			for _, id := range certificateUsageIDs(host.CertificateID, host.Certificate, host.Meta) {
				cert, ok := byID[id]
				if !ok {
					continue
				}
				hostForCert := host
				hostForCert.Certificate = nil
				cert.RedirectionHosts = append(cert.RedirectionHosts, hostForCert)
			}
		}
	}
	if sites, err := readSitesByKind("dead"); err == nil {
		for _, s := range sites {
			host := siteToNPMDeadHost(s, certByDomain)
			for _, id := range certificateUsageIDs(host.CertificateID, host.Certificate, host.Meta) {
				cert, ok := byID[id]
				if !ok {
					continue
				}
				hostForCert := host
				hostForCert.Certificate = nil
				cert.DeadHosts = append(cert.DeadHosts, hostForCert)
			}
		}
	}
}

func certificateUsageIDs(certificateID any, certificate *npmCertificate, meta map[string]any) []int {
	out := []int{}
	seen := map[int]bool{}
	add := func(id int) {
		if id <= 0 || seen[id] {
			return
		}
		seen[id] = true
		out = append(out, id)
	}

	add(asInt(certificateID))
	if certificate != nil {
		add(certificate.ID)
	}
	for _, binding := range certificateBindingsFromMeta(meta) {
		if binding.Mode == "selected" {
			add(binding.CertificateID)
			continue
		}
		if binding.Mode == "auto" {
			add(stableID("cert:" + certDomainName(binding.Domain)))
		}
	}
	return out
}

func certCoversHost(certDomain string, host string) bool {
	certDomain = strings.ToLower(strings.TrimSpace(certDomain))
	host = strings.ToLower(strings.TrimSpace(certDomainName(host)))
	if certDomain == "" || host == "" {
		return false
	}
	if strings.HasPrefix(certDomain, "*.") {
		parent := strings.TrimPrefix(certDomain, "*.")
		return strings.HasSuffix(host, "."+parent) && strings.Count(host, ".") == strings.Count(parent, ".")+1
	}
	return certDomain == host
}

func npmCertCoversDomain(cert npmCertificate, domain string) bool {
	for _, certDomain := range cert.DomainNames {
		if certCoversHost(certDomain, domain) {
			return true
		}
	}
	return false
}

func certCoveringAllDomains(domains []string, certByDomain map[string]npmCertificate) (npmCertificate, bool) {
	seen := map[int]bool{}
	for _, domain := range domains {
		for _, candidateDomain := range []string{domain, wildcardParentDomain(domain)} {
			cert, ok := certByDomain[certDomainKey(candidateDomain)]
			if !ok || seen[cert.ID] {
				continue
			}
			seen[cert.ID] = true
			coversAll := true
			for _, requiredDomain := range domains {
				if !npmCertCoversDomain(cert, requiredDomain) {
					coversAll = false
					break
				}
			}
			if coversAll {
				return cert, true
			}
		}
	}
	return npmCertificate{}, false
}

func wildcardCertificateCoveringAllDomains(domains []string, certByDomain map[string]npmCertificate) (npmCertificate, bool) {
	var selected npmCertificate
	for _, domain := range domains {
		wildcardDomain, ok := wildcardForDomain(certDomainName(domain))
		if !ok {
			return npmCertificate{}, false
		}
		cert, ok := certByDomain[certDomainKey(wildcardDomain)]
		if !ok || !npmCertCoversDomain(cert, domain) {
			return npmCertificate{}, false
		}
		if selected.ID == 0 {
			selected = cert
			continue
		}
		if selected.ID != cert.ID {
			return npmCertificate{}, false
		}
	}
	if selected.ID == 0 {
		return npmCertificate{}, false
	}
	return selected, true
}

func inferredCertificateBindings(domains []string, certByDomain map[string]npmCertificate) []CertificateBinding {
	if len(domains) <= 1 {
		return nil
	}
	out := make([]CertificateBinding, 0, len(domains))
	for _, domain := range domains {
		binding := CertificateBinding{Domain: certDomainName(domain), Mode: "auto"}
		if cert, ok := bestCertificateForDomain(domain, certByDomain); ok {
			binding.Mode = "selected"
			binding.CertificateID = cert.ID
			binding.CertificateDomain = firstDomain(cert.DomainNames)
		}
		out = append(out, binding)
	}
	return out
}

func canonicalizeWildcardCertificateBindings(s Site, domains []string, bindings []CertificateBinding, certByDomain map[string]npmCertificate) []CertificateBinding {
	if !s.Wildcard {
		return bindings
	}
	if len(domains) == 0 {
		domains = splitDomains(s.Domain)
	}
	existing := map[string]CertificateBinding{}
	for _, binding := range bindings {
		existing[certDomainKey(binding.Domain)] = binding
	}
	out := make([]CertificateBinding, 0, len(domains))
	for _, domain := range domains {
		domain = certDomainName(domain)
		if domain == "" {
			continue
		}
		binding := existing[certDomainKey(domain)]
		wildcardDomain, ok := wildcardForDomain(domain)
		if !ok {
			if binding.Domain == "" {
				binding = CertificateBinding{Domain: domain, Mode: "auto"}
			}
			out = append(out, binding)
			continue
		}
		cfg := domainCertificateConfig{
			Domain:        wildcardDomain,
			ChallengePref: defaultString(firstNonEmpty(s.ChallengePref, binding.ChallengePref), "dns"),
			CredentialID:  firstNonEmpty(s.CredentialID, binding.CredentialID),
			Issuer:        s.Issuer,
		}
		if cfg.Issuer.Provider == "" && binding.Issuer.Provider != "" {
			cfg.Issuer = binding.Issuer
		} else if cfg.Issuer.Provider == "" && binding.Provider != "" {
			cfg.Issuer.Provider = binding.Provider
		}
		cert, hasCert := certByDomain[certDomainKey(wildcardDomain)]
		if hasCert {
			if certProviderLabel(cert) != "" {
				cfg.Issuer.Provider = certProviderLabel(cert)
			}
			if v := metaString(cert.Meta, "credential_id", "credentialId"); v != "" {
				cfg.CredentialID = v
			}
			if v := metaString(cert.Meta, "sign_method", "signMethod"); v == "DNS-01" {
				cfg.ChallengePref = "dns"
			}
		}
		if cfg.ChallengePref == "" || cfg.ChallengePref == "http" {
			cfg.ChallengePref = "dns"
		}
		binding.Domain = domain
		binding.Mode = "selected"
		binding.CertificateID = stableID("cert:" + wildcardDomain)
		binding.CertificateDomain = wildcardDomain
		binding.ChallengePref = cfg.ChallengePref
		binding.CredentialID = cfg.CredentialID
		binding.Issuer = cfg.Issuer
		binding.Provider = defaultString(cfg.Issuer.Provider, binding.Provider)
		binding.NiceName = wildcardDomain
		out = append(out, binding)
	}
	return out
}

func certificateBindingsFromDomains(domains []string) []CertificateBinding {
	out := make([]CertificateBinding, 0, len(domains))
	for _, domain := range domains {
		domain = certDomainName(domain)
		if domain == "" {
			continue
		}
		out = append(out, CertificateBinding{Domain: domain, Mode: "auto"})
	}
	return out
}

func bestCertificateForDomain(domain string, certByDomain map[string]npmCertificate) (npmCertificate, bool) {
	if cert, ok := certByDomain[certDomainKey(domain)]; ok && npmCertCoversDomain(cert, domain) {
		return cert, true
	}
	if cert, ok := certByDomain[certDomainKey(wildcardParentDomain(domain))]; ok && npmCertCoversDomain(cert, domain) {
		return cert, true
	}
	return npmCertificate{}, false
}

func certificateBindingsFromMeta(meta map[string]any) []CertificateBinding {
	if meta == nil || meta["certificate_bindings"] == nil {
		return nil
	}
	data, err := json.Marshal(meta["certificate_bindings"])
	if err != nil {
		return nil
	}
	var bindings []CertificateBinding
	if err := json.Unmarshal(data, &bindings); err != nil {
		return nil
	}
	out := make([]CertificateBinding, 0, len(bindings))
	for _, binding := range bindings {
		binding.Domain = certDomainName(binding.Domain)
		if binding.Domain == "" {
			continue
		}
		if binding.Mode == "" {
			if binding.CertificateID > 0 {
				binding.Mode = "selected"
			} else {
				binding.Mode = "auto"
			}
		}
		out = append(out, binding)
	}
	return out
}

func enrichCertificateBindings(bindings []CertificateBinding, certByDomain map[string]npmCertificate) []CertificateBinding {
	if len(bindings) == 0 {
		return bindings
	}
	out := make([]CertificateBinding, len(bindings))
	copy(out, bindings)
	for i := range out {
		out[i].LastError, out[i].LastErrorAt = visibleCertError(out[i].LastError, out[i].LastErrorAt)
		if out[i].Mode == "auto" {
			if cfg, ok := certificateConfigForDomain(out[i].Domain); ok {
				out[i].ChallengePref = cfg.ChallengePref
				out[i].CredentialID = cfg.CredentialID
				out[i].Issuer = cfg.Issuer
				out[i].Provider = defaultString(cfg.Issuer.Provider, out[i].Provider)
				if out[i].NiceName == "" {
					out[i].NiceName = certDomainName(out[i].Domain)
				}
				if cfg.Issuer.Provider != "" && cfg.Issuer.Provider != "auto" {
					out[i].Mode = "selected"
					out[i].CertificateID = stableID("cert:" + certDomainName(cfg.Domain))
					out[i].CertificateDomain = certDomainName(cfg.Domain)
				}
			} else if issuer, ok := inferIssuerFromText(out[i].LastError); ok {
				out[i].ChallengePref = "http"
				if strings.Contains(out[i].LastError, "_acme-challenge") {
					out[i].ChallengePref = "dns"
				}
				out[i].Issuer = issuer
				out[i].Provider = issuer.Provider
				out[i].CertificateID = stableID("cert:" + certDomainName(out[i].Domain))
				out[i].CertificateDomain = certDomainName(out[i].Domain)
				if out[i].NiceName == "" {
					out[i].NiceName = certDomainName(out[i].Domain)
				}
			}
		}
		if out[i].CertificateID <= 0 {
			continue
		}
		cert, ok := certByIDFromDomainMap(certByDomain, out[i].CertificateID)
		if !ok {
			continue
		}
		if out[i].Provider == "" {
			out[i].Provider = certProviderLabel(cert)
		}
		if out[i].CertificateDomain == "" {
			out[i].CertificateDomain = firstDomain(cert.DomainNames)
		}
		if out[i].NiceName == "" {
			out[i].NiceName = cert.NiceName
		}
	}
	return out
}

func proxyHostVisibleCertError(s Site) (string, time.Time) {
	if msg, at := visibleCertError(s.LastError, s.LastErrorAt); msg != "" {
		return msg, at
	}
	for _, binding := range s.CertificateBindings {
		if binding.Mode == "selected" && binding.CertificateID > 0 {
			if _, ok := certificateConfigFromSelectedBinding(binding); ok {
				continue
			}
		}
		if msg, at := visibleCertError(binding.LastError, binding.LastErrorAt); msg != "" {
			return msg, at
		}
	}
	return "", time.Time{}
}

func certProviderLabel(cert npmCertificate) string {
	provider := cert.Provider
	if cert.Meta != nil {
		if v := metaString(cert.Meta, "issuer_provider", "issuerProvider"); v != "" {
			provider = v
		}
	}
	return provider
}

func certByIDFromDomainMap(certByDomain map[string]npmCertificate, id int) (npmCertificate, bool) {
	if id <= 0 {
		return npmCertificate{}, false
	}
	for _, cert := range certByDomain {
		if cert.ID == id {
			return cert, true
		}
	}
	return npmCertificate{}, false
}

func wildcardParentDomain(domain string) string {
	host := certDomainName(domain)
	parts := strings.Split(host, ".")
	if len(parts) < 3 {
		return ""
	}
	return "*." + strings.Join(parts[1:], ".")
}

func npmCertificatesByDomain() map[string]npmCertificate {
	out := map[string]npmCertificate{}
	for _, c := range npmCertificates() {
		for _, d := range c.DomainNames {
			out[certDomainKey(d)] = c
		}
	}
	return out
}

func loadNPMStreams() ([]npmStream, error) {
	items := []npmStream{}
	if err := loadJSONFile(streamPath, &items); err != nil {
		return nil, err
	}
	fallback := timestampFromFile(streamPath)
	for i := range items {
		stampNPMStream(&items[i], fallback, false)
	}
	return items, nil
}

func loadNPMDynamicDNS() ([]npmDynamicDNS, error) {
	items := []npmDynamicDNS{}
	if err := loadJSONFile(dynamicDNSPath, &items); err != nil {
		return nil, err
	}
	creds, _ := loadCredentials()
	fallback := timestampFromFile(dynamicDNSPath)
	for i := range items {
		stampNPMDynamicDNS(&items[i], fallback, false)
		items[i].DNSProvider = effectiveDynamicDNSProvider(items[i], creds)
	}
	return items, nil
}

func loadNPMDomainMonitors() ([]npmDomainMonitor, error) {
	items := []npmDomainMonitor{}
	if err := loadJSONFile(domainMonitorPath, &items); err != nil {
		return nil, err
	}
	fallback := timestampFromFile(domainMonitorPath)
	for i := range items {
		stampNPMDomainMonitor(&items[i], fallback, false)
	}
	return items, nil
}

func loadNPMWakeDevices() ([]npmWakeDevice, error) {
	items := []npmWakeDevice{}
	if err := loadJSONFile(wakeDevicePath, &items); err != nil {
		return nil, err
	}
	fallback := timestampFromFile(wakeDevicePath)
	for i := range items {
		stampNPMWakeDevice(&items[i], fallback, false)
	}
	return items, nil
}

func loadNPMAccessLists() ([]npmAccessList, error) {
	items := []npmAccessList{}
	if err := loadJSONFile(accessListPath, &items); err != nil {
		return nil, err
	}
	counts := accessListProxyHostCounts()
	fallback := timestampFromFile(accessListPath)
	for i := range items {
		stampNPMAccessList(&items[i], fallback, false)
		items[i].ProxyHostCount = counts[items[i].ID]
	}
	return items, nil
}

func loadErrorResponseTemplates() ([]ErrorResponseTemplate, error) {
	items := []ErrorResponseTemplate{}
	if err := loadJSONFile(errorResponseTemplatePath, &items); err != nil {
		return nil, err
	}
	counts := errorResponseTemplateReferenceCounts()
	fallback := timestampFromFile(errorResponseTemplatePath)
	for i := range items {
		stampErrorResponseTemplate(&items[i], fallback, false)
		items[i].HostCount = counts[items[i].ID]
	}
	return items, nil
}

func errorResponseTemplateReferenceCounts() map[int]int {
	counts := map[int]int{}
	sites, err := readAllSites()
	if err != nil {
		return counts
	}
	for _, site := range sites {
		cfg := normalizeErrorHandlingConfig(site.ErrorHandling)
		if cfg.Enabled && cfg.TemplateID > 0 {
			counts[cfg.TemplateID]++
		}
	}
	return counts
}

func accessListProxyHostCounts() map[int]int {
	counts := map[int]int{}
	sites, err := readAllSites()
	if err != nil {
		return counts
	}
	for _, site := range sites {
		if site.AccessListID > 0 {
			counts[site.AccessListID]++
		}
	}
	return counts
}

func errorResponseTemplateReferenceCount(id int) (int, error) {
	sites, err := readAllSites()
	if err != nil {
		return 0, err
	}
	count := 0
	for _, site := range sites {
		cfg := normalizeErrorHandlingConfig(site.ErrorHandling)
		if cfg.Enabled && cfg.TemplateID == id {
			count++
		}
	}
	return count, nil
}

func loadUserHeaderPolicyTemplates() ([]HeaderPolicyTemplate, error) {
	items := []HeaderPolicyTemplate{}
	if err := loadJSONFile(headerPolicyTemplatePath, &items); err != nil {
		return nil, err
	}
	fallback := timestampFromFile(headerPolicyTemplatePath)
	for i := range items {
		items[i].Builtin = false
		stampHeaderPolicyTemplate(&items[i], fallback, false)
		items[i] = normalizeHeaderPolicyTemplate(items[i])
	}
	return items, nil
}

func loadHeaderPolicyTemplates() ([]HeaderPolicyTemplate, error) {
	userItems, err := loadUserHeaderPolicyTemplates()
	if err != nil {
		return nil, err
	}
	counts := headerPolicyTemplateReferenceCounts()
	items := make([]HeaderPolicyTemplate, 0, len(builtinHeaderPolicyTemplates)+len(userItems))
	for _, item := range builtinHeaderPolicyTemplates {
		item = normalizeHeaderPolicyTemplate(item)
		item.Builtin = true
		item.Enabled = true
		item.HostCount = counts[item.ID]
		items = append(items, item)
	}
	for _, item := range userItems {
		item.HostCount = counts[item.ID]
		items = append(items, item)
	}
	return items, nil
}

func saveUserHeaderPolicyTemplates(items []HeaderPolicyTemplate) error {
	out := make([]HeaderPolicyTemplate, 0, len(items))
	for _, item := range items {
		if item.Builtin {
			continue
		}
		out = append(out, normalizeHeaderPolicyTemplate(item))
	}
	return saveJSONFile(headerPolicyTemplatePath, out)
}

func headerPolicyTemplateReferenceCounts() map[int]int {
	counts := map[int]int{}
	sites, err := readAllSites()
	if err != nil {
		return counts
	}
	for _, site := range sites {
		if !siteSupportsResponseOptimization(site) {
			continue
		}
		id := normalizeResponseOptimizationConfig(site.Response).PolicyTemplateID
		if id != 0 {
			counts[id]++
		}
	}
	return counts
}

func headerPolicyTemplateReferenceCount(id int) (int, error) {
	sites, err := readAllSites()
	if err != nil {
		return 0, err
	}
	count := 0
	for _, site := range sites {
		if !siteSupportsResponseOptimization(site) {
			continue
		}
		if normalizeResponseOptimizationConfig(site.Response).PolicyTemplateID == id {
			count++
		}
	}
	return count, nil
}

func validateHeaderPolicyTemplate(item HeaderPolicyTemplate) error {
	item = normalizeHeaderPolicyTemplate(item)
	if item.Name == "" {
		return errors.New("策略模板名称不能为空")
	}
	if hasControlChars(item.Name) || hasControlChars(item.Description) || hasControlChars(item.Category) {
		return errors.New("策略模板名称、描述和分类不能包含控制字符")
	}
	if len(item.Headers) == 0 {
		return errors.New("策略模板至少需要一条 Header 规则")
	}
	if err := validateProxyHeaderRules(item.Headers, "策略模板 Header"); err != nil {
		return err
	}
	return nil
}

func normalizeHeaderPolicyTemplate(item HeaderPolicyTemplate) HeaderPolicyTemplate {
	item.Name = strings.TrimSpace(item.Name)
	item.Description = strings.TrimSpace(item.Description)
	item.Category = strings.ToLower(strings.TrimSpace(item.Category))
	item.Headers = normalizeProxyHeaderRules(item.Headers)
	if item.Meta == nil {
		item.Meta = map[string]any{}
	}
	return item
}

func accessListByID(id int) (npmAccessList, bool) {
	items, err := loadNPMAccessLists()
	if err != nil {
		return npmAccessList{}, false
	}
	for _, item := range items {
		if item.ID == id {
			return item, true
		}
	}
	return npmAccessList{}, false
}

func renderSitesAndReload() error {
	creds, err := loadCredentials()
	if err != nil {
		return err
	}
	if err := renderAllSiteConfs(creds); err != nil {
		return err
	}
	if err := syncTrustedProxiesConf(); err != nil {
		return err
	}
	backups, err := syncWildcardPlaceholders(creds)
	if err != nil {
		restoreBackups(backups)
		return err
	}
	if err := validateAndReloadCaddy(); err != nil {
		restoreBackups(backups)
		return err
	}
	return nil
}

func syncStreamsAndReload() error {
	if err := syncStreamsConfig(); err != nil {
		return err
	}
	return validateAndReloadCaddy()
}

func syncDynamicDNSAndReload() error {
	if err := syncDynamicDNSConfig(); err != nil {
		return err
	}
	if err := syncDynamicDNSProviderRecordsBeforeReload(); err != nil {
		log.Printf("dynamic dns provider pre-sync before reload: %v", err)
	}
	if err := validateAndReloadCaddy(); err != nil {
		return err
	}
	if err := refreshDynamicDNSStatuses(); err != nil {
		log.Printf("dynamic dns status refresh after save: %v", err)
	}
	return nil
}

func syncDynamicDNSConfig() error {
	items, err := loadNPMDynamicDNS()
	if err != nil {
		return err
	}
	creds, err := loadCredentials()
	if err != nil {
		return err
	}
	conf, err := renderDynamicDNSConfig(items, creds)
	if err != nil {
		return err
	}
	if strings.TrimSpace(conf) == "" {
		if err := os.Remove(dynamicDNSConfPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dynamicDNSConfPath), 0755); err != nil {
		return err
	}
	return os.WriteFile(dynamicDNSConfPath, []byte(conf), 0644)
}

func syncDynamicDNSProviderRecordsBeforeReload() error {
	items, err := loadNPMDynamicDNS()
	if err != nil {
		return err
	}
	creds, err := loadCredentials()
	if err != nil {
		return err
	}
	cache := map[string][]string{}
	errs := []string{}
	for _, item := range items {
		if !item.Enabled {
			continue
		}
		if errText, _ := checkDynamicDNSItemStatus(item, creds, cache); errText != "" {
			errs = append(errs, fmt.Sprintf("%s: %s", item.Name, errText))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func syncStreamsConfig() error {
	streams, err := loadNPMStreams()
	if err != nil {
		return err
	}
	conf, err := renderLayer4Config(streams)
	if err != nil {
		return err
	}
	if strings.TrimSpace(conf) == "" {
		if err := os.Remove(layer4ConfPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(layer4ConfPath), 0755); err != nil {
		return err
	}
	return os.WriteFile(layer4ConfPath, []byte(conf), 0644)
}

func syncTrustedProxiesConf() error {
	sites, err := readAllSites()
	if err != nil {
		return err
	}
	need := false
	for _, s := range sites {
		if s.TrustForwardedProto && !s.NoTLS && !s.Disabled {
			need = true
			break
		}
	}
	if !need {
		if err := os.Remove(trustedProxiesConfPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(trustedProxiesConfPath), 0755); err != nil {
		return err
	}
	return os.WriteFile(trustedProxiesConfPath, []byte("servers {\n\ttrusted_proxies static 0.0.0.0/0 ::/0\n}\n"), 0644)
}

func renderLayer4Config(streams []npmStream) (string, error) {
	var b strings.Builder
	wroteHeader := false
	ports := map[string]bool{}
	for _, stream := range streams {
		if !stream.Enabled {
			continue
		}
		if !stream.TCPForwarding && !stream.UDPForwarding {
			continue
		}
		if stream.IncomingPort <= 0 || stream.IncomingPort > 65535 {
			return "", fmt.Errorf("端口转发入口端口无效: %d", stream.IncomingPort)
		}
		if stream.ForwardingPort <= 0 || stream.ForwardingPort > 65535 {
			return "", fmt.Errorf("端口转发目标端口无效: %d", stream.ForwardingPort)
		}
		host := strings.TrimSpace(stream.ForwardingHost)
		if host == "" {
			return "", fmt.Errorf("端口转发 %d 目标主机不能为空", stream.IncomingPort)
		}
		listeners := []string{}
		if stream.TCPForwarding {
			listeners = append(listeners, fmt.Sprintf("tcp/:%d", stream.IncomingPort))
		}
		if stream.UDPForwarding {
			listeners = append(listeners, fmt.Sprintf("udp/:%d", stream.IncomingPort))
		}
		for _, listener := range listeners {
			if ports[listener] {
				return "", fmt.Errorf("端口转发入口 %s 重复", listener)
			}
			ports[listener] = true
			if !wroteHeader {
				b.WriteString("layer4 {\n")
				wroteHeader = true
			}
			fmt.Fprintf(&b, "    %s {\n", listener)
			b.WriteString("        route {\n")
			fmt.Fprintf(&b, "            proxy %s:%d\n", host, stream.ForwardingPort)
			b.WriteString("        }\n")
			b.WriteString("    }\n")
		}
	}
	if !wroteHeader {
		return "", nil
	}
	b.WriteString("}\n")
	return b.String(), nil
}

func renderDynamicDNSConfig(items []npmDynamicDNS, creds []Credential) (string, error) {
	var b strings.Builder
	for _, item := range items {
		if !item.Enabled {
			continue
		}
		if err := validateDynamicDNS(item); err != nil {
			log.Printf("skip dynamic dns %s: %v", item.Name, err)
			continue
		}
		cred, err := dynamicDNSCredentialForItem(item, creds)
		if err != nil {
			log.Printf("skip dynamic dns %s: %v", item.Name, err)
			continue
		}
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString("dynamic_dns {\n")
		spec := providerSpecByID(cred.Provider)
		if spec == nil || !spec.DDNS || spec.renderDDNS == nil {
			return "", fmt.Errorf("动态 DNS %s 使用了不支持的 DNS 提供商：%s", item.Name, cred.Provider)
		}
		if err := spec.renderDDNS(&b, cred); err != nil {
			return "", err
		}
		b.WriteString("    domains {\n")
		for _, domain := range dynamicDNSDomains(item.DomainNames) {
			line, err := dynamicDNSCaddyDomainLine(domain)
			if err != nil {
				return "", fmt.Errorf("动态 DNS %s 域名 %s 无效: %w", item.Name, domain, err)
			}
			fmt.Fprintf(&b, "        %s\n", line)
		}
		b.WriteString("    }\n")
		fmt.Fprintf(&b, "    check_interval %s\n", item.CheckInterval)
		if item.IPv4 && item.IPv6 {
			b.WriteString("    versions ipv4 ipv6\n")
		} else if item.IPv6 {
			b.WriteString("    versions ipv6\n")
		} else {
			b.WriteString("    versions ipv4\n")
		}
		if strings.TrimSpace(item.TTL) != "" {
			fmt.Fprintf(&b, "    ttl %s\n", strings.TrimSpace(item.TTL))
		}
		for _, resolver := range item.Resolvers {
			resolver = strings.TrimSpace(resolver)
			if resolver != "" {
				fmt.Fprintf(&b, "    resolver %s\n", caddyQuote(resolver))
			}
		}
		for _, ipServiceURL := range dynamicDNSIPSourceURLs(item) {
			fmt.Fprintf(&b, "    ip_source simple_http %s\n", caddyQuote(ipServiceURL))
		}
		b.WriteString("}\n")
	}
	return b.String(), nil
}

func dynamicDNSCredentialForItem(item npmDynamicDNS, creds []Credential) (Credential, error) {
	if strings.TrimSpace(item.CredentialID) == "" {
		return Credential{}, fmt.Errorf("动态 DNS %s 需要选择 DNS 凭据", item.Name)
	}
	cred, ok := findCredential(item.CredentialID, creds)
	if !ok {
		return Credential{}, fmt.Errorf("动态 DNS %s 使用的 DNS 凭据不存在", item.Name)
	}
	spec := providerSpecByID(cred.Provider)
	if spec == nil || !spec.DDNS {
		return Credential{}, fmt.Errorf("动态 DNS %s 使用了不支持的 DNS 提供商：%s", item.Name, cred.Provider)
	}
	if err := validateCredentialSecret(cred); err != nil {
		return Credential{}, fmt.Errorf("动态 DNS %s 使用的 DNS 凭据无效: %w", item.Name, err)
	}
	return cred, nil
}

func dynamicDNSIPSourceURLs(item npmDynamicDNS) []string {
	if ipServiceURL := normalizeDynamicDNSIPServiceURL(item.IPServiceURL); ipServiceURL != "" {
		return []string{ipServiceURL}
	}
	urls := []string{}
	if item.IPv4 {
		urls = append(urls, publicIPv4Endpoint)
	}
	if item.IPv6 {
		urls = append(urls, publicIPv6Endpoint)
	}
	urls = append(urls, publicIPFallbackEndpoints...)
	return uniqueStringsPreserveOrder(urls)
}

func dynamicDNSCaddyDomainLine(value string) (string, error) {
	fields := strings.Fields(strings.TrimSpace(value))
	if len(fields) == 0 {
		return "", errors.New("域名为空")
	}
	if len(fields) > 1 {
		return strings.Join(fields, " "), nil
	}
	host, wildcard := normalizeDynamicDNSHost(fields[0])
	if host == "" {
		return "", errors.New("域名为空")
	}
	if net.ParseIP(host) != nil {
		return "", errors.New("不能使用 IP 地址")
	}
	zone, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return "", fmt.Errorf("无法计算 DNS Zone，请改用“zone record”格式，例如 example.com www: %w", err)
	}
	if host == zone {
		if wildcard {
			return zone + " *", nil
		}
		return zone + " @", nil
	}
	record := strings.TrimSuffix(host, "."+zone)
	if record == "" || record == host {
		return "", errors.New("无法计算 DNS 记录名")
	}
	if wildcard {
		record = "*." + record
	}
	return zone + " " + record, nil
}

func normalizeDynamicDNSHost(value string) (string, bool) {
	host := strings.ToLower(strings.Trim(strings.TrimSpace(value), "."))
	wildcard := strings.HasPrefix(host, "*.")
	if wildcard {
		host = strings.TrimPrefix(host, "*.")
	}
	return host, wildcard
}

func dynamicDNSHostnames(value string) []string {
	fields := strings.Fields(strings.TrimSpace(value))
	if len(fields) == 0 {
		return nil
	}
	if len(fields) == 1 {
		host, wildcard := normalizeDynamicDNSHost(fields[0])
		if host == "" {
			return nil
		}
		if wildcard {
			return []string{"*." + host}
		}
		return []string{host}
	}
	zone := normalizedDomainMonitorHost(fields[0])
	if zone == "" {
		return nil
	}
	out := []string{}
	for _, record := range fields[1:] {
		wildcard := strings.HasPrefix(strings.TrimSpace(record), "*")
		record = strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(record), "*")), ".")
		if record == "" {
			if wildcard {
				out = append(out, "*."+zone)
			} else {
				out = append(out, zone)
			}
			continue
		}
		if record == "@" {
			out = append(out, zone)
			continue
		}
		record = normalizedDomainMonitorHost(record)
		if record == "" {
			continue
		}
		if record == zone || strings.HasSuffix(record, "."+zone) {
			if wildcard {
				out = append(out, "*."+record)
			} else {
				out = append(out, record)
			}
			continue
		}
		if wildcard {
			out = append(out, "*."+record+"."+zone)
		} else {
			out = append(out, record+"."+zone)
		}
	}
	return uniqueSortedStrings(out)
}

func dynamicDNSRecordTargets(value string) ([]dynamicDNSRecordTarget, error) {
	line, err := dynamicDNSCaddyDomainLine(value)
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 {
		return nil, errors.New("缺少 DNS 记录名")
	}
	zone := normalizedDomainMonitorHost(fields[0])
	if zone == "" {
		return nil, errors.New("DNS Zone 为空")
	}
	out := []dynamicDNSRecordTarget{}
	for _, rawRecord := range fields[1:] {
		rr := normalizeDynamicDNSRR(rawRecord)
		if rr == "" {
			continue
		}
		if rr != "@" {
			rrHost := normalizedDomainMonitorHost(strings.TrimPrefix(rr, "*."))
			if strings.HasPrefix(rr, "*.") && rrHost == "" {
				return nil, fmt.Errorf("DNS 记录名 %s 无效", rawRecord)
			}
			if rrHost == zone {
				rr = "@"
			} else if rrHost != "" && strings.HasSuffix(rrHost, "."+zone) {
				prefix := strings.TrimSuffix(rrHost, "."+zone)
				if strings.HasPrefix(rr, "*.") {
					rr = "*." + prefix
				} else {
					rr = prefix
				}
			}
		}
		host := zone
		if rr != "@" {
			host = rr + "." + zone
		}
		out = append(out, dynamicDNSRecordTarget{Zone: zone, RR: rr, Host: host})
	}
	return uniqueDynamicDNSRecordTargets(out), nil
}

func normalizeDynamicDNSRR(value string) string {
	rr := strings.ToLower(strings.Trim(strings.TrimSpace(value), "."))
	if rr == "" || rr == "@" {
		return "@"
	}
	return rr
}

func uniqueDynamicDNSRecordTargets(values []dynamicDNSRecordTarget) []dynamicDNSRecordTarget {
	out := []dynamicDNSRecordTarget{}
	seen := map[string]bool{}
	for _, value := range values {
		key := value.Zone + "\x00" + value.RR
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, value)
	}
	return out
}

func dynamicDNSDomains(values []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, value := range values {
		for _, domain := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
			domain = strings.TrimSpace(domain)
			if domain == "" {
				continue
			}
			key := strings.ToLower(strings.Join(strings.Fields(domain), " "))
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, strings.Join(strings.Fields(domain), " "))
		}
	}
	return out
}

func validateDynamicDNS(item npmDynamicDNS) error {
	if strings.TrimSpace(item.Name) == "" {
		return errors.New("动态 DNS 名称不能为空")
	}
	if len(dynamicDNSDomains(item.DomainNames)) == 0 {
		return errors.New("动态 DNS 域名不能为空")
	}
	if strings.TrimSpace(item.CredentialID) == "" {
		return errors.New("动态 DNS 需要选择 DNS 凭据")
	}
	if !item.IPv4 && !item.IPv6 {
		return errors.New("动态 DNS 至少需要启用 IPv4 或 IPv6")
	}
	if strings.TrimSpace(item.CheckInterval) == "" {
		return errors.New("动态 DNS 检查间隔不能为空")
	}
	if _, err := validateDynamicDNSIPServiceURL(item.IPServiceURL); err != nil {
		return err
	}
	return nil
}

func validateDynamicDNSForSave(item npmDynamicDNS) error {
	if err := validateDynamicDNS(item); err != nil {
		return err
	}
	creds, err := loadCredentials()
	if err != nil {
		return err
	}
	_, err = dynamicDNSCredentialForItem(item, creds)
	return err
}

func normalizeDynamicDNSIPServiceURL(value string) string {
	value = strings.TrimSpace(value)
	if strings.EqualFold(value, "auto") {
		return ""
	}
	base := strings.TrimRight(value, "/")
	if strings.EqualFold(base, "https://ifconfig.me") || strings.EqualFold(base, "http://ifconfig.me") {
		return base + "/ip"
	}
	return value
}

func validateDynamicDNSIPServiceURL(value string) (string, error) {
	value = normalizeDynamicDNSIPServiceURL(value)
	if value == "" {
		return "", nil
	}
	u, err := url.Parse(value)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", errors.New("动态 DNS IP 检测接口必须是 http 或 https URL")
	}
	return value, nil
}

func effectiveDynamicDNSProvider(item npmDynamicDNS, creds []Credential) string {
	if provider := dnsProviderForCredentialID(item.CredentialID, creds); provider != "" {
		return provider
	}
	if item.Meta != nil {
		if provider := metaString(item.Meta, "dns_provider", "dnsProvider"); provider != "" {
			return dnsProviderDisplayName(provider)
		}
	}
	return dnsProviderDisplayName(item.DNSProvider)
}

func domainMonitorDomains(values []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, value := range values {
		for _, domain := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
			domain = strings.TrimSpace(domain)
			if domain == "" {
				continue
			}
			key := strings.ToLower(domain)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, domain)
		}
	}
	return out
}

func validateDomainMonitor(item npmDomainMonitor) error {
	if strings.TrimSpace(item.Name) == "" {
		return errors.New("域名监控名称不能为空")
	}
	if len(domainMonitorDomains(item.DomainNames)) == 0 {
		return errors.New("域名监控域名不能为空")
	}
	if !item.CheckSSL && !item.CheckDNS && !item.CheckDomain {
		return errors.New("域名监控至少需要启用域名到期、证书或 DNS 检查")
	}
	if strings.TrimSpace(item.CredentialID) != "" {
		creds, err := loadCredentials()
		if err != nil {
			return err
		}
		cred, ok := findCredential(strings.TrimSpace(item.CredentialID), creds)
		if !ok {
			return errors.New("选择的域名商凭据不存在")
		}
		if spec := providerSpecByID(cred.Provider); spec == nil || !spec.Registrar {
			names := []string{}
			for _, registrarSpec := range registrarProviderSpecs() {
				names = append(names, registrarSpec.Name)
			}
			return fmt.Errorf("域名监控只能选择 %s 凭据", strings.Join(names, " 或 "))
		}
		if !registrarCredentialValid(cred.Provider, cred) {
			spec := providerSpecByID(cred.Provider)
			missing := []string{}
			for _, f := range spec.Fields {
				if f.Required && strings.TrimSpace(credentialSecretValue(cred, f.Key)) == "" {
					missing = append(missing, f.Label)
				}
			}
			return fmt.Errorf("%s 凭据缺少 %s", spec.Name, strings.Join(missing, " 或 "))
		}
	}
	for _, days := range item.ReminderDays {
		if days < 0 {
			return errors.New("域名提醒天数不能小于 0")
		}
	}
	if item.RenewBefore < 0 {
		return errors.New("自动续期提前天数不能小于 0")
	}
	if _, err := parseDomainMonitorInterval(item.CheckInterval); err != nil {
		return err
	}
	if item.ThresholdDays < 0 {
		return errors.New("域名监控告警阈值不能小于 0 天")
	}
	return nil
}

func validateWakeDevice(item npmWakeDevice) error {
	if strings.TrimSpace(item.Name) == "" {
		return errors.New("网络唤醒设备名称不能为空")
	}
	if _, err := parseWakeMAC(item.MACAddress); err != nil {
		return errors.New("MAC 地址无效")
	}
	addr := defaultString(strings.TrimSpace(item.BroadcastAddress), "255.255.255.255")
	ip := net.ParseIP(addr)
	if ip == nil || ip.To4() == nil {
		return errors.New("广播地址必须是有效 IPv4 地址")
	}
	port := defaultInt(item.Port, 9)
	if port < 1 || port > 65535 {
		return errors.New("UDP 端口必须在 1 到 65535 之间")
	}
	if strings.TrimSpace(item.SecureOn) != "" {
		if _, err := parseWakeMAC(item.SecureOn); err != nil {
			return errors.New("SecureOn 密码必须是 6 字节十六进制")
		}
	}
	return nil
}

func parseWakeMAC(value string) (net.HardwareAddr, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, errors.New("empty mac")
	}
	if hw, err := net.ParseMAC(value); err == nil && len(hw) == 6 {
		return hw, nil
	}
	compact := strings.NewReplacer(":", "", "-", "", ".", "", " ", "", "\t", "", "\n", "", "\r", "").Replace(value)
	if len(compact) != 12 {
		return nil, errors.New("invalid mac length")
	}
	decoded, err := hex.DecodeString(compact)
	if err != nil || len(decoded) != 6 {
		return nil, errors.New("invalid mac")
	}
	return net.HardwareAddr(decoded), nil
}

func normalizeWakeMAC(value string) string {
	hw, err := parseWakeMAC(value)
	if err != nil {
		return strings.TrimSpace(value)
	}
	return strings.ToUpper(hw.String())
}

func buildWakeMagicPacket(mac net.HardwareAddr, secureOn []byte) []byte {
	packet := make([]byte, 6, 6+16*len(mac)+len(secureOn))
	for i := range packet {
		packet[i] = 0xff
	}
	for i := 0; i < 16; i++ {
		packet = append(packet, mac...)
	}
	if len(secureOn) > 0 {
		packet = append(packet, secureOn...)
	}
	return packet
}

func sendWakePacket(item npmWakeDevice) error {
	mac, err := parseWakeMAC(item.MACAddress)
	if err != nil {
		return err
	}
	var secureOn []byte
	if strings.TrimSpace(item.SecureOn) != "" {
		secureOn, err = parseWakeMAC(item.SecureOn)
		if err != nil {
			return err
		}
	}
	packet := buildWakeMagicPacket(mac, secureOn)
	target := net.JoinHostPort(defaultString(strings.TrimSpace(item.BroadcastAddress), "255.255.255.255"), strconv.Itoa(defaultInt(item.Port, 9)))
	addr, err := net.ResolveUDPAddr("udp4", target)
	if err != nil {
		return err
	}
	conn, err := listenUDP4Broadcast(context.Background())
	if err != nil {
		return err
	}
	defer conn.Close()
	if udpConn, ok := conn.(*net.UDPConn); ok {
		_ = udpConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	}
	n, err := conn.WriteTo(packet, addr)
	if err != nil {
		return err
	}
	if n != len(packet) {
		return io.ErrShortWrite
	}
	return nil
}

func runDomainMonitorLoop() {
	time.Sleep(10 * time.Second)
	if err := checkDueDomainMonitors(); err != nil {
		log.Printf("domain monitor: %v", err)
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		if err := checkDueDomainMonitors(); err != nil {
			log.Printf("domain monitor: %v", err)
		}
	}
}

func checkDueDomainMonitors() error {
	items, err := loadNPMDomainMonitors()
	if err != nil {
		return err
	}
	now := time.Now()
	changed := false
	for i := range items {
		if !items[i].Enabled {
			continue
		}
		if !domainMonitorDue(items[i], now) {
			continue
		}
		if err := validateDomainMonitor(items[i]); err != nil {
			if items[i].Meta == nil {
				items[i].Meta = map[string]any{}
			}
			interval, parseErr := parseDomainMonitorInterval(items[i].CheckInterval)
			if parseErr != nil {
				interval = 24 * time.Hour
			}
			items[i].Meta["status"] = "error"
			items[i].Meta["last_checked"] = localTimestamp(now)
			items[i].Meta["next_check"] = localTimestamp(now.Add(interval))
			items[i].Meta["last_error"] = err.Error()
			changed = true
			continue
		}
		runDomainMonitorCheck(&items[i])
		changed = true
	}
	if !changed {
		return nil
	}
	return saveJSONFile(domainMonitorPath, items)
}

func domainMonitorDue(item npmDomainMonitor, now time.Time) bool {
	if item.Meta == nil {
		return true
	}
	nextText := metaString(item.Meta, "next_check", "nextCheck")
	if strings.TrimSpace(nextText) == "" {
		return true
	}
	next, err := time.Parse(time.RFC3339, nextText)
	if err != nil {
		return true
	}
	return !next.After(now)
}

func runDomainMonitorCheck(item *npmDomainMonitor) {
	stampNPMDomainMonitor(item, "", true)
	previousStatus := metaString(item.Meta, "status")
	now := time.Now()
	interval, err := parseDomainMonitorInterval(item.CheckInterval)
	if err != nil {
		interval = 24 * time.Hour
	}
	threshold := item.ThresholdDays
	if threshold <= 0 {
		threshold = 30
	}

	results := []domainMonitorResult{}
	allIPs := []string{}
	errorsOut := []string{}
	status := "ok"
	var earliestExpiry time.Time
	earliestDays := 0
	earliestIssuer := ""
	var earliestDomainExpiry time.Time
	earliestDomainDays := 0
	earliestDomainName := ""
	primaryDomainName := ""
	domainExpiryUnavailable := false
	domainExpiryUnavailableReasons := []string{}

	for _, domain := range domainMonitorDomains(item.DomainNames) {
		result := domainMonitorResult{Domain: domain, Status: "ok"}
		host, port := domainMonitorEndpoint(domain)
		if host == "" {
			result.Status = "error"
			result.Error = "域名格式无效"
			errorsOut = append(errorsOut, fmt.Sprintf("%s: %s", domain, result.Error))
			results = append(results, result)
			status = "error"
			continue
		}

		if item.CheckDNS {
			ips, lookupErr := resolveDomainIPs(host, item.Resolvers)
			if lookupErr != nil {
				result.Status = "error"
				result.Error = appendErrorText(result.Error, "DNS: "+lookupErr.Error())
				notifyDomainMonitorCheckFailed(notificationEventDNSCheckFailed, domain, "DNS 检查失败", lookupErr.Error())
			} else {
				result.ResolvedIPs = ips
				allIPs = append(allIPs, ips...)
			}
		}

		if item.CheckDomain {
			registeredDomain, expiresAt, expiryErr := fetchDomainRegistrationExpiry(host, item.CredentialID)
			if registeredDomain != "" {
				result.DomainName = registeredDomain
				if primaryDomainName == "" {
					primaryDomainName = registeredDomain
				}
			}
			if expiryErr != nil {
				if !errors.Is(expiryErr, errDomainRegistrationExpiryUnavailable) {
					result.Status = "error"
					result.Error = appendErrorText(result.Error, "域名到期: "+expiryErr.Error())
					notifyDomainMonitorCheckFailed(notificationEventDomainCheckFailed, registeredDomain, "域名到期检查失败", expiryErr.Error())
				} else {
					result.DomainExpiryUnavailable = true
					if reason := domainExpiryUnavailableReason(expiryErr); reason != "" {
						result.DomainExpiryReason = reason
						domainExpiryUnavailableReasons = append(domainExpiryUnavailableReasons, fmt.Sprintf("%s: %s", registeredDomain, reason))
					}
					domainExpiryUnavailable = true
				}
			} else {
				daysLeft := int(math.Ceil(time.Until(expiresAt).Hours() / 24))
				if renewSpec := providerSpecByID(domainMonitorRegistrarProvider(registeredDomain)); item.AutoRenew && renewSpec != nil && renewSpec.Renewable && daysLeft <= effectiveRenewBeforeDays(item) {
					renewResult, renewErr := renewRegisteredDomain(registeredDomain, item.CredentialID)
					if renewErr != nil {
						notifyDomainRenewFailed(registeredDomain, renewErr.Error())
						result.Status = "error"
						result.Error = appendErrorText(result.Error, "域名续期: "+renewErr.Error())
					} else {
						notifyDomainRenewSuccess(registeredDomain, renewResult.NewExpiresOn)
						if renewedAt, parseErr := parseDigitalPlatExpiryDate(renewResult.NewExpiresOn); parseErr == nil {
							expiresAt = renewedAt
							daysLeft = int(math.Ceil(time.Until(expiresAt).Hours() / 24))
						} else if _, refreshedAt, refreshErr := fetchDomainRegistrationExpiry(host, item.CredentialID); refreshErr == nil {
							expiresAt = refreshedAt
							daysLeft = int(math.Ceil(time.Until(expiresAt).Hours() / 24))
						}
					}
				}
				result.DomainExpiresOn = localTimestamp(expiresAt)
				result.DomainDaysLeft = daysLeft
				notifyDomainExpiryIfNeeded(registeredDomain, daysLeft, expiresAt, *item)
				if earliestDomainExpiry.IsZero() || expiresAt.Before(earliestDomainExpiry) {
					earliestDomainExpiry = expiresAt
					earliestDomainDays = daysLeft
					earliestDomainName = registeredDomain
				}
				if daysLeft < 0 {
					result.Status = "error"
					result.Error = appendErrorText(result.Error, "域名到期: 域名已过期")
				} else if daysLeft <= threshold && result.Status != "error" {
					result.Status = "warning"
				}
			}
		}

		if item.CheckSSL {
			cert, tlsErr := fetchDomainCertificate(host, port)
			if tlsErr != nil {
				if caddyCert, ok := caddyManagedCertificateForDomain(host); ok {
					if err := applyNPMCertificateToDomainMonitorResult(&result, caddyCert, threshold); err != nil {
						result.Status = "error"
						result.Error = appendErrorText(result.Error, "SSL: "+err.Error())
					} else {
						result.SSLSource = "caddy"
						if earliestExpiry.IsZero() || mustParseRFC3339(caddyCert.ExpiresOn).Before(earliestExpiry) {
							earliestExpiry = mustParseRFC3339(caddyCert.ExpiresOn)
							earliestDays = result.SSLDaysLeft
							earliestIssuer = result.SSLIssuer
						}
					}
				} else {
					result.Status = "error"
					result.Error = appendErrorText(result.Error, "SSL: "+domainMonitorTLSError(tlsErr, port))
					notifyDomainMonitorCheckFailed(notificationEventSSLCheckFailed, host, "证书检查失败", domainMonitorTLSError(tlsErr, port))
				}
			} else {
				daysLeft := int(math.Ceil(time.Until(cert.NotAfter).Hours() / 24))
				result.SSLExpiresOn = localTimestamp(cert.NotAfter)
				result.SSLDaysLeft = daysLeft
				result.SSLIssuer = certificateIssuerName(cert)
				notifySSLExpiryIfNeeded(host, daysLeft, cert.NotAfter, threshold)
				if earliestExpiry.IsZero() || cert.NotAfter.Before(earliestExpiry) {
					earliestExpiry = cert.NotAfter
					earliestDays = daysLeft
					earliestIssuer = result.SSLIssuer
				}
				if err := cert.VerifyHostname(host); err != nil {
					result.Status = "error"
					result.Error = appendErrorText(result.Error, "SSL: "+err.Error())
					notifyDomainMonitorCheckFailed(notificationEventSSLCheckFailed, host, "证书检查失败", err.Error())
				} else if daysLeft < 0 {
					result.Status = "error"
					result.Error = appendErrorText(result.Error, "SSL: 证书已过期")
				} else if daysLeft <= threshold && result.Status != "error" {
					result.Status = "warning"
				}
			}
		}

		if result.Error != "" {
			errorsOut = append(errorsOut, fmt.Sprintf("%s: %s", domain, result.Error))
			status = "error"
		} else if result.Status == "warning" && status != "error" {
			status = "warning"
		}
		results = append(results, result)
	}

	item.Meta["status"] = status
	item.Meta["last_checked"] = localTimestamp(now)
	item.Meta["next_check"] = localTimestamp(now.Add(interval))
	item.Meta["results"] = results
	item.Meta["resolved_ips"] = uniqueSortedStrings(allIPs)
	item.Meta["last_error"] = strings.Join(errorsOut, "; ")
	if provider := effectiveDomainMonitorRegistrarProvider(*item); provider != "" {
		item.RegistrarProvider = provider
		item.Meta["registrar_provider"] = provider
	} else {
		delete(item.Meta, "registrar_provider")
	}
	if earliestDomainExpiry.IsZero() {
		if primaryDomainName == "" {
			delete(item.Meta, "domain_name")
		} else {
			item.Meta["domain_name"] = primaryDomainName
		}
		delete(item.Meta, "domain_expires_on")
		delete(item.Meta, "domain_days_left")
		if domainExpiryUnavailable {
			item.Meta["domain_expiry_unavailable"] = true
			if len(domainExpiryUnavailableReasons) > 0 {
				item.Meta["domain_expiry_unavailable_reason"] = strings.Join(domainExpiryUnavailableReasons, "; ")
			} else {
				delete(item.Meta, "domain_expiry_unavailable_reason")
			}
		} else {
			delete(item.Meta, "domain_expiry_unavailable")
			delete(item.Meta, "domain_expiry_unavailable_reason")
		}
	} else {
		item.Meta["domain_name"] = earliestDomainName
		item.Meta["domain_expires_on"] = localTimestamp(earliestDomainExpiry)
		item.Meta["domain_days_left"] = earliestDomainDays
		delete(item.Meta, "domain_expiry_unavailable")
		delete(item.Meta, "domain_expiry_unavailable_reason")
	}
	if earliestExpiry.IsZero() {
		delete(item.Meta, "ssl_expires_on")
		delete(item.Meta, "ssl_days_left")
		delete(item.Meta, "ssl_issuer")
	} else {
		item.Meta["ssl_expires_on"] = localTimestamp(earliestExpiry)
		item.Meta["ssl_days_left"] = earliestDays
		item.Meta["ssl_issuer"] = earliestIssuer
	}
	notifyMonitorStatusChange(item.Name, previousStatus, status, strings.Join(errorsOut, "; "))
}

func domainExpiryUnavailableReason(err error) string {
	if err == nil {
		return ""
	}
	reason := strings.TrimSpace(err.Error())
	if reason == "" || reason == errDomainRegistrationExpiryUnavailable.Error() {
		return "未配置域名商凭据"
	}
	reason = strings.ReplaceAll(reason, errDomainRegistrationExpiryUnavailable.Error()+": ", "")
	return reason
}

func domainMonitorEndpoint(value string) (string, string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", "443"
	}
	if strings.Contains(value, "://") {
		if u, err := url.Parse(value); err == nil {
			value = u.Host
		}
	}
	if idx := strings.Index(value, "/"); idx >= 0 {
		value = value[:idx]
	}
	host, port, ok := splitHostListenPort(value)
	if ok {
		if host == "" {
			return "", strconv.Itoa(port)
		}
		return strings.Trim(host, "[]"), strconv.Itoa(port)
	}
	return strings.Trim(value, "[]"), "443"
}

type rdapDomainResponse struct {
	Events []rdapEvent `json:"events"`
}

type rdapEvent struct {
	EventAction string `json:"eventAction"`
	EventDate   string `json:"eventDate"`
}

type digitalPlatDomainsResponse struct {
	Success bool                `json:"success"`
	Data    []digitalPlatDomain `json:"data"`
	Message string              `json:"message,omitempty"`
	Error   string              `json:"error,omitempty"`
}

type digitalPlatDomain struct {
	Name          string `json:"name"`
	Domain        string `json:"domain,omitempty"`
	Status        string `json:"status,omitempty"`
	SlotType      string `json:"slot_type,omitempty"`
	LifecycleType string `json:"lifecycle_type,omitempty"`
	ExpiryDate    string `json:"expiry_date"`
	ExpiresAt     string `json:"expires_at,omitempty"`
}

func normalizedDomainMonitorHost(host string) string {
	host = strings.Trim(strings.TrimSpace(host), ".")
	if strings.HasPrefix(host, "*.") {
		host = strings.TrimPrefix(host, "*.")
	}
	return strings.ToLower(host)
}

func domainMonitorRegisteredDomain(host string) (string, bool, error) {
	host = normalizedDomainMonitorHost(host)
	if host == "" {
		return "", false, errors.New("域名为空")
	}
	if net.ParseIP(host) != nil {
		return "", false, errors.New("IP 地址没有域名注册到期信息")
	}
	for _, suffix := range domainMonitorRegistrarHostedZones() {
		suffix = strings.Trim(strings.ToLower(strings.TrimSpace(suffix)), ".")
		if suffix == "" || host == suffix || !strings.HasSuffix(host, "."+suffix) {
			continue
		}
		prefix := strings.TrimSuffix(host, "."+suffix)
		labels := strings.Split(prefix, ".")
		for i := len(labels) - 1; i >= 0; i-- {
			label := strings.TrimSpace(labels[i])
			if label != "" {
				return label + "." + suffix, true, nil
			}
		}
	}
	registeredDomain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return "", false, fmt.Errorf("无法识别可注册域名: %w", err)
	}
	return registeredDomain, false, nil
}

func fetchDomainRegistrationExpiry(host string, credentialID string) (string, time.Time, error) {
	registeredDomain, hostedZone, err := domainMonitorRegisteredDomain(host)
	if err != nil {
		return "", time.Time{}, err
	}
	if hostedZone {
		spec := providerSpecByID(domainMonitorRegistrarProvider(registeredDomain))
		if spec == nil || spec.fetchExpiry == nil {
			return registeredDomain, time.Time{}, fmt.Errorf("%w: %s 属于免费/托管二级域名，当前没有可用的到期查询接口", errDomainRegistrationExpiryUnavailable, registeredDomain)
		}
		cred, ok, err := domainRegistrarCredentialForDomainMonitor(spec.ID, credentialID)
		if err != nil {
			return registeredDomain, time.Time{}, err
		}
		if !ok {
			return registeredDomain, time.Time{}, errDomainRegistrationExpiryUnavailable
		}
		expiresAt, err := spec.fetchExpiry(registeredDomain, cred)
		if err != nil {
			return registeredDomain, time.Time{}, err
		}
		return registeredDomain, expiresAt, nil
	}
	// 通用兜底：先试多服务器 RDAP，再试 WHOIS（port 43），不需要域名商凭据。
	expiresAt, err := fetchDomainExpiryFallback(registeredDomain)
	if err != nil {
		return registeredDomain, time.Time{}, err
	}
	return registeredDomain, expiresAt, nil
}

func digitalPlatBaseURL() string {
	if base := strings.TrimRight(strings.TrimSpace(os.Getenv("DIGITALPLAT_API_BASE_URL")), "/"); base != "" {
		return base
	}
	return digitalPlatAPIBaseURL
}

func fetchDigitalPlatDomainExpiry(domain string, apiKey string) (time.Time, error) {
	domain = normalizedDomainMonitorHost(domain)
	if domain == "" {
		return time.Time{}, errors.New("域名为空")
	}
	apiKey = strings.TrimSpace(apiKey)
	if apiKey == "" {
		return time.Time{}, errDomainRegistrationExpiryUnavailable
	}

	req, err := http.NewRequest(http.MethodGet, digitalPlatBaseURL()+"/domains", nil)
	if err != nil {
		return time.Time{}, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/125 Safari/537.36")
	client := &http.Client{Timeout: domainMonitorAPITimeout}
	res, err := client.Do(req)
	if err != nil {
		return time.Time{}, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1024*1024))
	if err != nil {
		return time.Time{}, err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		detail := strings.TrimSpace(string(body))
		if len(detail) > 300 {
			detail = detail[:300] + "..."
		}
		message := fmt.Sprintf("DigitalPlat 返回 %s，请检查 API Key 是否有权访问该域名", res.Status)
		if looksLikeChallengePage(detail) {
			message = fmt.Sprintf("DigitalPlat API 返回 %s，疑似被防护页拦截，请检查当前服务器到 domain-api.digitalplat.org 的访问", res.Status)
			detail = ""
		}
		if detail != "" {
			message += ": " + detail
		}
		if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
			return time.Time{}, fmt.Errorf("%w: %s", errDomainRegistrationExpiryUnavailable, message)
		}
		return time.Time{}, errors.New(message)
	}

	var payload digitalPlatDomainsResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		return time.Time{}, err
	}
	if !payload.Success {
		msg := firstNonEmpty(payload.Message, payload.Error, "请求失败")
		return time.Time{}, fmt.Errorf("DigitalPlat 返回失败: %s", msg)
	}

	for _, item := range payload.Data {
		name := normalizedDomainMonitorHost(firstNonEmpty(item.Name, item.Domain))
		if name != domain {
			continue
		}
		expiryValue := firstNonEmpty(item.ExpiryDate, item.ExpiresAt)
		if strings.TrimSpace(expiryValue) == "" {
			return time.Time{}, fmt.Errorf("%w: DigitalPlat 未返回 %s 的到期时间", errDomainRegistrationExpiryUnavailable, domain)
		}
		expiresAt, err := parseDigitalPlatExpiryDate(expiryValue)
		if err != nil {
			return time.Time{}, fmt.Errorf("DigitalPlat 到期时间解析失败: %w", err)
		}
		return expiresAt, nil
	}

	return time.Time{}, fmt.Errorf("%w: DigitalPlat 未返回域名 %s，请确认该 API Key 属于此域名账号", errDomainRegistrationExpiryUnavailable, domain)
}

func looksLikeChallengePage(body string) bool {
	text := strings.ToLower(body)
	return strings.Contains(text, "challenge page") ||
		strings.Contains(text, "cloudflare") ||
		strings.Contains(text, "cf-chl") ||
		strings.Contains(text, "cf-ray")
}

func parseDigitalPlatExpiryDate(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, errors.New("时间为空")
	}
	loc := time.FixedZone("CST", 8*60*60)
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation("2006-01-02 15:04:05", value, loc); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation("20060102", value, loc); err == nil {
		return time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 0, loc), nil
	}
	t, err := time.ParseInLocation("2006-01-02", value, loc)
	if err != nil {
		return time.Time{}, err
	}
	return time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 0, loc), nil
}

func fetchDomainCertificate(host string, port string) (*x509.Certificate, error) {
	address := net.JoinHostPort(host, port)
	dialer := &net.Dialer{Timeout: domainMonitorTimeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", address, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
	})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("服务器未返回证书")
	}
	return certs[0], nil
}

func caddyManagedCertificateForDomain(domain string) (npmCertificate, bool) {
	cert, ok := bestCertificateForDomain(domain, npmCertificatesByDomain())
	if !ok {
		return npmCertificate{}, false
	}
	status := metaString(cert.Meta, "status")
	if status == "pending" || status == "failed" || status == "disabled" {
		return npmCertificate{}, false
	}
	if strings.TrimSpace(cert.ExpiresOn) == "" {
		return npmCertificate{}, false
	}
	if _, err := time.Parse(time.RFC3339, cert.ExpiresOn); err != nil {
		return npmCertificate{}, false
	}
	return cert, true
}

func applyNPMCertificateToDomainMonitorResult(result *domainMonitorResult, cert npmCertificate, threshold int) error {
	expiresAt, err := time.Parse(time.RFC3339, cert.ExpiresOn)
	if err != nil {
		return err
	}
	daysLeft := int(math.Ceil(time.Until(expiresAt).Hours() / 24))
	result.SSLExpiresOn = localTimestamp(expiresAt)
	result.SSLDaysLeft = daysLeft
	result.SSLIssuer = firstNonEmpty(metaString(cert.Meta, "issuer"), certProviderLabel(cert), cert.Provider)
	if daysLeft < 0 {
		result.Status = "error"
		result.Error = appendErrorText(result.Error, "SSL: 证书已过期")
	} else if daysLeft <= threshold && result.Status != "error" {
		result.Status = "warning"
	}
	return nil
}

func mustParseRFC3339(value string) time.Time {
	t, _ := time.Parse(time.RFC3339, value)
	return t
}

func domainMonitorTLSError(err error, port string) string {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Sprintf("HTTPS 端口 %s 连接超时，请确认目标域名开放 HTTPS，或关闭 SSL 检查", port)
	}
	return err.Error()
}

func resolveDomainIPs(host string, resolvers []string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resolver := net.DefaultResolver
	if resolverAddr := firstResolverAddress(resolvers); resolverAddr != "" {
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: 5 * time.Second}
				return d.DialContext(ctx, "udp", resolverAddr)
			},
		}
	}
	addrs, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		ips = append(ips, addr.IP.String())
	}
	return uniqueSortedStrings(ips), nil
}

func resolveDomainIPsByVersion(host string, resolvers []string, wantIPv4 bool, wantIPv6 bool) ([]string, error) {
	ips, err := resolveDomainIPs(host, resolvers)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, value := range ips {
		ip := net.ParseIP(value)
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			if wantIPv4 {
				out = append(out, value)
			}
			continue
		}
		if wantIPv6 {
			out = append(out, value)
		}
	}
	return uniqueSortedStrings(out), nil
}

func firstResolverAddress(resolvers []string) string {
	for _, resolver := range resolvers {
		resolver = strings.TrimSpace(resolver)
		if resolver == "" {
			continue
		}
		if strings.Contains(resolver, "://") {
			if u, err := url.Parse(resolver); err == nil {
				resolver = u.Host
			}
		}
		if host, port, err := net.SplitHostPort(resolver); err == nil && host != "" && port != "" {
			return net.JoinHostPort(strings.Trim(host, "[]"), port)
		}
		if strings.Count(resolver, ":") > 1 {
			return net.JoinHostPort(strings.Trim(resolver, "[]"), "53")
		}
		return net.JoinHostPort(resolver, "53")
	}
	return ""
}

func parseDomainMonitorInterval(value string) (time.Duration, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return 24 * time.Hour, nil
	}
	if strings.HasSuffix(value, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(value, "d"))
		if err != nil || days <= 0 {
			return 0, errors.New("域名监控检查间隔无效")
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 {
		return 0, errors.New("域名监控检查间隔无效")
	}
	return d, nil
}

func certificateIssuerName(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	cn := strings.TrimSpace(cert.Issuer.CommonName)
	org := ""
	for _, value := range cert.Issuer.Organization {
		if strings.TrimSpace(value) != "" {
			org = strings.TrimSpace(value)
			break
		}
	}
	if org != "" && cn != "" && !strings.EqualFold(org, cn) {
		return org + "（" + cn + "）"
	}
	return readableCertificateIssuerLabel(firstNonEmpty(org, cn))
}

func readableCertificateIssuerLabel(issuer string) string {
	issuer = strings.TrimSpace(issuer)
	if issuer == "" || strings.Contains(issuer, "（") {
		return issuer
	}
	upper := strings.ToUpper(issuer)
	if issuerCodeWithDigits(upper, "YE") || issuerCodeWithDigits(upper, "R") || issuerCodeWithDigits(upper, "E") {
		return "Let's Encrypt（" + issuer + "）"
	}
	if issuerCodeWithDigits(upper, "WE") {
		return "Google Trust Services（" + issuer + "）"
	}
	return issuer
}

func issuerCodeWithDigits(value string, prefix string) bool {
	if !strings.HasPrefix(value, prefix) || len(value) == len(prefix) {
		return false
	}
	for _, r := range value[len(prefix):] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func appendErrorText(base string, extra string) string {
	extra = strings.TrimSpace(extra)
	if extra == "" {
		return base
	}
	if base == "" {
		return extra
	}
	return base + "; " + extra
}

func uniqueSortedStrings(values []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func loadJSONFile(path string, target any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	return json.Unmarshal(data, target)
}

func saveJSONFile(path string, value any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(value, "", "  ")
	return os.WriteFile(path, data, 0644)
}

func loadSystemSettings() (SystemSettings, error) {
	cfg := SystemSettings{}
	if err := loadJSONFile(settingsPath, &cfg); err != nil {
		return SystemSettings{}, err
	}
	if cfg.ACMEContactEmail == "" {
		cfg.ACMEContactEmail = fmt.Sprintf("noreply-%s@localhost", randomHex(8))
	}
	// 旧配置没有 observability_alerts，这里补齐默认值并刷新阈值缓存。
	cfg.ObservabilityAlerts = normalizeAlertThresholds(cfg.ObservabilityAlerts)
	setAlertThresholdsCache(cfg.ObservabilityAlerts)
	return cfg, nil
}

func saveSystemSettings(cfg SystemSettings) error {
	cfg.ObservabilityAlerts = normalizeAlertThresholds(cfg.ObservabilityAlerts)
	if err := saveJSONFile(settingsPath, cfg); err != nil {
		return err
	}
	// 保存成功后立即刷新缓存，让新阈值对运行中的巡检生效。
	setAlertThresholdsCache(cfg.ObservabilityAlerts)
	return nil
}

func settingsHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg, err := loadSystemSettings()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, cfg)
	case http.MethodPut:
		var cfg SystemSettings
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		// 观测告警阈值是面向用户的配置项，保存前做严格校验。
		// 注意这里校验的是请求原始值（只补零值字段），不能用 normalize
		// 的钳制结果，否则越界输入会被悄悄改成合法值而用户毫无感知。
		if err := validateAlertThresholds(fillAlertThresholdsZeroValues(cfg.ObservabilityAlerts)); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := saveSystemSettings(cfg); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		cfg.ObservabilityAlerts = normalizeAlertThresholds(cfg.ObservabilityAlerts)
		writeJSON(w, http.StatusOK, cfg)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return fmt.Sprintf("%x", b)
}

// wafAuditEntry 是 coraza JSON 审计日志展平后的对外结构，
// Raw 保留 coraza 原始记录用于前端详情展示。
type wafAuditEntry struct {
	TransactionID string `json:"transaction_id,omitempty"`
	Timestamp     string `json:"timestamp,omitempty"`
	Host          string `json:"host,omitempty"`
	URI           string `json:"uri,omitempty"`
	Method        string `json:"method,omitempty"`
	RuleID        string `json:"rule_id,omitempty"`
	Message       string `json:"message,omitempty"`
	Severity      string `json:"severity,omitempty"`
	Action        string `json:"action,omitempty"`
	RemoteAddr    string `json:"remote_addr,omitempty"`
	Raw           string `json:"-"`
}

// wafMsgFieldRe 匹配 coraza error_message 富文本中的 [key "value"] 片段，
// 用于提取 id/msg/severity 等结构化字段。
var wafMsgFieldRe = regexp.MustCompile(`\[(id|msg|severity) "([^"]*)"\]`)

// extractWafField 从 coraza error_message 富文本中提取指定 key 的值。
func extractWafField(text, key string) string {
	for _, m := range wafMsgFieldRe.FindAllStringSubmatch(text, -1) {
		if len(m) == 3 && m[1] == key && strings.TrimSpace(m[2]) != "" {
			return m[2]
		}
	}
	return ""
}

func wafAuditHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	limit := 50
	offset := 0
	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if v := strings.TrimSpace(r.URL.Query().Get("offset")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			offset = n
		}
	}
	hostFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("host")))

	// WAF 审计日志同样限制在尾部窗口内，避免全量读进内存。
	auditLines, err := tailFileLines(wafAuditLogPath, logTailDefaultMaxLines, logTailDefaultMaxBytes)
	if err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusOK, map[string]any{"total": 0, "items": []any{}})
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	items := []wafAuditEntry{}
	for _, line := range auditLines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var raw map[string]any
		if json.Unmarshal([]byte(line), &raw) != nil {
			continue
		}
		entry := wafAuditEntry{Raw: line}
		if tx, ok := raw["transaction"].(map[string]any); ok {
			entry.TransactionID, _ = tx["id"].(string)
			entry.Timestamp, _ = tx["timestamp"].(string)
			if entry.Timestamp == "" {
				// 兼容旧格式
				entry.Timestamp, _ = tx["time_stamp"].(string)
			}
			if ip, ok := tx["client_ip"].(string); ok {
				entry.RemoteAddr = ip
			}
			if req, ok := tx["request"].(map[string]any); ok {
				entry.URI, _ = req["uri"].(string)
				entry.Method, _ = req["method"].(string)
				if hdrs, ok := req["headers"].(map[string]any); ok {
					// coraza v3: headers key 全小写且值为数组
					if hosts, ok := hdrs["host"].([]any); ok && len(hosts) > 0 {
						entry.Host, _ = hosts[0].(string)
					}
				}
			}
			if entry.Host == "" {
				if sid, ok := tx["server_id"].(string); ok {
					entry.Host = sid
				}
			}
			if interrupted, ok := tx["is_interrupted"].(bool); ok && interrupted {
				entry.Action = "deny"
			}
		}
		// coraza v3: messages 位于根级，命中详情在 error_message 富文本中
		if msgs, ok := raw["messages"].([]any); ok {
			parts := []string{}
			for _, m := range msgs {
				mm, _ := m.(map[string]any)
				em, _ := mm["error_message"].(string)
				if em == "" {
					continue
				}
				if entry.Action == "" && strings.Contains(em, "Access denied") {
					entry.Action = "deny"
				}
				if rid := extractWafField(em, "id"); rid != "" && entry.RuleID == "" {
					entry.RuleID = rid
				}
				if sev := extractWafField(em, "severity"); sev != "" && entry.Severity == "" {
					entry.Severity = sev
				}
				if msg := extractWafField(em, "msg"); msg != "" {
					parts = append(parts, msg)
				}
			}
			if entry.Action == "" {
				entry.Action = "observe"
			}
			entry.Message = strings.Join(parts, " | ")
		}
		if hostFilter != "" && !strings.Contains(strings.ToLower(entry.Host), hostFilter) {
			continue
		}
		items = append(items, entry)
	}
	total := len(items)
	// 时间倒序：文件按写入时间正序排列
	for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
		items[i], items[j] = items[j], items[i]
	}
	if offset > total {
		offset = total
	}
	if offset+limit > total {
		limit = total - offset
	}
	if offset < total {
		items = items[offset : offset+limit]
	} else {
		items = []wafAuditEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"total": total, "items": items, "limit": limit, "offset": offset})
}

func loadAuditLogs() ([]auditEntry, error) {
	items := []auditEntry{}
	if err := loadJSONFile(auditLogPath, &items); err != nil {
		return nil, err
	}
	for i := range items {
		items[i].User = localNPMUser
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID > items[j].ID })
	return items, nil
}

func appendAuditLog(objectType string, objectID int, action string, meta map[string]any) {
	items, err := loadAuditLogs()
	if err != nil {
		log.Printf("load audit log: %v", err)
		return
	}
	if len(items) > 0 && auditDuplicate(items[0], objectType, objectID, action, meta) {
		return
	}
	now := localTimestamp(time.Now())
	item := auditEntry{
		ID:         int(time.Now().UnixNano() / int64(time.Millisecond)),
		CreatedOn:  now,
		ModifiedOn: now,
		UserID:     1,
		ObjectType: objectType,
		ObjectID:   objectID,
		Action:     action,
		Meta:       meta,
		User:       localNPMUser,
	}
	items = append([]auditEntry{item}, items...)
	if len(items) > 500 {
		items = items[:500]
	}
	if err := saveJSONFile(auditLogPath, items); err != nil {
		log.Printf("save audit log: %v", err)
	}
}

func auditDuplicate(item auditEntry, objectType string, objectID int, action string, meta map[string]any) bool {
	if item.ObjectType != objectType || item.ObjectID != objectID || item.Action != action {
		return false
	}
	a, _ := json.Marshal(item.Meta)
	b, _ := json.Marshal(meta)
	return bytes.Equal(a, b)
}

type npmID interface {
	*npmStream | *npmAccessList | *npmDynamicDNS | *npmDomainMonitor | *npmWakeDevice | *ErrorResponseTemplate
}

func handleJSONBackedItem[T any](w http.ResponseWriter, r *http.Request, prefix string, path string, loader func() ([]T, error), stamp func(*T), afterSave func() error, validators ...func(T) error) {
	id, action, ok := parseNPMItemPath(w, r, prefix)
	if !ok {
		return
	}
	items, err := loader()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	idx := -1
	for i := range items {
		if getNPMItemID(any(items[i])) == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		http.Error(w, "item not found", http.StatusNotFound)
		return
	}
	if action != "" && r.Method == http.MethodPost {
		if action == "enable" || action == "disable" {
			setNPMItemEnabled(any(&items[idx]), action == "enable")
			if action == "enable" && len(validators) > 0 && validators[0] != nil {
				if err := validators[0](items[idx]); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
			}
			if err := saveJSONFile(path, items); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if afterSave != nil {
				if err := afterSave(); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
			}
			appendAuditLog(auditTypeForJSONItem(items[idx]), id, action+"d", auditMetaForJSONItem(items[idx]))
			writeJSON(w, http.StatusOK, true)
			return
		}
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, items[idx])
	case http.MethodPut:
		next := items[idx]
		if err := json.NewDecoder(r.Body).Decode(&next); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		preserveJSONBackedItemFields(any(&next), any(items[idx]))
		setNPMItemID(any(&next), id)
		stamp(&next)
		if len(validators) > 0 && validators[0] != nil {
			if err := validators[0](next); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		items[idx] = next
		if err := saveJSONFile(path, items); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if afterSave != nil {
			if err := afterSave(); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		finalizeJSONBackedItem(any(&next))
		appendAuditLog(auditTypeForJSONItem(next), id, "updated", auditMetaForJSONItem(next))
		writeJSON(w, http.StatusOK, next)
	case http.MethodDelete:
		deleted := items[idx]
		items = append(items[:idx], items[idx+1:]...)
		if err := saveJSONFile(path, items); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if afterSave != nil {
			if err := afterSave(); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		appendAuditLog(auditTypeForJSONItem(deleted), id, "deleted", auditMetaForJSONItem(deleted))
		writeJSON(w, http.StatusOK, true)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func parseNPMItemPath(w http.ResponseWriter, r *http.Request, prefix string) (int, string, bool) {
	path := prefix
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return 0, "", false
	}
	id, err := strconv.Atoi(parts[0])
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return 0, "", false
	}
	action := ""
	if len(parts) > 1 {
		action = parts[1]
	}
	return id, action, true
}

func getNPMItemID(item any) int {
	switch v := item.(type) {
	case npmStream:
		return v.ID
	case npmAccessList:
		return v.ID
	case npmDynamicDNS:
		return v.ID
	case npmDomainMonitor:
		return v.ID
	case npmWakeDevice:
		return v.ID
	case ErrorResponseTemplate:
		return v.ID
	}
	return 0
}

func setNPMItemID(item any, id int) {
	switch v := item.(type) {
	case *npmStream:
		v.ID = id
	case *npmAccessList:
		v.ID = id
	case *npmDynamicDNS:
		v.ID = id
	case *npmDomainMonitor:
		v.ID = id
	case *npmWakeDevice:
		v.ID = id
	case *ErrorResponseTemplate:
		v.ID = id
	}
}

func setNPMItemEnabled(item any, enabled bool) {
	switch v := item.(type) {
	case *npmStream:
		v.Enabled = enabled
	case *npmDynamicDNS:
		v.Enabled = enabled
	case *npmDomainMonitor:
		v.Enabled = enabled
	case *npmWakeDevice:
		v.Enabled = enabled
	case *ErrorResponseTemplate:
		v.Enabled = enabled
	}
}

func finalizeJSONBackedItem(item any) {
	switch v := item.(type) {
	case *npmDynamicDNS:
		if creds, err := loadCredentials(); err == nil {
			v.DNSProvider = effectiveDynamicDNSProvider(*v, creds)
		}
	}
}

func preserveJSONBackedItemFields(next any, previous any) {
	switch item := next.(type) {
	case *npmAccessList:
		if old, ok := previous.(npmAccessList); ok {
			preserveAccessListPasswords(item, old)
		}
	}
}

func preserveAccessListPasswords(next *npmAccessList, previous npmAccessList) {
	passwords := map[string]string{}
	for _, item := range previous.Items {
		username := strings.TrimSpace(item.Username)
		if username == "" || item.Password == "" {
			continue
		}
		passwords[username] = item.Password
	}
	for i := range next.Items {
		username := strings.TrimSpace(next.Items[i].Username)
		if username == "" || strings.TrimSpace(next.Items[i].Password) != "" {
			continue
		}
		if password, ok := passwords[username]; ok {
			next.Items[i].Password = password
		}
	}
}

func stampNPMStream(item *npmStream, fallback string, touchModified bool) {
	stampCreatedModified(&item.CreatedOn, &item.ModifiedOn, fallback, touchModified)
	item.OwnerUserID = 1
	if item.Meta == nil {
		item.Meta = map[string]any{}
	}
	if !item.TCPForwarding && !item.UDPForwarding {
		item.TCPForwarding = true
	}
	item.Owner = localNPMUser
}

func stampNPMDynamicDNS(item *npmDynamicDNS, fallback string, touchModified bool) {
	stampCreatedModified(&item.CreatedOn, &item.ModifiedOn, fallback, touchModified)
	item.OwnerUserID = 1
	if item.Meta == nil {
		item.Meta = map[string]any{}
	}
	item.DomainNames = dynamicDNSDomains(item.DomainNames)
	if !item.IPv4 && !item.IPv6 {
		item.IPv4 = true
	}
	if strings.TrimSpace(item.CheckInterval) == "" {
		item.CheckInterval = "5m"
	}
	item.IPServiceURL = normalizeDynamicDNSIPServiceURL(item.IPServiceURL)
	item.Owner = localNPMUser
}

func stampNPMDomainMonitor(item *npmDomainMonitor, fallback string, touchModified bool) {
	stampCreatedModified(&item.CreatedOn, &item.ModifiedOn, fallback, touchModified)
	item.OwnerUserID = 1
	if item.Meta == nil {
		item.Meta = map[string]any{}
	}
	normalizeDomainMonitorIssuerMeta(item.Meta)
	item.DomainNames = domainMonitorDomains(item.DomainNames)
	item.Resolvers = uniqueSortedStrings(item.Resolvers)
	item.RegistrarProvider = effectiveDomainMonitorRegistrarProvider(*item)
	if strings.TrimSpace(item.CheckInterval) == "" {
		item.CheckInterval = "24h"
	}
	if item.ThresholdDays <= 0 {
		item.ThresholdDays = 30
	}
	item.Owner = localNPMUser
}

func stampNPMWakeDevice(item *npmWakeDevice, fallback string, touchModified bool) {
	stampCreatedModified(&item.CreatedOn, &item.ModifiedOn, fallback, touchModified)
	item.OwnerUserID = 1
	if item.Meta == nil {
		item.Meta = map[string]any{}
	}
	item.Name = strings.TrimSpace(item.Name)
	item.MACAddress = normalizeWakeMAC(item.MACAddress)
	item.BroadcastAddress = defaultString(strings.TrimSpace(item.BroadcastAddress), "255.255.255.255")
	if item.Port == 0 {
		item.Port = 9
	}
	item.SecureOn = normalizeWakeMAC(item.SecureOn)
	item.Host = strings.TrimSpace(item.Host)
	item.Description = strings.TrimSpace(item.Description)
	item.Owner = localNPMUser
}

func normalizeDomainMonitorIssuerMeta(meta map[string]any) {
	normalizeIssuerValue := func(container map[string]any, keys ...string) {
		for _, key := range keys {
			value, ok := container[key].(string)
			if !ok {
				continue
			}
			if label := readableCertificateIssuerLabel(value); label != value {
				container[key] = label
			}
		}
	}
	normalizeIssuerValue(meta, "ssl_issuer", "sslIssuer")
	switch results := meta["results"].(type) {
	case []any:
		for _, item := range results {
			if row, ok := item.(map[string]any); ok {
				normalizeIssuerValue(row, "ssl_issuer", "sslIssuer")
			}
		}
	case []domainMonitorResult:
		for i := range results {
			results[i].SSLIssuer = readableCertificateIssuerLabel(results[i].SSLIssuer)
		}
		meta["results"] = results
	}
}

func stampNPMAccessList(item *npmAccessList, fallback string, touchModified bool) {
	stampCreatedModified(&item.CreatedOn, &item.ModifiedOn, fallback, touchModified)
	item.OwnerUserID = 1
	if item.Meta == nil {
		item.Meta = map[string]any{}
	}
	if item.Items == nil {
		item.Items = []npmAccessListItem{}
	}
	if item.Clients == nil {
		item.Clients = []npmAccessClient{}
	}
	item.Owner = localNPMUser
	authItems := item.Items[:0]
	for i := range item.Items {
		item.Items[i].Username = strings.TrimSpace(item.Items[i].Username)
		if item.Items[i].Username == "" || strings.TrimSpace(item.Items[i].Password) == "" {
			continue
		}
		if hash, err := accessBasicAuthPasswordHash(item.Items[i].Password); err == nil {
			item.Items[i].Password = hash
		}
		item.Items[i].ID = len(authItems) + 1
		item.Items[i].AccessListID = item.ID
		authItems = append(authItems, item.Items[i])
	}
	item.Items = authItems
	clients := item.Clients[:0]
	for i := range item.Clients {
		item.Clients[i].Address = strings.TrimSpace(item.Clients[i].Address)
		item.Clients[i].Directive = strings.ToLower(strings.TrimSpace(item.Clients[i].Directive))
		if item.Clients[i].Address == "" {
			continue
		}
		item.Clients[i].ID = len(clients) + 1
		item.Clients[i].AccessListID = item.ID
		clients = append(clients, item.Clients[i])
	}
	item.Clients = clients
}

func stampErrorResponseTemplate(item *ErrorResponseTemplate, fallback string, touchModified bool) {
	stampCreatedModified(&item.CreatedOn, &item.ModifiedOn, fallback, touchModified)
	item.OwnerUserID = 1
	item.Name = strings.TrimSpace(item.Name)
	item.Description = strings.TrimSpace(item.Description)
	if item.Meta == nil {
		item.Meta = map[string]any{}
	}
	if strings.TrimSpace(item.StaticRoot) == "" {
		item.StaticRoot = defaultErrorResponseStaticRoot(item)
	} else {
		item.StaticRoot = normalizeErrorResponseStaticRoot(item.StaticRoot)
	}
	for i := range item.Rules {
		item.Rules[i] = normalizeErrorResponseRule(item.Rules[i], i+1)
	}
	if item.Rules == nil {
		item.Rules = []ErrorResponseRule{}
	}
	item.Owner = localNPMUser
}

func stampHeaderPolicyTemplate(item *HeaderPolicyTemplate, fallback string, touchModified bool) {
	stampCreatedModified(&item.CreatedOn, &item.ModifiedOn, fallback, touchModified)
	item.OwnerUserID = 1
	item.Name = strings.TrimSpace(item.Name)
	item.Description = strings.TrimSpace(item.Description)
	item.Category = strings.ToLower(strings.TrimSpace(item.Category))
	item.Headers = normalizeProxyHeaderRules(item.Headers)
	if item.Headers == nil {
		item.Headers = []ProxyHeaderRule{}
	}
	if item.Meta == nil {
		item.Meta = map[string]any{}
	}
	item.Owner = localNPMUser
}

func siteAuditMeta(s Site) map[string]any {
	return map[string]any{
		"name":             s.Name,
		"domainNames":      splitDomains(s.Domain),
		"kind":             defaultString(s.Kind, "proxy"),
		"backend":          s.Backend,
		"root_path":        s.RootPath,
		"redirect_url":     s.RedirectURL,
		"accessListID":     s.AccessListID,
		"errorTemplateID":  s.ErrorHandling.TemplateID,
		"policyTemplateID": s.Response.PolicyTemplateID,
		"wafEnabled":       s.WAF.Enabled,
		"wafMode":          normalizeWAFConfig(s.WAF).Mode,
	}
}

func auditTypeForJSONItem(item any) string {
	switch item.(type) {
	case npmStream:
		return "stream"
	case npmDynamicDNS:
		return "dynamic-dns"
	case npmDomainMonitor:
		return "domain-monitor"
	case npmWakeDevice:
		return "wake-device"
	case npmAccessList:
		return "access-list"
	case ErrorResponseTemplate:
		return "error-response-template"
	case HeaderPolicyTemplate:
		return "header-policy-template"
	default:
		return "system"
	}
}

func auditMetaForJSONItem(item any) map[string]any {
	switch v := item.(type) {
	case npmStream:
		return map[string]any{"incomingPort": v.IncomingPort, "forwardingHost": v.ForwardingHost, "forwardingPort": v.ForwardingPort}
	case npmDynamicDNS:
		return map[string]any{"name": v.Name, "domainNames": v.DomainNames, "credentialId": v.CredentialID}
	case npmDomainMonitor:
		return map[string]any{"name": v.Name, "domainNames": v.DomainNames, "status": metaString(v.Meta, "status")}
	case npmWakeDevice:
		return map[string]any{"name": v.Name, "macAddress": v.MACAddress, "host": v.Host}
	case npmAccessList:
		return map[string]any{"name": v.Name}
	case ErrorResponseTemplate:
		return map[string]any{"name": v.Name, "rules": len(v.Rules)}
	case HeaderPolicyTemplate:
		return map[string]any{"name": v.Name, "headers": len(v.Headers), "builtin": v.Builtin}
	default:
		return map[string]any{}
	}
}

func npmCertificateByID(id int) (npmCertificate, bool) {
	for _, c := range npmCertificates() {
		if c.ID == id {
			return c, true
		}
	}
	return npmCertificate{}, false
}

func loadCustomCertRecords() ([]customCertRecord, error) {
	items := []customCertRecord{}
	if err := loadJSONFile(customCertMeta, &items); err != nil {
		return nil, err
	}
	return items, nil
}

func mustLoadCustomCertRecords() []customCertRecord {
	items, err := loadCustomCertRecords()
	if err != nil {
		return []customCertRecord{}
	}
	return items
}

func customCertToNPM(rec customCertRecord) npmCertificate {
	createdOn := strings.TrimSpace(rec.CreatedOn)
	if createdOn == "" {
		createdOn = timestampFromFile(customCertMeta)
	}
	modifiedOn := strings.TrimSpace(rec.ModifiedOn)
	if modifiedOn == "" {
		modifiedOn = createdOn
	}
	return npmCertificate{
		ID:          rec.ID,
		CreatedOn:   createdOn,
		ModifiedOn:  modifiedOn,
		OwnerUserID: 1,
		Provider:    "other",
		NiceName:    rec.Name,
		DomainNames: rec.DomainNames,
		ExpiresOn:   time.Now().Add(365 * 24 * time.Hour).Format(time.RFC3339),
		Meta:        rec.Meta,
		Owner:       localNPMUser,
	}
}

func issuedWildcardCoversDomain(domain string, sanMap map[string]certSAN) bool {
	domain = certDomainName(domain)
	if domain == "" || strings.HasPrefix(domain, "*.") {
		return false
	}
	for candidate := range sanMap {
		if strings.HasPrefix(candidate, "*.") && certCoversHost(candidate, domain) {
			return true
		}
	}
	return false
}

func certOverviewRows() []CertOverview {
	creds, _ := loadCredentials()
	sanMap := scanIssuedCerts()
	sites, _ := readAllSites()
	requestConfigs := loadCertificateRequestConfigs(creds)
	out := []CertOverview{}
	seen := map[string]int{}
	addRow := func(domain string, linkedSite string, signMethod string, credID string, issuerCfg IssuerConfig, lastErr string, lastErrAt time.Time, createdOn string, modifiedOn string) {
		lastErr, lastErrAt = visibleCertError(lastErr, lastErrAt)
		disabled := false
		if strings.HasPrefix(signMethod, "disabled:") {
			disabled = true
			signMethod = strings.TrimPrefix(signMethod, "disabled:")
		}
		domain = certDomainName(domain)
		if domain == "" {
			return
		}
		key := strings.ToLower(domain)
		info, issued := sanMap[key]
		if !issued {
			return
		}
		lastErr = ""
		lastErrAt = time.Time{}
		if idx, ok := seen[key]; ok {
			if disabled && len(out[idx].LinkedSites) == 0 {
				out[idx].Status = "disabled"
			}
			if linkedSite != "" {
				out[idx].LinkedSites = append(out[idx].LinkedSites, linkedSite)
			}
			if out[idx].CredentialID == "" && credID != "" {
				out[idx].CredentialID = credID
				out[idx].SignMethod = signMethod
				out[idx].IssuerConfig = issuerCfg
				if cred, ok := findCredential(credID, creds); ok {
					out[idx].CredentialName = cred.Name
				}
			}
			return
		}
		if issuerCfg.Provider == "" || issuerCfg.Provider == "auto" {
			issuerCfg.Provider = info.Provider
			if saved, ok := loadSavedIssuerConfig(issuerCfg.Provider); ok {
				issuerCfg = saved
			}
		}
		ov := CertOverview{Domain: domain, CreatedOn: createdOn, ModifiedOn: modifiedOn, IsWildcard: strings.HasPrefix(domain, "*."), Provider: defaultString(issuerCfg.Provider, "auto"), SignMethod: signMethod, CredentialID: credID, LastError: lastErr, LastErrorAt: lastErrAt, IssuerConfig: issuerCfg}
		if linkedSite != "" {
			ov.LinkedSites = []string{linkedSite}
		}
		if cred, ok := findCredential(credID, creds); ok {
			ov.CredentialName = cred.Name
		}
		ov.Issued = true
		ov.Issuer = info.Issuer
		ov.NotAfter = info.NotAfter
		if ov.CreatedOn == "" && !info.NotBefore.IsZero() {
			ov.CreatedOn = localTimestamp(info.NotBefore)
		}
		if ov.ModifiedOn == "" && !info.NotAfter.IsZero() {
			ov.ModifiedOn = localTimestamp(info.NotAfter)
		}
		ov.DaysLeft = int(time.Until(info.NotAfter).Hours() / 24)
		switch {
		case disabled:
			ov.Status = "disabled"
		case ov.DaysLeft <= 0:
			ov.Status = "expired"
		case ov.DaysLeft <= 30:
			ov.Status = "expiring"
		default:
			ov.Status = "issued"
		}
		seen[key] = len(out)
		out = append(out, ov)
	}
	addRequestRow := func(domain string, linkedSite string, signMethod string, credID string, issuerCfg IssuerConfig, disabled bool, lastErr string, lastErrAt time.Time, createdOn string, modifiedOn string) {
		lastErr, lastErrAt = visibleCertError(lastErr, lastErrAt)
		domain = certDomainName(domain)
		if domain == "" {
			return
		}
		key := strings.ToLower(domain)
		if _, ok := seen[key]; ok {
			return
		}
		status := "pending"
		if lastErr != "" {
			status = "failed"
		}
		ov := CertOverview{
			Domain:       domain,
			CreatedOn:    createdOn,
			ModifiedOn:   modifiedOn,
			IsWildcard:   strings.HasPrefix(domain, "*."),
			Status:       status,
			Provider:     defaultString(issuerCfg.Provider, "auto"),
			SignMethod:   signMethod,
			CredentialID: credID,
			LastError:    lastErr,
			LastErrorAt:  lastErrAt,
			IssuerConfig: issuerCfg,
		}
		if disabled {
			ov.Status = "disabled"
		}
		if linkedSite != "" {
			ov.LinkedSites = []string{linkedSite}
		}
		if cred, ok := findCredential(credID, creds); ok {
			ov.CredentialName = cred.Name
		}
		seen[key] = len(out)
		out = append(out, ov)
	}
	for _, s := range sites {
		if s.NoTLS {
			continue
		}
		if s.CustomCertFile != "" || s.CustomKeyFile != "" {
			continue
		}
		method := "HTTP-01"
		if s.ChallengePref == "dns" || s.Wildcard {
			method = "DNS-01"
		}
		for _, d := range certificateOverviewDomainsForSite(s) {
			rowDomain := d
			rowMethod := method
			rowCredentialID := s.CredentialID
			rowIssuer := s.Issuer
			rowLastError := s.LastError
			rowLastErrorAt := s.LastErrorAt
			if binding, ok := certificateBindingForDomain(s.CertificateBindings, d); ok {
				if binding.LastError != "" {
					rowLastError = binding.LastError
					rowLastErrorAt = binding.LastErrorAt
				}
				if binding.Mode == "selected" {
					if cfg, ok := selectedBindingCertificateConfigFromRows(binding, out, sanMap); ok {
						rowDomain = cfg.Domain
						rowMethod = "HTTP-01"
						if cfg.ChallengePref == "dns" {
							rowMethod = "DNS-01"
						}
						rowCredentialID = cfg.CredentialID
						rowIssuer = cfg.Issuer
					} else if cfg, ok := certificateConfigFromBinding(binding); ok {
						rowMethod = "HTTP-01"
						if cfg.ChallengePref == "dns" {
							rowMethod = "DNS-01"
						}
						rowCredentialID = cfg.CredentialID
						rowIssuer = cfg.Issuer
					} else if cfg, ok := requestConfigs[binding.CertificateID]; ok {
						rowMethod = defaultString(cfg.SignMethod, rowMethod)
						rowCredentialID = cfg.CredentialID
						rowIssuer = cfg.Issuer
					}
				} else if binding.Mode == "auto" {
					if cfg, ok := requestConfigs[stableID("cert:"+certDomainName(d))]; ok {
						rowMethod = defaultString(cfg.SignMethod, rowMethod)
						rowCredentialID = cfg.CredentialID
						rowIssuer = cfg.Issuer
					}
				}
			}
			if s.Disabled {
				rowMethod = "disabled:" + method
			}
			addRow(rowDomain, s.Name, rowMethod, rowCredentialID, rowIssuer, rowLastError, rowLastErrorAt, s.CreatedOn, s.ModifiedOn)
			addRequestRow(rowDomain, s.Name, rowMethod, rowCredentialID, rowIssuer, s.Disabled, rowLastError, rowLastErrorAt, s.CreatedOn, s.ModifiedOn)
		}
	}
	entries, err := os.ReadDir(sitesDir)
	if err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), metaSuffix) {
				continue
			}
			baseName := strings.TrimSuffix(e.Name(), metaSuffix)
			if !strings.HasPrefix(baseName, managedCertPrefix) {
				continue
			}
			metaPath := filepath.Join(sitesDir, e.Name())
			data, err := os.ReadFile(metaPath)
			if err != nil {
				continue
			}
			var p placeholderMeta
			if json.Unmarshal(data, &p) != nil {
				continue
			}
			p.CreatedOn, p.ModifiedOn = normalizePersistentTimestamps(p.CreatedOn, p.ModifiedOn, metaPath)
			method := "HTTP-01"
			if p.CredentialID != "" || strings.HasPrefix(p.Domain, "*.") {
				method = "DNS-01"
			}
			addRow(p.Domain, "", method, p.CredentialID, p.Issuer, p.LastError, p.LastErrorAt, p.CreatedOn, p.ModifiedOn)
			addRequestRow(p.Domain, "", method, p.CredentialID, p.Issuer, p.Disabled, p.LastError, p.LastErrorAt, p.CreatedOn, p.ModifiedOn)
		}
	}
	for _, cred := range creds {
		if !strings.HasPrefix(cred.Name, "ACME ") {
			continue
		}
		domain := certDomainName(strings.TrimPrefix(cred.Name, "ACME "))
		if domain == "" || !strings.HasPrefix(domain, "*.") {
			continue
		}
		if _, ok := seen[strings.ToLower(domain)]; ok {
			continue
		}
		if _, issued := sanMap[strings.ToLower(domain)]; issued {
			continue
		}
		ov := CertOverview{
			Domain:         domain,
			IsWildcard:     strings.HasPrefix(domain, "*."),
			Status:         "pending",
			Provider:       "auto",
			SignMethod:     "DNS-01",
			CredentialID:   cred.ID,
			CredentialName: cred.Name,
		}
		seen[strings.ToLower(domain)] = len(out)
		out = append(out, ov)
	}
	for domain, info := range sanMap {
		if _, ok := seen[domain]; ok {
			continue
		}
		if issuedWildcardCoversDomain(domain, sanMap) {
			continue
		}
		ov := CertOverview{
			Domain:     domain,
			IsWildcard: strings.HasPrefix(domain, "*."),
			Status:     "issued",
			Issued:     true,
			Provider:   defaultString(info.Provider, "auto"),
			Issuer:     info.Issuer,
			NotAfter:   info.NotAfter,
			DaysLeft:   int(time.Until(info.NotAfter).Hours() / 24),
			SignMethod: "HTTP-01",
		}
		if !info.NotBefore.IsZero() {
			ov.CreatedOn = localTimestamp(info.NotBefore)
			ov.ModifiedOn = ov.CreatedOn
		}
		switch {
		case ov.DaysLeft <= 0:
			ov.Status = "expired"
		case ov.DaysLeft <= 30:
			ov.Status = "expiring"
		}
		seen[domain] = len(out)
		out = append(out, ov)
	}
	return out
}

func certOverviewToNPM(c CertOverview) npmCertificate {
	domain := certDomainName(c.Domain)
	expires := c.NotAfter
	if expires.IsZero() {
		expires = time.Now().Add(90 * 24 * time.Hour)
	}
	createdOn := strings.TrimSpace(c.CreatedOn)
	if createdOn == "" {
		if !c.NotAfter.IsZero() {
			createdOn = localTimestamp(c.NotAfter)
		} else {
			createdOn = seedTimestamp()
		}
	}
	modifiedOn := strings.TrimSpace(c.ModifiedOn)
	if modifiedOn == "" {
		modifiedOn = createdOn
	}
	if c.Status != "failed" {
		c.LastError = ""
		c.LastErrorAt = time.Time{}
	}
	meta := map[string]any{"status": c.Status, "issuer": c.Issuer, "sign_method": c.SignMethod, "credential_id": c.CredentialID, "credential_name": c.CredentialName, "last_error": c.LastError, "last_error_at": c.LastErrorAt}
	meta = mergeMeta(meta, issuerMeta(c.IssuerConfig))
	return npmCertificate{
		ID:          stableID("cert:" + domain),
		CreatedOn:   createdOn,
		ModifiedOn:  modifiedOn,
		OwnerUserID: 1,
		Provider:    defaultString(c.Provider, "auto"),
		NiceName:    domain,
		DomainNames: []string{domain},
		ExpiresOn:   localTimestamp(expires),
		Meta:        meta,
		Owner:       localNPMUser,
	}
}

func loadCertificateRequestConfigs(creds []Credential) map[int]certRequestConfig {
	out := map[int]certRequestConfig{}
	sites, _ := readAllSites()
	for _, s := range sites {
		if s.NoTLS || s.CustomCertFile != "" || s.CustomKeyFile != "" {
			continue
		}
		method := "HTTP-01"
		if s.ChallengePref == "dns" || s.Wildcard {
			method = "DNS-01"
		}
		for _, domain := range certificateOverviewDomainsForSite(s) {
			domain = certDomainName(domain)
			if domain == "" {
				continue
			}
			issuer := s.Issuer
			credID := s.CredentialID
			rowMethod := method
			if binding, ok := certificateBindingForDomain(s.CertificateBindings, domain); ok {
				if cfg, ok := certificateConfigFromBinding(binding); ok {
					issuer = cfg.Issuer
					credID = cfg.CredentialID
					rowMethod = "HTTP-01"
					if cfg.ChallengePref == "dns" {
						rowMethod = "DNS-01"
					}
				} else if inferred, ok := inferRequestConfigFromBinding(s, binding); ok {
					issuer = inferred.Issuer
					credID = inferred.CredentialID
					rowMethod = inferred.SignMethod
				}
			}
			provider := issuer.Provider
			if provider == "" {
				provider = "auto"
			}
			out[stableID("cert:"+domain)] = certRequestConfig{
				Provider:     provider,
				SignMethod:   rowMethod,
				CredentialID: credID,
				Issuer:       issuer,
			}
		}
	}
	for _, cred := range creds {
		if !strings.HasPrefix(cred.Name, "ACME ") {
			continue
		}
		domain := certDomainName(strings.TrimPrefix(cred.Name, "ACME "))
		if domain == "" {
			continue
		}
		issuer := cred.Issuer
		provider := issuer.Provider
		if provider == "" {
			provider = "auto"
		}
		out[stableID("cert:"+domain)] = certRequestConfig{
			Provider:     provider,
			SignMethod:   "DNS-01",
			CredentialID: cred.ID,
			Issuer:       issuer,
		}
	}
	return out
}

func inferRequestConfigFromBinding(s Site, binding CertificateBinding) (certRequestConfig, bool) {
	issuer, ok := inferIssuerFromText(binding.LastError)
	if !ok {
		return certRequestConfig{}, false
	}
	method := "HTTP-01"
	if strings.Contains(binding.LastError, "_acme-challenge") {
		method = "DNS-01"
	}
	credID := firstNonEmpty(binding.CredentialID, s.CredentialID, firstBindingCredentialID(s.CertificateBindings))
	return certRequestConfig{
		Provider:     issuer.Provider,
		SignMethod:   method,
		CredentialID: credID,
		Issuer:       issuer,
	}, true
}

func firstBindingCredentialID(bindings []CertificateBinding) string {
	for _, binding := range bindings {
		if strings.TrimSpace(binding.CredentialID) != "" {
			return binding.CredentialID
		}
	}
	return ""
}

func inferIssuerFromText(text string) (IssuerConfig, bool) {
	switch {
	case strings.Contains(text, "dv.acme-v02.api.pki.goog"):
		if cfg, ok := loadSavedIssuerConfig("google"); ok {
			return cfg, true
		}
		return IssuerConfig{Provider: "google", CADirectory: certificateAuthorities["google"].CADirectory}, true
	case strings.Contains(text, "acme.zerossl.com"):
		if cfg, ok := loadSavedIssuerConfig("zerossl"); ok {
			return cfg, true
		}
		return IssuerConfig{Provider: "zerossl", CADirectory: certificateAuthorities["zerossl"].CADirectory}, true
	case strings.Contains(text, "acme-staging-v02.api.letsencrypt.org"):
		return IssuerConfig{Provider: "letsencrypt-staging", CADirectory: certificateAuthorities["letsencrypt-staging"].CADirectory}, true
	case strings.Contains(text, "acme-v02.api.letsencrypt.org"):
		return IssuerConfig{Provider: "letsencrypt", CADirectory: certificateAuthorities["letsencrypt"].CADirectory}, true
	default:
		return IssuerConfig{}, false
	}
}

func splitBackend(backend string) (string, string, int) {
	scheme := "http"
	rest := strings.TrimSpace(backend)
	if strings.Contains(rest, "://") {
		parts := strings.SplitN(rest, "://", 2)
		scheme = parts[0]
		rest = parts[1]
	}
	// 先剥离路径部分，只保留 host[:port]
	if slash := strings.Index(rest, "/"); slash != -1 {
		rest = rest[:slash]
	}
	host, portText, err := net.SplitHostPort(rest)
	if err == nil {
		port, _ := strconv.Atoi(portText)
		return scheme, host, port
	}
	if strings.Contains(rest, ":") {
		parts := strings.Split(rest, ":")
		port, _ := strconv.Atoi(parts[len(parts)-1])
		return scheme, strings.Join(parts[:len(parts)-1], ":"), port
	}
	if scheme == "https" {
		return scheme, rest, 443
	}
	return scheme, rest, 80
}

func firstDomain(domains []string) string {
	if len(domains) == 0 {
		return "site"
	}
	return certDomainName(domains[0])
}

func uniqueSiteName(domain string) string {
	name := strings.ToLower(regexp.MustCompile(`[^a-zA-Z0-9._-]+`).ReplaceAllString(domain, "-"))
	name = strings.Trim(name, "-.")
	if name == "" {
		name = "site"
	}
	if len(name) > 48 {
		name = name[:48]
	}
	return name
}

func availableSiteName(base string) string {
	base = uniqueSiteName(base)
	for i := 0; i < 1000; i++ {
		name := base
		if i > 0 {
			suffix := fmt.Sprintf("-%d", i+1)
			cutoff := 64 - len(suffix)
			if cutoff > 0 && len(name) > cutoff {
				name = name[:cutoff]
			}
			name += suffix
		}
		if _, err := os.Stat(filepath.Join(sitesDir, name+metaSuffix)); os.IsNotExist(err) {
			return name
		}
	}
	return fmt.Sprintf("%s-%d", base, time.Now().Unix())
}

func stableID(s string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return int(h.Sum32() & 0x7fffffff)
}

func defaultString(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func defaultInt(v, fallback int) int {
	if v == 0 {
		return fallback
	}
	return v
}

type observabilityOverview struct {
	CollectedAt  string                  `json:"collected_at"`
	Available    bool                    `json:"available"`
	Error        string                  `json:"error,omitempty"`
	Reload       observabilityReload     `json:"reload"`
	Traffic      observabilityTraffic    `json:"traffic"`
	Upstreams    []observabilityUpstream `json:"upstreams"`
	Sites        []observabilitySite     `json:"sites"`
	RecentErrors []observabilityLogEvent `json:"recent_errors"`
	ErrorTrend   observabilityErrorTrend `json:"error_trend"`
	// HealthAlerts 是运行时识别出的「主动健康检查持续失败」信号。
	HealthAlerts []observabilityHealthAlert `json:"health_alerts,omitempty"`
	// Warnings 是需要管理员处理的配置/运维问题（可疑健康检查、日志过大等）。
	Warnings         []string `json:"warnings,omitempty"`
	LogFileSizeBytes int64    `json:"log_file_size_bytes,omitempty"`
}

// observabilityHealthAlert 一条健康检查异常告警。
type observabilityHealthAlert struct {
	Target string `json:"target"`
	Count  int    `json:"count"`
	Hint   string `json:"hint"`
}

type observabilityReload struct {
	Successful    bool   `json:"successful"`
	LastSuccessAt string `json:"last_success_at,omitempty"`
}

type observabilityTraffic struct {
	TotalRequests int64            `json:"total_requests"`
	QPS           float64          `json:"qps"`
	InFlight      int64            `json:"in_flight"`
	P95MS         float64          `json:"p95_ms"`
	P95Capped     bool             `json:"p95_capped"`
	StatusClasses map[string]int64 `json:"status_classes"`
	Methods       map[string]int64 `json:"methods"`
}

type observabilityUpstream struct {
	Address string `json:"address"`
	Healthy bool   `json:"healthy"`
	Status  string `json:"status"`
}

type observabilitySite struct {
	ID               int                         `json:"id"`
	Name             string                      `json:"name"`
	Kind             string                      `json:"kind"`
	Domains          []string                    `json:"domains"`
	AccessLogEnabled bool                        `json:"access_log_enabled"`
	Requests         int64                       `json:"requests"`
	P95MS            float64                     `json:"p95_ms"`
	StatusClasses    map[string]int64            `json:"status_classes"`
	Upstreams        []observabilitySiteUpstream `json:"upstreams,omitempty"`
	RecentErrors     []observabilityLogEvent     `json:"recent_errors,omitempty"`
}

type observabilitySiteUpstream struct {
	Address string `json:"address"`
	Status  string `json:"status"`
}

type observabilityLogEvent struct {
	Time     string   `json:"time,omitempty"`
	Level    string   `json:"level"`
	Message  string   `json:"message"`
	Source   string   `json:"source"`
	Sites    []string `json:"sites,omitempty"`
	Host     string   `json:"-"`
	Upstream string   `json:"-"`
}

type observabilityErrorTrend struct {
	Last15M int `json:"last_15m"`
	Last1H  int `json:"last_1h"`
	Last24H int `json:"last_24h"`
}

type prometheusSample struct {
	Name   string
	Labels map[string]string
	Value  float64
}

type caddyRuntimeExclusions struct {
	Servers   map[string]bool
	Upstreams map[string]bool
}

type accessLogObservation struct {
	At              time.Time
	Status          int
	DurationSeconds float64
	Message         string
	Method          string
	URI             string
}

var observabilityRate = struct {
	sync.Mutex
	total       int64
	collectedAt time.Time
	qps         float64
	initialized bool
}{}

func observabilityHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	overview := collectObservabilityOverview(time.Now())
	writeJSON(w, http.StatusOK, overview)
}

func collectObservabilityOverview(now time.Time) observabilityOverview {
	runtimeErrors := readRuntimeLogEvents(0, now, 24*time.Hour)
	overview := observabilityOverview{
		CollectedAt: localTimestamp(now),
		Available:   true,
	}

	metricsText, err := fetchCaddyMetrics()
	if err != nil {
		overview.Available = false
		overview.Error = err.Error()
	} else {
		samples := parsePrometheusText(metricsText)
		applyObservabilityMetrics(&overview, samples, now, fetchCaddyRuntimeExclusions())
	}

	sites, err := readAllSites()
	if err == nil {
		applyUpstreamVerificationStatus(overview.Upstreams, activeHealthCheckUpstreams(sites))
		overview.Sites = buildSiteObservability(sites, upstreamStatusMap(overview.Upstreams))
		runtimeErrors = associateRuntimeLogEvents(runtimeErrors, sites)
	} else if overview.Error == "" {
		overview.Error = err.Error()
	}
	allErrors := mergeObservabilityErrors(runtimeErrors, overview.Sites, now, 24*time.Hour)
	overview.ErrorTrend = buildErrorTrend(allErrors, now)
	overview.RecentErrors = limitObservabilityLogEvents(allErrors, 20)

	// 运行时要能看出「配错」而不只是「不健康」：健康检查持续失败 = 可能路径配错。
	// 阈值来自系统设置，用户可在界面调整。
	overview.HealthAlerts = buildHealthCheckAlerts(runtimeErrors, healthCheckAlertMinCountValue())
	// 配置层面的可疑项（含历史遗留配置，它们不会走保存校验）。
	if len(sites) > 0 {
		overview.Warnings = append(overview.Warnings, siteHealthCheckWarnings(sites)...)
	}
	// 日志体积异常是「错误日志堆积」最直接的后果，一并暴露。
	if size, sizeErr := logFileSizeBytes(); sizeErr == nil {
		overview.LogFileSizeBytes = size
		if size >= effectiveLogSizeWarnBytes() {
			overview.Warnings = append(overview.Warnings, fmt.Sprintf(
				"caddy.log 已达 %.1f MB，建议截断或配置日志轮转，避免磁盘占用与读取开销持续增长",
				float64(size)/(1<<20)))
		}
	}
	return overview
}

func fetchCaddyMetrics() (string, error) {
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(caddyAdmin, "/")+"/metrics", nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("读取运行指标失败: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("运行指标返回 %s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	return string(data), nil
}

func applyObservabilityMetrics(overview *observabilityOverview, samples []prometheusSample, now time.Time, exclusions caddyRuntimeExclusions) {
	statusClasses := emptyStatusClasses()
	methods := map[string]int64{}
	buckets := map[float64]float64{}
	var responseCount float64
	var requestTotal float64
	var inFlight float64
	upstreams := []observabilityUpstream{}
	reload := observabilityReload{}

	for _, sample := range samples {
		if isExcludedMetricServer(sample, exclusions.Servers) {
			continue
		}
		switch sample.Name {
		case "caddy_http_requests_total":
			requestTotal += sample.Value
		case "caddy_http_requests_in_flight":
			inFlight += sample.Value
		case "caddy_http_response_duration_seconds_count":
			count := int64(math.Round(sample.Value))
			responseCount += sample.Value
			addStatusClass(statusClasses, sample.Labels["code"], count)
			if method := strings.ToUpper(strings.TrimSpace(sample.Labels["method"])); method != "" {
				methods[method] += count
			}
		case "caddy_http_response_duration_seconds_bucket":
			le, ok := parsePrometheusBucket(sample.Labels["le"])
			if ok {
				buckets[le] += sample.Value
			}
		case "caddy_reverse_proxy_upstreams_healthy":
			address := strings.TrimSpace(sample.Labels["upstream"])
			if address == "" {
				continue
			}
			if exclusions.Upstreams[normalizeUpstreamAddress(address)] {
				continue
			}
			healthy := sample.Value >= 1
			status := "unhealthy"
			if healthy {
				status = "healthy"
			}
			upstreams = append(upstreams, observabilityUpstream{Address: address, Healthy: healthy, Status: status})
		case "caddy_config_last_reload_successful":
			reload.Successful = sample.Value >= 1
		case "caddy_config_last_reload_success_timestamp_seconds":
			if sample.Value > 0 {
				reload.LastSuccessAt = localTimestamp(time.Unix(int64(sample.Value), 0))
			}
		}
	}

	total := int64(math.Round(math.Max(requestTotal, responseCount)))
	overview.Reload = reload
	overview.Upstreams = mergeObservabilityUpstreams(upstreams)
	p95MS, p95Capped := histogramQuantileMS(0.95, buckets, responseCount)
	overview.Traffic = observabilityTraffic{
		TotalRequests: total,
		QPS:           updateObservabilityQPS(total, now),
		InFlight:      int64(math.Round(inFlight)),
		P95MS:         p95MS,
		P95Capped:     p95Capped,
		StatusClasses: statusClasses,
		Methods:       methods,
	}
}

func isExcludedMetricServer(sample prometheusSample, excludedServers map[string]bool) bool {
	if len(excludedServers) == 0 {
		return false
	}
	switch sample.Name {
	case "caddy_http_requests_total", "caddy_http_requests_in_flight", "caddy_http_response_duration_seconds_count", "caddy_http_response_duration_seconds_bucket":
		return excludedServers[strings.TrimSpace(sample.Labels["server"])]
	default:
		return false
	}
}

func fetchCaddyRuntimeExclusions() caddyRuntimeExclusions {
	out := caddyRuntimeExclusions{Servers: map[string]bool{}, Upstreams: map[string]bool{}}
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(caddyAdmin, "/")+"/config/apps/http/servers", nil)
	if err != nil {
		return out
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return out
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return out
	}
	var servers map[string]struct {
		Listen []string `json:"listen"`
	}
	if err := json.Unmarshal(data, &servers); err != nil {
		return out
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		raw = map[string]any{}
	}
	for name, server := range servers {
		if !isManagementHTTPServer(server.Listen) {
			continue
		}
		out.Servers[name] = true
		if serverRaw, ok := raw[name]; ok {
			for _, upstream := range collectCaddyDials(serverRaw) {
				out.Upstreams[normalizeUpstreamAddress(upstream)] = true
			}
		}
	}
	return out
}

func isManagementHTTPServer(listeners []string) bool {
	for _, listener := range listeners {
		if listenerPort(listener) == "8888" {
			return true
		}
	}
	return false
}

func listenerPort(listener string) string {
	listener = strings.TrimSpace(listener)
	if listener == "" {
		return ""
	}
	if _, port, err := net.SplitHostPort(listener); err == nil {
		return port
	}
	if strings.HasPrefix(listener, ":") {
		return strings.TrimPrefix(listener, ":")
	}
	if idx := strings.LastIndex(listener, ":"); idx >= 0 && idx < len(listener)-1 {
		return listener[idx+1:]
	}
	return ""
}

func collectCaddyDials(value any) []string {
	out := []string{}
	switch v := value.(type) {
	case map[string]any:
		for key, next := range v {
			if key == "dial" {
				if dial := stringFromAny(next); dial != "" {
					out = append(out, dial)
				}
				continue
			}
			out = append(out, collectCaddyDials(next)...)
		}
	case []any:
		for _, next := range v {
			out = append(out, collectCaddyDials(next)...)
		}
	}
	return uniqueSortedStrings(out)
}

func updateObservabilityQPS(total int64, now time.Time) float64 {
	observabilityRate.Lock()
	defer observabilityRate.Unlock()
	if observabilityRate.initialized {
		elapsed := now.Sub(observabilityRate.collectedAt).Seconds()
		if elapsed > 0 && total >= observabilityRate.total {
			observabilityRate.qps = float64(total-observabilityRate.total) / elapsed
		} else {
			observabilityRate.qps = 0
		}
	}
	observabilityRate.total = total
	observabilityRate.collectedAt = now
	observabilityRate.initialized = true
	return roundFloat(observabilityRate.qps, 2)
}

func mergeObservabilityUpstreams(items []observabilityUpstream) []observabilityUpstream {
	byAddress := map[string]observabilityUpstream{}
	for _, item := range items {
		key := strings.TrimSpace(item.Address)
		if key == "" {
			continue
		}
		if existing, ok := byAddress[key]; ok {
			existing.Healthy = existing.Healthy && item.Healthy
			if !existing.Healthy {
				existing.Status = "unhealthy"
			}
			byAddress[key] = existing
			continue
		}
		byAddress[key] = item
	}
	keys := make([]string, 0, len(byAddress))
	for key := range byAddress {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]observabilityUpstream, 0, len(keys))
	for _, key := range keys {
		out = append(out, byAddress[key])
	}
	return out
}

func upstreamStatusMap(items []observabilityUpstream) map[string]string {
	out := map[string]string{}
	for _, item := range items {
		status := item.Status
		if status == "" {
			status = "unknown"
		}
		out[normalizeUpstreamAddress(item.Address)] = status
	}
	return out
}

func applyUpstreamVerificationStatus(items []observabilityUpstream, activelyChecked map[string]bool) {
	for idx := range items {
		if items[idx].Status != "healthy" {
			continue
		}
		if activelyChecked[normalizeUpstreamAddress(items[idx].Address)] {
			continue
		}
		items[idx].Healthy = false
		items[idx].Status = "unknown"
	}
}

func activeHealthCheckUpstreams(sites []Site) map[string]bool {
	out := map[string]bool{}
	for _, site := range sites {
		if site.Disabled || defaultString(site.Kind, "proxy") != "proxy" {
			continue
		}
		if reverseProxyActiveHealthCheckEnabled(site.ReverseProxy.HealthCheck) {
			addObservedUpstreams(out, normalizeProxyUpstreams(site.Upstreams, site.Backend))
		}
		for _, loc := range site.Locations {
			advanced := site.ReverseProxy
			if loc.ReverseProxyMode == "custom" {
				advanced = loc.ReverseProxy
			}
			if !reverseProxyActiveHealthCheckEnabled(advanced.HealthCheck) {
				continue
			}
			fallback := loc.Backend
			if fallback == "" {
				fallback = site.Backend
			}
			addObservedUpstreams(out, normalizeProxyUpstreams(loc.Upstreams, fallback))
		}
	}
	return out
}

func reverseProxyActiveHealthCheckEnabled(cfg ReverseProxyHealthCheckConfig) bool {
	// 用有效路径判断，与渲染侧保持一致：
	// 未填路径时 Caddy 仍会探测 "/"，这类历史配置同样算「已启用主动健康检查」。
	return effectiveHealthCheckURI(cfg) != ""
}

// auditSiteHealthChecks 启动时巡检各站点的主动健康检查配置。
//
// 目的：健康检查一旦配错会持续产生错误日志（例如后端不返回 2xx 时每 30s 一条），
// 但界面上看不出异常。这里把可疑配置直接写进启动日志，让管理员能立刻定位。
// siteHealthCheckWarnings 返回主动健康检查配置的可疑项。
//
// 纯函数，供启动巡检和运行观测页共用：配置生效了却没人知道，
// 是「配错后错误日志堆积几十万条」的根因。
func siteHealthCheckWarnings(sites []Site) []string {
	out := []string{}
	collect := func(site Site, cfg ReverseProxyHealthCheckConfig, scope string) {
		if !cfg.Enabled {
			return
		}
		label := fmt.Sprintf("站点 %s%s", site.Name, scope)
		raw := strings.TrimSpace(cfg.URI)
		if raw == "" {
			out = append(out, fmt.Sprintf(
				"%s 启用了主动健康检查但未填检查路径，Caddy 会使用默认路径 %s；若该路径不返回 2xx 将每 %s 产生一条错误日志",
				label, caddyDefaultHealthURI,
				firstNonEmpty(strings.TrimSpace(cfg.Interval), "30s")))
			return
		}
		if raw == caddyDefaultHealthURI {
			out = append(out, fmt.Sprintf(
				"%s 的主动健康检查路径为 %s，多数后端在根路径返回 404/401，请确认该路径返回 2xx",
				label, caddyDefaultHealthURI))
		}
		if err := validateHealthCheckProbeSafety(cfg, label); err != nil {
			out = append(out, err.Error())
		}
	}
	for _, site := range sites {
		if site.Disabled || defaultString(site.Kind, "proxy") != "proxy" {
			continue
		}
		collect(site, site.ReverseProxy.HealthCheck, "")
		for _, loc := range site.Locations {
			advanced := site.ReverseProxy
			if loc.ReverseProxyMode == "custom" {
				advanced = loc.ReverseProxy
			}
			path := strings.TrimSpace(loc.Path)
			collect(site, advanced.HealthCheck, fmt.Sprintf(" 路径规则 %s", defaultString(path, "/")))
		}
	}
	return out
}

func auditSiteHealthChecks() {
	sites, err := readAllSites()
	if err != nil {
		return
	}
	warnings := siteHealthCheckWarnings(sites)
	for _, warning := range warnings {
		log.Printf("warn: %s", warning)
	}
	if len(warnings) > 0 {
		log.Printf("主动健康检查巡检：%d 项可疑配置，建议用「测试健康检查」确认路径返回 2xx", len(warnings))
	}
}

// logFileSizeWarnBytesOverride 允许测试注入更小的阈值；零值表示未注入。
// 生产环境的阈值来自系统设置（见 settings.go 的 LogSizeWarnMB）。
var logFileSizeWarnBytesOverride int64

// effectiveLogSizeWarnBytes 返回实际生效的日志体积告警阈值（字节）。
func effectiveLogSizeWarnBytes() int64 {
	if logFileSizeWarnBytesOverride > 0 {
		return logFileSizeWarnBytesOverride
	}
	return logSizeWarnBytes()
}

func logFileSizeBytes() (int64, error) {
	info, err := os.Stat(logFile)
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

// warnIfLogFileTooLarge 启动时提示日志体积异常，让管理员能及时截断或加轮转。
func warnIfLogFileTooLarge() {
	size, err := logFileSizeBytes()
	if err != nil || size < effectiveLogSizeWarnBytes() {
		return
	}
	log.Printf("warn: caddy.log 已达 %.1f MB，建议截断（: > %s）并配置日志轮转，"+
		"避免磁盘占用与观测读取开销持续增长", float64(size)/(1<<20), logFile)
}

// healthCheckFailureSignatures 是 Caddy 主动健康检查失败时的日志特征。
// 归一化到小写后做子串匹配。
var healthCheckFailureSignatures = []string{
	"status code out of tolerances",
	"health check failed",
	"healthcheck failed",
	"failed health check",
}

// healthCheckAlertMinCountDefault 是生成告警所需最少失败次数的默认值。
// 运行期实际阈值来自系统设置（见 settings.go 的 healthCheckAlertMinCountValue）。
const healthCheckAlertMinCountDefault = 3

func isHealthCheckFailureMessage(message string) bool {
	lower := strings.ToLower(message)
	for _, sig := range healthCheckFailureSignatures {
		if strings.Contains(lower, sig) {
			return true
		}
	}
	return false
}

// buildHealthCheckAlerts 从最近的运行时日志里识别「主动健康检查持续失败」。
//
// 这类信号通常意味着检查路径配错（例如指向后端不存在的路径）：
// Caddy 会按检查间隔持续探测、持续产生错误日志，而界面上只看得到「上游不健康」。
// 把它单独拎出来，是为了让管理员直接看到「路径可能配错了」这个结论。
func buildHealthCheckAlerts(events []observabilityLogEvent, minCount int) []observabilityHealthAlert {
	counts := map[string]int{}
	order := []string{}
	for _, ev := range events {
		if !isHealthCheckFailureMessage(ev.Message) {
			continue
		}
		target := strings.TrimSpace(ev.Upstream)
		if target == "" {
			target = strings.TrimSpace(ev.Host)
		}
		if target == "" {
			target = "未知上游"
		}
		if counts[target] == 0 {
			order = append(order, target)
		}
		counts[target]++
	}

	out := []observabilityHealthAlert{}
	for _, target := range order {
		if counts[target] < minCount {
			continue
		}
		out = append(out, observabilityHealthAlert{
			Target: target,
			Count:  counts[target],
			Hint: "主动健康检查持续失败，检查路径可能配置错误；" +
				"Caddy 会按检查间隔持续产生错误日志，请用「测试健康检查」确认该路径返回 2xx",
		})
	}
	// 失败次数多的排前面。
	sort.SliceStable(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

func addObservedUpstreams(out map[string]bool, upstreams []ProxyUpstream) {
	for _, upstream := range upstreams {
		address := normalizeUpstreamAddress(proxyUpstreamHostPort(upstream.Backend))
		if address != "" {
			out[address] = true
		}
	}
}

func buildSiteObservability(sites []Site, upstreamStatuses map[string]string) []observabilitySite {
	out := make([]observabilitySite, 0, len(sites))
	for _, site := range sites {
		cfg := normalizeAccessLogConfig(site.AccessLog, site.Name)
		row := observabilitySite{
			ID:               stableID(site.Name),
			Name:             site.Name,
			Kind:             defaultString(site.Kind, "proxy"),
			Domains:          splitDomains(site.Domain),
			AccessLogEnabled: cfg.Enabled,
			StatusClasses:    emptyStatusClasses(),
			Upstreams:        siteObservabilityUpstreams(site, upstreamStatuses),
		}
		if cfg.Enabled {
			if observations, err := readSiteAccessLogObservations(cfg.OutputFile, 1000); err == nil {
				durations := []float64{}
				for _, obs := range observations {
					row.Requests++
					addStatusClass(row.StatusClasses, strconv.Itoa(obs.Status), 1)
					if obs.DurationSeconds > 0 {
						durations = append(durations, obs.DurationSeconds)
					}
					if obs.Status >= 500 {
						row.RecentErrors = append(row.RecentErrors, observabilityLogEvent{
							Time:    observabilityTimestamp(obs.At),
							Level:   "error",
							Message: formatAccessLogErrorMessage(obs),
							Source:  "访问日志",
							Sites:   []string{site.Name},
						})
					}
				}
				row.P95MS = percentileMS(durations, 0.95)
				if len(row.RecentErrors) > 5 {
					row.RecentErrors = row.RecentErrors[len(row.RecentErrors)-5:]
				}
				reverseLogEvents(row.RecentErrors)
			}
		}
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

func siteObservabilityUpstreams(site Site, statuses map[string]string) []observabilitySiteUpstream {
	addresses := []string{}
	if defaultString(site.Kind, "proxy") == "proxy" {
		for _, upstream := range normalizeProxyUpstreams(site.Upstreams, site.Backend) {
			addresses = append(addresses, normalizeUpstreamAddress(proxyUpstreamHostPort(upstream.Backend)))
		}
		for _, loc := range site.Locations {
			fallback := loc.Backend
			if fallback == "" {
				fallback = site.Backend
			}
			for _, upstream := range normalizeProxyUpstreams(loc.Upstreams, fallback) {
				addresses = append(addresses, normalizeUpstreamAddress(proxyUpstreamHostPort(upstream.Backend)))
			}
		}
	}
	addresses = uniqueSortedStrings(addresses)
	out := make([]observabilitySiteUpstream, 0, len(addresses))
	for _, address := range addresses {
		status := statuses[address]
		if status == "" {
			status = "unknown"
		}
		out = append(out, observabilitySiteUpstream{Address: address, Status: status})
	}
	return out
}

func normalizeUpstreamAddress(address string) string {
	address = strings.TrimSpace(address)
	if address == "" {
		return ""
	}
	if strings.Contains(address, "://") {
		address = proxyUpstreamHostPort(address)
	}
	if slash := strings.Index(address, "/"); slash >= 0 {
		address = address[:slash]
	}
	return strings.ToLower(strings.TrimSpace(address))
}

func readSiteAccessLogObservations(caddyPath string, limit int) ([]accessLogObservation, error) {
	lines, err := readSiteAccessLogLines(caddyPath, limit)
	if err != nil {
		return nil, err
	}
	out := make([]accessLogObservation, 0, len(lines))
	for _, line := range lines {
		if obs, ok := parseAccessLogObservation(line); ok {
			out = append(out, obs)
		}
	}
	return out, nil
}

func parseAccessLogObservation(line string) (accessLogObservation, bool) {
	var raw map[string]any
	if json.Unmarshal([]byte(line), &raw) != nil {
		status := firstIntFromText(line)
		if status == 0 {
			return accessLogObservation{}, false
		}
		return accessLogObservation{Status: status, Message: line}, true
	}
	status := intFromAny(raw["status"])
	if status == 0 {
		return accessLogObservation{}, false
	}
	obs := accessLogObservation{
		At:              timeFromAny(raw["ts"]),
		Status:          status,
		DurationSeconds: floatFromAny(raw["duration"]),
		Message:         stringFromAny(raw["msg"]),
	}
	if request, ok := raw["request"].(map[string]any); ok {
		obs.Method = strings.ToUpper(stringFromAny(request["method"]))
		obs.URI = stringFromAny(request["uri"])
	}
	return obs, true
}

func formatAccessLogErrorMessage(obs accessLogObservation) string {
	parts := []string{fmt.Sprintf("HTTP %d", obs.Status)}
	if obs.Method != "" {
		parts = append(parts, obs.Method)
	}
	if obs.URI != "" {
		parts = append(parts, obs.URI)
	}
	message := strings.TrimSpace(obs.Message)
	if message != "" && !strings.EqualFold(message, "handled request") {
		parts = append(parts, message)
	}
	return strings.Join(parts, " ")
}

func readRuntimeLogEvents(limit int, now time.Time, window time.Duration) []observabilityLogEvent {
	// 只扫描日志尾部窗口：caddy.log 可能长达数百 MB，
	// 全量读取并 Split 会让观测页面直接把内存打满。
	lines, err := tailFileLines(logFile, logTailDefaultMaxLines, logTailDefaultMaxBytes)
	if err != nil {
		return []observabilityLogEvent{}
	}
	out := []observabilityLogEvent{}
	for _, line := range lines {
		if ev, ok := parseRuntimeLogEvent(line); ok {
			if !observabilityEventWithinWindow(ev, now, window) {
				continue
			}
			out = append(out, ev)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	reverseLogEvents(out)
	return out
}

func observabilityEventWithinWindow(event observabilityLogEvent, now time.Time, window time.Duration) bool {
	if event.Time == "" {
		return false
	}
	if window <= 0 {
		return true
	}
	at, ok := parseLocalOrRFC3339Time(event.Time)
	if !ok {
		return false
	}
	age := now.Sub(at)
	return age >= 0 && age <= window
}

func parseRuntimeLogEvent(line string) (observabilityLogEvent, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return observabilityLogEvent{}, false
	}
	lower := strings.ToLower(line)
	var raw map[string]any
	if json.Unmarshal([]byte(line), &raw) == nil {
		level := strings.ToLower(strings.TrimSpace(stringFromAny(raw["level"])))
		if level != "error" {
			return observabilityLogEvent{}, false
		}
		msg := stringFromAny(raw["msg"])
		if isLowLevelRuntimeLogMessage(msg) {
			return observabilityLogEvent{}, false
		}
		if errText := stringFromAny(raw["error"]); errText != "" {
			if msg != "" {
				msg += ": " + errText
			} else {
				msg = errText
			}
		}
		if msg == "" {
			msg = line
		}
		if level == "warning" {
			level = "warn"
		}
		source := stringFromAny(raw["logger"])
		if source == "" {
			source = "caddy"
		}
		return observabilityLogEvent{
			Time:     observabilityTimestamp(timeFromAny(raw["ts"])),
			Level:    level,
			Message:  msg,
			Source:   source,
			Host:     runtimeLogRequestHost(raw),
			Upstream: normalizeUpstreamAddress(stringFromAny(raw["upstream"])),
		}, true
	}
	level := ""
	switch {
	case strings.Contains(lower, "level=error"), strings.Contains(lower, "[error]"), strings.Contains(lower, " error "):
		level = "error"
	default:
		return observabilityLogEvent{}, false
	}
	if isLowLevelRuntimeLogMessage(line) {
		return observabilityLogEvent{}, false
	}
	return observabilityLogEvent{Level: level, Message: line, Source: "caddy"}, true
}

func runtimeLogRequestHost(raw map[string]any) string {
	if request, ok := raw["request"].(map[string]any); ok {
		if host := certDomainKey(stringFromAny(request["host"])); host != "" {
			return host
		}
		if headers, ok := request["headers"].(map[string]any); ok {
			if values, ok := headers["Host"].([]any); ok && len(values) > 0 {
				return certDomainKey(stringFromAny(values[0]))
			}
		}
	}
	return certDomainKey(stringFromAny(raw["host"]))
}

func associateRuntimeLogEvents(events []observabilityLogEvent, sites []Site) []observabilityLogEvent {
	upstreamSites := map[string][]string{}
	for _, site := range sites {
		for _, upstream := range siteObservabilityUpstreams(site, nil) {
			upstreamSites[upstream.Address] = append(upstreamSites[upstream.Address], site.Name)
		}
	}
	for upstream, names := range upstreamSites {
		upstreamSites[upstream] = uniqueSortedStrings(names)
	}

	out := make([]observabilityLogEvent, len(events))
	copy(out, events)
	for idx := range out {
		matched := append([]string{}, out[idx].Sites...)
		if out[idx].Host != "" {
			for _, site := range sites {
				if observabilityHostMatchesSite(out[idx].Host, site) {
					matched = append(matched, site.Name)
				}
			}
		}
		if out[idx].Upstream != "" {
			matched = append(matched, upstreamSites[out[idx].Upstream]...)
		}
		message := strings.ToLower(out[idx].Message)
		for upstream, names := range upstreamSites {
			if upstream != "" && strings.Contains(message, strings.ToLower(upstream)) {
				matched = append(matched, names...)
			}
		}
		out[idx].Sites = uniqueSortedStrings(matched)
	}
	return out
}

func observabilityHostMatchesSite(host string, site Site) bool {
	host = certDomainKey(host)
	if host == "" {
		return false
	}
	for _, domain := range splitDomains(site.Domain) {
		domain = certDomainKey(domain)
		if host == domain {
			return true
		}
		if strings.HasPrefix(domain, "*.") && strings.HasSuffix(host, strings.TrimPrefix(domain, "*")) {
			return true
		}
	}
	return false
}

func mergeObservabilityErrors(runtime []observabilityLogEvent, sites []observabilitySite, now time.Time, window time.Duration) []observabilityLogEvent {
	items := append([]observabilityLogEvent{}, runtime...)
	for _, site := range sites {
		items = append(items, site.RecentErrors...)
	}

	seen := map[string]bool{}
	out := make([]observabilityLogEvent, 0, len(items))
	for _, event := range items {
		if !observabilityEventWithinWindow(event, now, window) {
			continue
		}
		event.Sites = uniqueSortedStrings(event.Sites)
		key := event.Time + "\x00" + event.Source + "\x00" + event.Message + "\x00" + strings.Join(event.Sites, ",")
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, event)
	}
	sort.SliceStable(out, func(i, j int) bool {
		left, _ := parseLocalOrRFC3339Time(out[i].Time)
		right, _ := parseLocalOrRFC3339Time(out[j].Time)
		return left.After(right)
	})
	return out
}

func limitObservabilityLogEvents(events []observabilityLogEvent, limit int) []observabilityLogEvent {
	if limit <= 0 || len(events) <= limit {
		return events
	}
	return events[:limit]
}

func isLowLevelRuntimeLogMessage(message string) bool {
	lower := strings.ToLower(strings.TrimSpace(message))
	if lower == "" {
		return false
	}
	return strings.Contains(lower, "caddyfile input is not formatted") ||
		strings.Contains(lower, "run 'caddy fmt") ||
		strings.Contains(lower, "run \"caddy fmt")
}

func buildErrorTrend(events []observabilityLogEvent, now time.Time) observabilityErrorTrend {
	trend := observabilityErrorTrend{}
	for _, event := range events {
		if event.Level != "error" {
			continue
		}
		at, ok := parseLocalOrRFC3339Time(event.Time)
		if !ok {
			continue
		}
		age := now.Sub(at)
		if age < 0 {
			continue
		}
		if age <= 15*time.Minute {
			trend.Last15M++
		}
		if age <= time.Hour {
			trend.Last1H++
		}
		if age <= 24*time.Hour {
			trend.Last24H++
		}
	}
	return trend
}

func parseLocalOrRFC3339Time(value string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05"} {
		if t, err := time.ParseInLocation(layout, value, time.Local); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func parsePrometheusText(text string) []prometheusSample {
	out := []prometheusSample{}
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		if sample, ok := parsePrometheusLine(scanner.Text()); ok {
			out = append(out, sample)
		}
	}
	return out
}

func parsePrometheusLine(line string) (prometheusSample, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return prometheusSample{}, false
	}
	valueStart := strings.LastIndexAny(line, " \t")
	if valueStart <= 0 {
		return prometheusSample{}, false
	}
	head := strings.TrimSpace(line[:valueStart])
	valueText := strings.TrimSpace(line[valueStart:])
	value, err := strconv.ParseFloat(valueText, 64)
	if err != nil {
		return prometheusSample{}, false
	}
	sample := prometheusSample{Labels: map[string]string{}, Value: value}
	if open := strings.Index(head, "{"); open >= 0 {
		close := strings.LastIndex(head, "}")
		if close < open {
			return prometheusSample{}, false
		}
		sample.Name = strings.TrimSpace(head[:open])
		sample.Labels = parsePrometheusLabels(head[open+1 : close])
	} else {
		sample.Name = head
	}
	if sample.Name == "" {
		return prometheusSample{}, false
	}
	return sample, true
}

func parsePrometheusLabels(text string) map[string]string {
	labels := map[string]string{}
	for len(text) > 0 {
		text = strings.TrimLeft(text, " \t,")
		if text == "" {
			break
		}
		eq := strings.Index(text, "=")
		if eq <= 0 {
			break
		}
		key := strings.TrimSpace(text[:eq])
		text = strings.TrimLeft(text[eq+1:], " \t")
		if !strings.HasPrefix(text, "\"") {
			break
		}
		text = text[1:]
		var b strings.Builder
		escaped := false
		i := 0
		for ; i < len(text); i++ {
			ch := text[i]
			if escaped {
				switch ch {
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				default:
					b.WriteByte(ch)
				}
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				break
			}
			b.WriteByte(ch)
		}
		if i >= len(text) {
			break
		}
		labels[key] = b.String()
		text = text[i+1:]
	}
	return labels
}

func parsePrometheusBucket(value string) (float64, bool) {
	value = strings.TrimSpace(value)
	if value == "+Inf" || value == "Inf" {
		return math.Inf(1), true
	}
	out, err := strconv.ParseFloat(value, 64)
	return out, err == nil
}

func histogramQuantileMS(q float64, buckets map[float64]float64, count float64) (float64, bool) {
	if count <= 0 || len(buckets) == 0 {
		return 0, false
	}
	keys := make([]float64, 0, len(buckets))
	for key := range buckets {
		keys = append(keys, key)
	}
	sort.Float64s(keys)
	target := count * q
	previousUpper := 0.0
	previousCount := 0.0
	for _, key := range keys {
		bucketCount := buckets[key]
		if bucketCount >= target {
			if math.IsInf(key, 0) {
				return roundFloat(previousUpper*1000, 2), true
			}
			if bucketCount <= previousCount {
				return roundFloat(key*1000, 2), false
			}
			fraction := (target - previousCount) / (bucketCount - previousCount)
			estimate := previousUpper + (key-previousUpper)*fraction
			return roundFloat(estimate*1000, 2), false
		}
		if !math.IsInf(key, 0) {
			previousUpper = key
			previousCount = bucketCount
		}
	}
	return roundFloat(previousUpper*1000, 2), true
}

func percentileMS(values []float64, q float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sort.Float64s(values)
	idx := int(math.Ceil(float64(len(values))*q)) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(values) {
		idx = len(values) - 1
	}
	return roundFloat(values[idx]*1000, 2)
}

func emptyStatusClasses() map[string]int64 {
	return map[string]int64{"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0}
}

func addStatusClass(classes map[string]int64, code string, count int64) {
	if len(code) < 3 {
		return
	}
	switch code[0] {
	case '2', '3', '4', '5':
		classes[string(code[0])+"xx"] += count
	}
}

func roundFloat(value float64, decimals int) float64 {
	scale := math.Pow10(decimals)
	return math.Round(value*scale) / scale
}

func floatFromAny(value any) float64 {
	switch v := value.(type) {
	case float64:
		return v
	case float32:
		return float64(v)
	case int:
		return float64(v)
	case int64:
		return float64(v)
	case json.Number:
		out, _ := v.Float64()
		return out
	case string:
		out, _ := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return out
	default:
		return 0
	}
}

func intFromAny(value any) int {
	return int(math.Round(floatFromAny(value)))
}

func stringFromAny(value any) string {
	if value == nil {
		return ""
	}
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v)
	default:
		return strings.TrimSpace(fmt.Sprint(v))
	}
}

func timeFromAny(value any) time.Time {
	switch v := value.(type) {
	case float64:
		sec, frac := math.Modf(v)
		return time.Unix(int64(sec), int64(frac*1e9))
	case json.Number:
		f, _ := v.Float64()
		sec, frac := math.Modf(f)
		return time.Unix(int64(sec), int64(frac*1e9))
	case string:
		if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
			return t
		}
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			return t
		}
	}
	return time.Time{}
}

func firstIntFromText(text string) int {
	fields := strings.FieldsFunc(text, func(r rune) bool {
		return r < '0' || r > '9'
	})
	for _, field := range fields {
		if len(field) != 3 {
			continue
		}
		n, err := strconv.Atoi(field)
		if err == nil && n >= 100 && n <= 599 {
			return n
		}
	}
	return 0
}

func reverseLogEvents(items []observabilityLogEvent) {
	for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
		items[i], items[j] = items[j], items[i]
	}
}

func observabilityTimestamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return localTimestamp(t)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func logsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	n := 200
	if s := r.URL.Query().Get("n"); s != "" {
		fmt.Sscanf(s, "%d", &n)
	}
	// 只读取尾部 n 行，不再全量加载整个日志文件。
	lines, err := tailFileLines(logFile, n, logTailDefaultMaxBytes)
	if err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusOK, []string{})
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "[") {
			continue
		}
		lines[i] = fmt.Sprintf("[%s] %s", logLineTimestamp(line), line)
	}
	writeJSON(w, http.StatusOK, lines)
}

func logLineTimestamp(line string) string {
	var ev struct {
		Ts any `json:"ts"`
	}
	if json.Unmarshal([]byte(line), &ev) == nil {
		switch ts := ev.Ts.(type) {
		case float64:
			sec, frac := math.Modf(ts)
			return localTimestamp(time.Unix(int64(sec), int64(frac*1e9)))
		case string:
			if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
				return localTimestamp(t)
			}
		}
	}
	return localTimestamp(time.Now())
}

// ============================================================
// 监听 caddy net log writer 推过来的 TLS 事件，持久化错误到 site JSON
// ============================================================

// listenCaddyLogs 在 127.0.0.1:9002 起 TCP server，接 caddy 的 net log writer。
// Caddyfile 全局块配置 `log cert_events { include tls.obtain http.acme_client; output net 127.0.0.1:9002 { soft_start } }`
// caddy 主动 dial 过来按 JSON Lines 推送，断了会重连（soft_start）。
// 我们按行读 JSON，过滤 cert 事件，写 last_error/last_error_at。
func listenCaddyLogs() {
	ln, err := net.Listen("tcp", certLogListen)
	if err != nil {
		log.Printf("cert log listener: %v", err)
		return
	}
	log.Printf("cert log listener on %s", certLogListen)
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("cert log accept: %v", err)
			time.Sleep(time.Second)
			continue
		}
		go readCertLog(conn)
	}
}

func readCertLog(conn net.Conn) {
	defer conn.Close()
	log.Printf("cert log conn opened from %s", conn.RemoteAddr())
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		handleCertLogLine(scanner.Bytes())
	}
	if err := scanner.Err(); err != nil {
		log.Printf("cert log conn closed with err: %v", err)
	} else {
		log.Printf("cert log conn closed")
	}
}

// handleCertLogLine 解析一行 JSON 日志，按 logger + msg 提取事件。
//
// 关注的事件形态：
//   - tls.obtain msg=certificate obtained successfully     → 清错误
//   - tls.obtain level=error                               → 写错误（msg/error 拼）
//   - http.acme_client msg=challenge failed level=error    → 写错误（problem.detail 优先）
//   - http.acme_client msg=validating authorization        → 写错误（problem.detail）
func handleCertLogLine(line []byte) {
	var ev struct {
		Level      string                 `json:"level"`
		Logger     string                 `json:"logger"`
		Msg        string                 `json:"msg"`
		Identifier string                 `json:"identifier"`
		Error      string                 `json:"error"`
		Problem    map[string]interface{} `json:"problem"`
	}
	if err := json.Unmarshal(line, &ev); err != nil {
		return
	}
	if ev.Identifier == "" {
		return
	}

	// 成功事件
	if ev.Logger == "tls.obtain" && strings.Contains(ev.Msg, "certificate obtained successfully") {
		if err := clearCertError(ev.Identifier); err != nil {
			log.Printf("clear cert error for %s: %v", ev.Identifier, err)
		} else {
			log.Printf("cert obtained: %s", ev.Identifier)
			notifyCertificateRenewed(ev.Identifier)
		}
		return
	}

	// 失败事件
	if ev.Level != "error" {
		return
	}
	var msg string
	switch ev.Logger {
	case "http.acme_client":
		if ev.Problem != nil {
			if detail, ok := ev.Problem["detail"].(string); ok && detail != "" {
				msg = detail
			}
		}
		if msg == "" {
			msg = ev.Error
		}
		if msg == "" {
			msg = ev.Msg
		}
	case "tls.obtain":
		msg = ev.Error
		if msg == "" {
			msg = ev.Msg
		}
	default:
		return
	}
	if msg == "" {
		return
	}
	if isIgnorableCertError(msg) {
		log.Printf("ignore cert cleanup noise for %s: %s", ev.Identifier, msg)
		return
	}
	notifyCertificateRenewFailed(ev.Identifier, msg)
	if err := persistCertError(ev.Identifier, msg, time.Now()); err != nil {
		log.Printf("persist cert error for %s: %v", ev.Identifier, err)
	} else {
		log.Printf("cert error: %s -> %s", ev.Identifier, msg)
	}
}

func isIgnorableCertError(msg string) bool {
	msg = strings.TrimSpace(msg)
	return strings.HasPrefix(msg, "remove ") &&
		strings.Contains(msg, "/locks/issue_cert_") &&
		strings.HasSuffix(msg, ": no such file or directory")
}

func visibleCertError(msg string, at time.Time) (string, time.Time) {
	if isIgnorableCertError(msg) {
		return "", time.Time{}
	}
	return msg, at
}

// persistCertError 把错误写到匹配 identifier 的 site 或 placeholder JSON。
// identifier 可能是精确域名（a.b.com）也可能是通配符（*.b.com）。
func persistCertError(identifier, msg string, at time.Time) error {
	return updateCertMetaForIdentifier(identifier, func(s *Site) bool {
		if setBindingCertError(s, identifier, msg, at) {
			if s.LastError != "" || !s.LastErrorAt.IsZero() {
				s.LastError = ""
				s.LastErrorAt = time.Time{}
			}
			return true
		}
		s.LastError = msg
		s.LastErrorAt = at
		return true
	}, func(p *placeholderMeta) bool {
		p.LastError = msg
		p.LastErrorAt = at
		return true
	})
}

func clearCertError(identifier string) error {
	return updateCertMetaForIdentifier(identifier, func(s *Site) bool {
		if clearBindingCertError(s, identifier) {
			if s.LastError != "" || !s.LastErrorAt.IsZero() {
				s.LastError = ""
				s.LastErrorAt = time.Time{}
			}
			return true
		}
		if s.LastError == "" && s.LastErrorAt.IsZero() {
			return false
		}
		s.LastError = ""
		s.LastErrorAt = time.Time{}
		return true
	}, func(p *placeholderMeta) bool {
		if p.LastError == "" && p.LastErrorAt.IsZero() {
			return false
		}
		p.LastError = ""
		p.LastErrorAt = time.Time{}
		return true
	})
}

func setBindingCertError(s *Site, identifier string, msg string, at time.Time) bool {
	key := certDomainKey(identifier)
	changed := false
	for i := range s.CertificateBindings {
		if certDomainKey(s.CertificateBindings[i].Domain) != key {
			continue
		}
		s.CertificateBindings[i].LastError = msg
		s.CertificateBindings[i].LastErrorAt = at
		changed = true
	}
	return changed
}

func clearBindingCertError(s *Site, identifier string) bool {
	key := certDomainKey(identifier)
	changed := false
	for i := range s.CertificateBindings {
		if certDomainKey(s.CertificateBindings[i].Domain) != key {
			continue
		}
		if s.CertificateBindings[i].LastError == "" && s.CertificateBindings[i].LastErrorAt.IsZero() {
			continue
		}
		s.CertificateBindings[i].LastError = ""
		s.CertificateBindings[i].LastErrorAt = time.Time{}
		changed = true
	}
	return changed
}

func updateCertMetaForIdentifier(identifier string, onSite func(*Site) bool, onPlaceholder func(*placeholderMeta) bool) error {
	id := strings.ToLower(strings.TrimSpace(identifier))
	if id == "" {
		return nil
	}
	entries, err := os.ReadDir(sitesDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), metaSuffix) {
			continue
		}
		path := filepath.Join(sitesDir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		baseName := strings.TrimSuffix(e.Name(), metaSuffix)
		if strings.HasPrefix(baseName, managedCertPrefix) {
			var p placeholderMeta
			if json.Unmarshal(data, &p) != nil {
				continue
			}
			if strings.ToLower(p.Domain) != id {
				continue
			}
			if !onPlaceholder(&p) {
				continue
			}
			out, _ := json.MarshalIndent(p, "", "  ")
			if err := os.WriteFile(path, out, 0644); err != nil {
				return err
			}
			continue
		}
		var s Site
		if json.Unmarshal(data, &s) != nil {
			continue
		}
		matched := false
		for _, d := range splitDomains(s.Domain) {
			if certDomainKey(d) == id {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if !onSite(&s) {
			continue
		}
		out, _ := json.MarshalIndent(s, "", "  ")
		if err := os.WriteFile(path, out, 0644); err != nil {
			return err
		}
	}
	return nil
}

// ============================================================
// 动态 DNS 日志监听
// ============================================================

// listenDDNSLogs 在 127.0.0.1:9003 起 TCP server，接 caddy 的 net log writer。
// Caddyfile 全局块配置 `log ddns_events { include dynamic_dns; output net 127.0.0.1:9003 { soft_start } }`
// caddy 主动 dial 过来按 JSON Lines 推送，断了会重连（soft_start）。
func listenDDNSLogs() {
	ln, err := net.Listen("tcp", ddnsLogListen)
	if err != nil {
		log.Printf("ddns log listener: %v", err)
		return
	}
	log.Printf("ddns log listener on %s", ddnsLogListen)
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("ddns log accept: %v", err)
			time.Sleep(time.Second)
			continue
		}
		go readDDNSLog(conn)
	}
}

func readDDNSLog(conn net.Conn) {
	defer conn.Close()
	log.Printf("ddns log conn opened from %s", conn.RemoteAddr())
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		handleDDNSLogLine(scanner.Bytes())
	}
	if err := scanner.Err(); err != nil {
		log.Printf("ddns log conn closed with err: %v", err)
	} else {
		log.Printf("ddns log conn closed")
	}
}

func runDynamicDNSStatusLoop() {
	time.Sleep(30 * time.Second)
	if err := refreshDynamicDNSStatuses(); err != nil {
		log.Printf("dynamic dns status: %v", err)
	}
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		if err := refreshDynamicDNSStatuses(); err != nil {
			log.Printf("dynamic dns status: %v", err)
		}
	}
}

// handleDDNSLogLine 解析一行 JSON 日志，按 logger + msg 提取动态 DNS 事件。
//
// 关注的事件形态：
//   - dynamic_dns msg="finished updating DNS" → 清错误（成功更新）
//   - dynamic_dns msg="no IP address change; no update needed" → 清错误（检查正常）
//   - dynamic_dns level=error → 写错误（DNS 查询失败、更新失败等）
func handleDDNSLogLine(line []byte) {
	var ev struct {
		Level  string `json:"level"`
		Logger string `json:"logger"`
		Msg    string `json:"msg"`
		Error  string `json:"error"`
	}
	if err := json.Unmarshal(line, &ev); err != nil {
		return
	}
	if ev.Logger != "dynamic_dns" {
		return
	}

	// 成功事件：IP 更新成功，或检查成功但 IP 没变化。
	if ev.Level != "error" && ddnsSuccessMessage(ev.Msg) {
		if err := refreshDynamicDNSStatuses(); err != nil {
			log.Printf("refresh ddns status: %v", err)
		} else {
			log.Printf("ddns status refreshed")
		}
		return
	}

	// 失败事件
	if ev.Level != "error" {
		return
	}
	msg := ev.Error
	if msg == "" {
		msg = ev.Msg
	}
	if msg == "" {
		return
	}

	// caddy-dynamicdns 的错误日志格式为 "domain X not found" 等，
	// 域名嵌入在 error 字段中，尝试从中提取域名
	domain := extractDDNSDomain(msg)
	if domain != "" {
		if err := persistDDNSError(domain, msg, time.Now()); err != nil {
			log.Printf("persist ddns error for %s: %v", domain, err)
		} else {
			log.Printf("ddns error: %s -> %s", domain, msg)
		}
	} else {
		// 无具体域名 → 写到所有启用的 DDNS 条目
		if err := persistDDNSErrorAll(msg, time.Now()); err != nil {
			log.Printf("persist ddns error (all): %v", err)
		}
	}
}

func ddnsSuccessMessage(msg string) bool {
	msg = strings.ToLower(strings.TrimSpace(msg))
	return strings.Contains(msg, "finished updating dns") ||
		strings.Contains(msg, "no ip address change") ||
		strings.Contains(msg, "updated ip address")
}

func refreshDynamicDNSStatuses() error {
	items, err := loadNPMDynamicDNS()
	if err != nil {
		return err
	}
	creds, err := loadCredentials()
	if err != nil {
		return err
	}
	changed := false
	now := time.Now()
	cache := map[string][]string{}
	for i := range items {
		if items[i].Meta == nil {
			items[i].Meta = map[string]any{}
		}
		if !items[i].Enabled {
			if dynamicDNSClearStatusError(&items[i]) {
				changed = true
			}
			continue
		}
		errText, meta := checkDynamicDNSItemStatus(items[i], creds, cache)
		for key, value := range meta {
			items[i].Meta[key] = value
		}
		if errText == "" {
			if dynamicDNSClearStatusError(&items[i]) {
				changed = true
			}
			items[i].Meta["last_checked"] = now.Format(time.RFC3339)
			changed = true
			continue
		}
		if metaString(items[i].Meta, "last_error", "lastError") != errText {
			changed = true
		}
		items[i].Meta["last_error"] = errText
		items[i].Meta["last_error_at"] = now.Format(time.RFC3339)
		items[i].Meta["last_checked"] = now.Format(time.RFC3339)
		changed = true
	}
	if !changed {
		return nil
	}
	return saveJSONFile(dynamicDNSPath, items)
}

func dynamicDNSClearStatusError(item *npmDynamicDNS) bool {
	if item.Meta == nil {
		return false
	}
	changed := false
	for _, key := range []string{"last_error", "lastError", "last_error_at", "lastErrorAt"} {
		if _, ok := item.Meta[key]; ok {
			delete(item.Meta, key)
			changed = true
		}
	}
	return changed
}

func checkDynamicDNSItemStatus(item npmDynamicDNS, creds []Credential, publicIPCache map[string][]string) (string, map[string]any) {
	meta := map[string]any{}
	wantIPv4 := item.IPv4
	wantIPv6 := item.IPv6
	if !wantIPv4 && !wantIPv6 {
		wantIPv4 = true
	}
	meta["dns_provider"] = effectiveDynamicDNSProvider(item, creds)
	cred, err := dynamicDNSCredentialForItem(item, creds)
	if err != nil {
		return err.Error(), meta
	}
	publicIPs, err := currentPublicIPs(wantIPv4, wantIPv6, item.IPServiceURL, publicIPCache)
	if err != nil {
		return "获取当前公网 IP 失败: " + err.Error(), meta
	}
	meta["current_ips"] = publicIPs
	missingMessages := []string{}
	resolvedAll := []string{}
	// provider 的分发全部来自 providers.go 注册表：
	//   syncTarget 非空 → 需要 Zone+RR 的 API（阿里云、DNSPod）
	//   syncHost   非空 → 按 FQDN 操作的 API（Cloudflare、Hurricane Electric）
	//   两者都为空      → 退化为 DNS 解析比对
	spec := providerSpecByID(cred.Provider)
	for _, configured := range dynamicDNSDomains(item.DomainNames) {
		providerName := dnsProviderDisplayName(cred.Provider)
		if spec != nil && spec.syncTarget != nil {
			targets, err := dynamicDNSRecordTargets(configured)
			if err != nil {
				missingMessages = append(missingMessages, fmt.Sprintf("%s %s 记录目标解析失败: %v", configured, providerName, err))
				continue
			}
			for _, target := range targets {
				remoteIPs, syncErr := spec.syncTarget(target, cred, publicIPs, wantIPv4, wantIPv6)
				if syncErr != nil {
					missingMessages = append(missingMessages, fmt.Sprintf("%s %s %s: %v", target.Host, providerName, syncErrorLabel(spec), syncErr))
					continue
				}
				resolvedAll = append(resolvedAll, remoteIPs...)
				if len(remoteIPs) == 0 {
					missingMessages = append(missingMessages, fmt.Sprintf("%s %s %s", target.Host, providerName, syncMissingLabel(spec)))
					continue
				}
				if !stringSetsEqual(remoteIPs, publicIPs) {
					missingMessages = append(missingMessages, fmt.Sprintf("%s 远端记录为 %s，当前公网 IP 为 %s", target.Host, strings.Join(remoteIPs, ", "), strings.Join(publicIPs, ", ")))
				}
			}
			continue
		}
		for _, host := range dynamicDNSHostnames(configured) {
			if spec != nil && spec.syncHost != nil {
				remoteIPs, syncErr := spec.syncHost(item, host, cred, publicIPs, wantIPv4, wantIPv6)
				if syncErr != nil {
					missingMessages = append(missingMessages, fmt.Sprintf("%s %s %s: %v", host, providerName, syncErrorLabel(spec), syncErr))
					continue
				}
				resolvedAll = append(resolvedAll, remoteIPs...)
				if len(remoteIPs) == 0 {
					missingMessages = append(missingMessages, fmt.Sprintf("%s %s %s", host, providerName, syncMissingLabel(spec)))
					continue
				}
				continue
			}
			remoteIPs, err := resolveDomainIPsByVersion(host, item.Resolvers, wantIPv4, wantIPv6)
			if err != nil {
				missingMessages = append(missingMessages, fmt.Sprintf("%s 解析失败: %v", host, err))
				continue
			}
			resolvedAll = append(resolvedAll, remoteIPs...)
			if len(remoteIPs) == 0 {
				missingMessages = append(missingMessages, fmt.Sprintf("%s 没有匹配的 A/AAAA 记录", host))
				continue
			}
			if !stringSetsEqual(remoteIPs, publicIPs) {
				missingMessages = append(missingMessages, fmt.Sprintf("%s 远端记录为 %s，当前公网 IP 为 %s", host, strings.Join(remoteIPs, ", "), strings.Join(publicIPs, ", ")))
			}
		}
	}
	meta["resolved_ips"] = uniqueSortedStrings(resolvedAll)
	if len(missingMessages) > 0 {
		return strings.Join(missingMessages, "; "), meta
	}
	return "", meta
}

func syncCloudflareDynamicDNSRecord(host string, cred Credential, publicIPs []string, wantIPv4 bool, wantIPv6 bool) ([]string, error) {
	records, err := cloudflareDNSRecordsForHost(host, cred)
	if err != nil {
		return nil, err
	}
	remoteIPs := []string{}
	for _, record := range records {
		if !dynamicDNSRecordTypeWanted(record.Type, wantIPv4, wantIPv6) {
			continue
		}
		if ip := net.ParseIP(record.Content); ip != nil {
			remoteIPs = append(remoteIPs, ip.String())
		}
		desired := dynamicDNSDesiredIPForRecordType(record.Type, publicIPs)
		if desired == "" || dynamicDNSRecordContentMatches(record.Content, desired) {
			continue
		}
		if err := updateCloudflareDNSRecordContent(record, cred, desired); err != nil {
			return uniqueSortedStrings(remoteIPs), err
		}
		remoteIPs = replaceIPValue(remoteIPs, record.Content, desired)
	}
	return uniqueSortedStrings(remoteIPs), nil
}

// syncHEDynamicDNSRecord 主动同步 Hurricane Electric 的动态 DNS 记录。
// HE 没有 DNS 记录查询 API（libdns/he 同样通过 DNS 解析读取当前值），
// 因此先解析域名当前 A/AAAA 记录，与公网 IP 不一致时通过
// https://dyn.dns.he.net/nic/update 推送更新。解析失败时仍尝试推送，
// 由 HE 端在记录值一致时返回 nochg 兜底。
func syncHEDynamicDNSRecord(host string, cred Credential, publicIPs []string, resolvers []string, wantIPv4 bool, wantIPv6 bool) ([]string, error) {
	if strings.TrimSpace(cred.HEAPIKey) == "" {
		return nil, errors.New("Hurricane Electric API Key 为空")
	}
	remoteIPs, err := resolveDomainIPsByVersion(host, resolvers, wantIPv4, wantIPv6)
	if err != nil {
		remoteIPs = nil
	}
	if stringSetsEqual(remoteIPs, publicIPs) {
		return remoteIPs, nil
	}
	for _, desired := range publicIPs {
		ip := net.ParseIP(desired)
		if ip == nil {
			continue
		}
		if ip.To4() == nil && !wantIPv6 {
			continue
		}
		if ip.To4() != nil && !wantIPv4 {
			continue
		}
		if stringContainsIPValue(remoteIPs, desired) {
			continue
		}
		if err := updateHEDynamicDNSRecord(host, cred, desired); err != nil {
			return remoteIPs, err
		}
		remoteIPs = uniqueSortedStrings(append(remoteIPs, desired))
	}
	return uniqueSortedStrings(remoteIPs), nil
}

func updateHEDynamicDNSRecord(host string, cred Credential, ip string) error {
	params := url.Values{}
	params.Set("hostname", strings.Trim(strings.TrimSpace(host), "."))
	params.Set("password", strings.TrimSpace(cred.HEAPIKey))
	params.Set("myip", strings.TrimSpace(ip))
	client := &http.Client{Timeout: ddnsAPITimeout}
	var lastErr error
	for attempt := 0; attempt <= ddnsAPIMaxRetries; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 2 * time.Second)
		}
		req, err := http.NewRequest(http.MethodPost, heDDNSUpdateURL, strings.NewReader(params.Encode()))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("User-Agent", "my-caddy-ui/1.0")
		res, err := client.Do(req)
		if err != nil {
			// 超时/连接被重置等瞬时网络错误重试一次，其余直接返回。
			lastErr = err
			if isTransientNetworkError(err) && attempt < ddnsAPIMaxRetries {
				continue
			}
			return err
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		res.Body.Close()
		if err != nil {
			lastErr = err
			if isTransientNetworkError(err) && attempt < ddnsAPIMaxRetries {
				continue
			}
			return err
		}
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			return fmt.Errorf("Hurricane Electric API 返回 %s: %s", res.Status, strings.TrimSpace(string(data)))
		}
		return heDDNSResponseError(strings.TrimSpace(string(data)))
	}
	return lastErr
}

// isTransientNetworkError 判断错误是否为可重试的瞬时网络错误
// （超时、连接被拒绝/重置、EOF）。
func isTransientNetworkError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return true
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	return false
}

// heDDNSResponseError 把 HE DDNS 接口的纯文本响应码转换为错误，
// 参考响应码含义：https://dns.he.net/docs.html 与 libdns/he 的实现。
func heDDNSResponseError(body string) error {
	code, _, _ := strings.Cut(body, " ")
	switch code {
	case "good", "nochg":
		return nil
	case "abuse":
		return errors.New("Hurricane Electric 拒绝更新（abuse）：请确认没有重复提交或滥用接口")
	case "badagent":
		return errors.New("Hurricane Electric 拒绝更新（badagent）：请求 User-Agent 无效")
	case "badauth":
		return errors.New("Hurricane Electric 认证失败（badauth）：请检查 API Key")
	case "interval":
		return errors.New("Hurricane Electric 更新过于频繁（interval），请稍后重试")
	case "nohost":
		return errors.New("记录不存在或未启用动态 DNS（nohost），请先在 dns.he.net 对应记录上启用 DDNS")
	case "notfqdn":
		return errors.New("域名不是有效的 FQDN（notfqdn）")
	case "notxt":
		return errors.New("没有可更新的动态 TXT 记录（notxt）")
	default:
		return fmt.Errorf("Hurricane Electric 返回未知响应: %s", body)
	}
}

func stringContainsIPValue(values []string, target string) bool {
	targetIP := net.ParseIP(strings.TrimSpace(target))
	for _, value := range values {
		if targetIP != nil {
			if valueIP := net.ParseIP(strings.TrimSpace(value)); valueIP != nil && valueIP.String() == targetIP.String() {
				return true
			}
			continue
		}
		if strings.TrimSpace(value) == strings.TrimSpace(target) {
			return true
		}
	}
	return false
}

func dynamicDNSRecordContentMatches(current string, desired string) bool {
	currentIP := net.ParseIP(strings.TrimSpace(current))
	desiredIP := net.ParseIP(strings.TrimSpace(desired))
	if currentIP != nil && desiredIP != nil {
		return currentIP.String() == desiredIP.String()
	}
	return strings.TrimSpace(current) == strings.TrimSpace(desired)
}

func dynamicDNSRecordTypeWanted(recordType string, wantIPv4 bool, wantIPv6 bool) bool {
	switch strings.ToUpper(recordType) {
	case "A":
		return wantIPv4
	case "AAAA":
		return wantIPv6
	default:
		return false
	}
}

func dynamicDNSDesiredIPForRecordType(recordType string, publicIPs []string) string {
	for _, value := range publicIPs {
		ip := net.ParseIP(value)
		if ip == nil {
			continue
		}
		if strings.EqualFold(recordType, "A") && ip.To4() != nil {
			return ip.String()
		}
		if strings.EqualFold(recordType, "AAAA") && ip.To4() == nil {
			return ip.String()
		}
	}
	return ""
}

func replaceIPValue(values []string, oldValue string, newValue string) []string {
	oldIP := net.ParseIP(oldValue)
	if oldIP == nil {
		oldValue = strings.TrimSpace(oldValue)
	} else {
		oldValue = oldIP.String()
	}
	newIP := net.ParseIP(newValue)
	if newIP != nil {
		newValue = newIP.String()
	}
	out := []string{}
	replaced := false
	for _, value := range values {
		if value == oldValue && !replaced {
			out = append(out, newValue)
			replaced = true
			continue
		}
		out = append(out, value)
	}
	if !replaced {
		out = append(out, newValue)
	}
	return uniqueSortedStrings(out)
}

func syncAliyunDynamicDNSRecord(target dynamicDNSRecordTarget, cred Credential, publicIPs []string, wantIPv4 bool, wantIPv6 bool) ([]string, error) {
	records, err := aliyunDNSRecordsForTarget(target, cred)
	if err != nil {
		return nil, err
	}
	remoteIPs := []string{}
	for _, record := range records {
		if !dynamicDNSRecordTypeWanted(record.Type, wantIPv4, wantIPv6) {
			continue
		}
		if ip := net.ParseIP(record.Value); ip != nil {
			remoteIPs = append(remoteIPs, ip.String())
		}
		desired := dynamicDNSDesiredIPForRecordType(record.Type, publicIPs)
		if desired == "" || dynamicDNSRecordContentMatches(record.Value, desired) {
			continue
		}
		if err := updateAliyunDNSRecordContent(record, target, cred, desired); err != nil {
			return uniqueSortedStrings(remoteIPs), err
		}
		remoteIPs = replaceIPValue(remoteIPs, record.Value, desired)
	}
	return uniqueSortedStrings(remoteIPs), nil
}

func syncDNSPodDynamicDNSRecord(target dynamicDNSRecordTarget, cred Credential, publicIPs []string, wantIPv4 bool, wantIPv6 bool) ([]string, error) {
	records, resolvedTarget, err := dnspodDNSRecordsForTarget(target, cred)
	if err != nil {
		return nil, err
	}
	remoteIPs := []string{}
	for _, record := range records {
		if !dynamicDNSRecordTypeWanted(record.Type, wantIPv4, wantIPv6) {
			continue
		}
		if ip := net.ParseIP(record.Value); ip != nil {
			remoteIPs = append(remoteIPs, ip.String())
		}
		desired := dynamicDNSDesiredIPForRecordType(record.Type, publicIPs)
		if desired == "" || dynamicDNSRecordContentMatches(record.Value, desired) {
			continue
		}
		if err := updateDNSPodDNSRecordContent(record, resolvedTarget, cred, desired); err != nil {
			return uniqueSortedStrings(remoteIPs), err
		}
		remoteIPs = replaceIPValue(remoteIPs, record.Value, desired)
	}
	return uniqueSortedStrings(remoteIPs), nil
}

func dnspodDNSRecordsForTarget(target dynamicDNSRecordTarget, cred Credential) ([]dnspodDNSRecord, dnspodResolvedRecordTarget, error) {
	resolvedTarget, err := resolveDNSPodRecordTarget(target, cred)
	if err != nil {
		return nil, dnspodResolvedRecordTarget{}, err
	}
	out := []dnspodDNSRecord{}
	const pageSize = 100
	for offset := 0; ; offset += pageSize {
		params := url.Values{}
		params.Set("domain_id", resolvedTarget.DomainID)
		params.Set("sub_domain", resolvedTarget.RR)
		params.Set("offset", strconv.Itoa(offset))
		params.Set("length", strconv.Itoa(pageSize))
		var resp dnspodRecordListResponse
		if err := dnspodAPIRequest("Record.List", params, cred, &resp, map[string]bool{"10": true}); err != nil {
			return nil, resolvedTarget, err
		}
		for _, record := range resp.Records {
			if normalizeDynamicDNSRR(record.Name) != resolvedTarget.RR {
				continue
			}
			if !dynamicDNSRecordTypeWanted(record.Type, true, true) {
				continue
			}
			out = append(out, record)
		}
		if len(resp.Records) < pageSize {
			break
		}
	}
	return out, resolvedTarget, nil
}

func resolveDNSPodRecordTarget(target dynamicDNSRecordTarget, cred Credential) (dnspodResolvedRecordTarget, error) {
	target.Zone = normalizedDomainMonitorHost(target.Zone)
	target.RR = normalizeDynamicDNSRR(target.RR)
	if target.Zone == "" || target.RR == "" {
		return dnspodResolvedRecordTarget{}, errors.New("DNSPod DNS 记录目标为空")
	}
	host := strings.ToLower(strings.Trim(strings.TrimSpace(target.Host), "."))
	if host == "" {
		host = target.Zone
		if target.RR != "@" {
			host = target.RR + "." + target.Zone
		}
	}
	domains, err := dnspodListDomains(cred)
	if err != nil {
		return dnspodResolvedRecordTarget{}, err
	}
	for _, domain := range domains {
		name := normalizedDomainMonitorHost(domain.Name)
		if name == "" || name != target.Zone {
			continue
		}
		if id := strings.TrimSpace(domain.ID.String()); id != "" {
			return dnspodResolvedRecordTarget{DomainID: id, DomainName: name, RR: target.RR, Host: host}, nil
		}
	}
	var best dnspodDomain
	bestName := ""
	for _, domain := range domains {
		name := normalizedDomainMonitorHost(domain.Name)
		if name == "" {
			continue
		}
		if host == name || strings.HasSuffix(host, "."+name) {
			if len(name) > len(bestName) {
				best = domain
				bestName = name
			}
		}
	}
	if bestName == "" || strings.TrimSpace(best.ID.String()) == "" {
		return dnspodResolvedRecordTarget{}, fmt.Errorf("DNSPod 未找到 %s 所属 Zone", host)
	}
	rr := strings.TrimSuffix(host, "."+bestName)
	if rr == host || rr == "" {
		rr = "@"
	}
	rr = normalizeDynamicDNSRR(rr)
	if rr == "" {
		return dnspodResolvedRecordTarget{}, fmt.Errorf("DNSPod 记录名为空: %s", host)
	}
	return dnspodResolvedRecordTarget{DomainID: strings.TrimSpace(best.ID.String()), DomainName: bestName, RR: rr, Host: host}, nil
}

func dnspodListDomains(cred Credential) ([]dnspodDomain, error) {
	if strings.TrimSpace(cred.DNSPodToken) == "" {
		return nil, errors.New("DNSPod API Token 为空")
	}
	out := []dnspodDomain{}
	const pageSize = 100
	for offset := 0; ; offset += pageSize {
		params := url.Values{}
		params.Set("offset", strconv.Itoa(offset))
		params.Set("length", strconv.Itoa(pageSize))
		var resp dnspodDomainListResponse
		if err := dnspodAPIRequest("Domain.List", params, cred, &resp, nil); err != nil {
			return nil, err
		}
		for _, domain := range resp.Domains {
			if normalizedDomainMonitorHost(domain.Name) == "" || strings.TrimSpace(domain.ID.String()) == "" {
				continue
			}
			out = append(out, domain)
		}
		if len(resp.Domains) < pageSize {
			break
		}
	}
	return out, nil
}

func updateDNSPodDNSRecordContent(record dnspodDNSRecord, target dnspodResolvedRecordTarget, cred Credential, content string) error {
	recordID := strings.TrimSpace(record.ID.String())
	if recordID == "" {
		return errors.New("DNSPod DNS 记录缺少记录 ID")
	}
	recordType := strings.ToUpper(strings.TrimSpace(record.Type))
	if recordType == "" {
		return errors.New("DNSPod DNS 记录缺少 Type")
	}
	rr := normalizeDynamicDNSRR(record.Name)
	if rr == "" {
		rr = target.RR
	}
	line := strings.TrimSpace(record.Line)
	if line == "" {
		line = "默认"
	}
	params := url.Values{}
	params.Set("domain_id", target.DomainID)
	params.Set("record_id", recordID)
	params.Set("sub_domain", rr)
	params.Set("record_type", recordType)
	params.Set("record_line", line)
	params.Set("value", content)
	if ttl := strings.TrimSpace(record.TTL.String()); ttl != "" && ttl != "0" {
		params.Set("ttl", ttl)
	}
	var resp dnspodRecordResponse
	return dnspodAPIRequest("Record.Modify", params, cred, &resp, nil)
}

func dnspodAPIRequest(action string, params url.Values, cred Credential, target any, allowedCodes map[string]bool) error {
	if strings.TrimSpace(cred.DNSPodToken) == "" {
		return errors.New("DNSPod API Token 为空")
	}
	if params == nil {
		params = url.Values{}
	}
	params.Set("login_token", strings.TrimSpace(cred.DNSPodToken))
	params.Set("format", "json")
	endpoint := strings.TrimRight(dnspodAPIBaseURL, "/") + "/" + action
	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(params.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "my-caddy-ui/1.0")
	client := &http.Client{Timeout: 8 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("DNSPod API 返回 %s: %s", res.Status, strings.TrimSpace(string(data)))
	}
	var statusResp struct {
		Status dnspodAPIStatus `json:"status"`
	}
	if err := json.Unmarshal(data, &statusResp); err != nil {
		return err
	}
	code := strings.TrimSpace(statusResp.Status.Code.String())
	if code != "" && code != "1" && !allowedCodes[code] {
		if statusResp.Status.Message != "" {
			return fmt.Errorf("DNSPod API 返回失败: %s: %s", code, statusResp.Status.Message)
		}
		return fmt.Errorf("DNSPod API 返回失败: %s", code)
	}
	if target == nil || len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	return json.Unmarshal(data, target)
}

func aliyunDNSRecordsForTarget(target dynamicDNSRecordTarget, cred Credential) ([]aliyunDNSRecord, error) {
	if strings.TrimSpace(cred.AliyunKey) == "" || strings.TrimSpace(cred.AliyunSecret) == "" {
		return nil, errors.New("阿里云 AccessKey ID 或 Secret 为空")
	}
	target.Zone = normalizedDomainMonitorHost(target.Zone)
	target.RR = normalizeDynamicDNSRR(target.RR)
	if target.Zone == "" || target.RR == "" {
		return nil, errors.New("阿里云 DNS 记录目标为空")
	}
	records, err := aliyunDescribeDomainRecords(target.Zone, cred)
	if err != nil {
		return nil, err
	}
	out := []aliyunDNSRecord{}
	for _, record := range records {
		if normalizeDynamicDNSRR(record.RR) != target.RR {
			continue
		}
		if !strings.EqualFold(record.DomainName, target.Zone) && strings.TrimSpace(record.DomainName) != "" {
			continue
		}
		if !dynamicDNSRecordTypeWanted(record.Type, true, true) {
			continue
		}
		out = append(out, record)
	}
	return out, nil
}

func aliyunDescribeDomainRecords(zone string, cred Credential) ([]aliyunDNSRecord, error) {
	out := []aliyunDNSRecord{}
	const pageSize = 500
	for page := 1; ; page++ {
		params := map[string]string{
			"DomainName": zone,
			"PageNumber": strconv.Itoa(page),
			"PageSize":   strconv.Itoa(pageSize),
		}
		var resp aliyunDNSRecordsResponse
		if err := aliyunDNSAPIRequest("DescribeDomainRecords", params, cred, &resp); err != nil {
			return nil, err
		}
		out = append(out, resp.DomainRecord.Records...)
		if resp.TotalCount <= page*pageSize || len(resp.DomainRecord.Records) == 0 {
			break
		}
	}
	return out, nil
}

func updateAliyunDNSRecordContent(record aliyunDNSRecord, target dynamicDNSRecordTarget, cred Credential, content string) error {
	if strings.TrimSpace(record.RecordID) == "" {
		return errors.New("阿里云 DNS 记录缺少 RecordId")
	}
	rr := normalizeDynamicDNSRR(record.RR)
	if rr == "" {
		rr = normalizeDynamicDNSRR(target.RR)
	}
	recordType := strings.ToUpper(strings.TrimSpace(record.Type))
	if recordType == "" {
		return errors.New("阿里云 DNS 记录缺少 Type")
	}
	params := map[string]string{
		"RecordId": record.RecordID,
		"RR":       rr,
		"Type":     recordType,
		"Value":    content,
	}
	if record.TTL > 0 {
		params["TTL"] = strconv.FormatInt(record.TTL, 10)
	}
	if strings.TrimSpace(record.Line) != "" {
		params["Line"] = strings.TrimSpace(record.Line)
	}
	if record.Priority > 0 {
		params["Priority"] = strconv.FormatInt(record.Priority, 10)
	}
	var resp aliyunDNSRecordResponse
	return aliyunDNSAPIRequest("UpdateDomainRecord", params, cred, &resp)
}

func aliyunDNSAPIRequest(action string, params map[string]string, cred Credential, target any) error {
	reqURL, err := aliyunSignedRequestURL(action, params, cred)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodGet, reqURL, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 8 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		if msg := aliyunAPIErrorMessage(data); msg != "" {
			return fmt.Errorf("阿里云 DNS API 返回 %s: %s", res.Status, msg)
		}
		return fmt.Errorf("阿里云 DNS API 返回 %s: %s", res.Status, strings.TrimSpace(string(data)))
	}
	if target == nil || len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, target); err != nil {
		return err
	}
	if msg := aliyunAPIErrorMessage(data); msg != "" {
		return errors.New("阿里云 DNS API 返回失败: " + msg)
	}
	return nil
}

func aliyunSignedRequestURL(action string, params map[string]string, cred Credential) (string, error) {
	reqURL, err := url.Parse(strings.TrimRight(aliyunDNSAPIBaseURL, "/") + "/")
	if err != nil {
		return "", err
	}
	signed := map[string]string{}
	for key, value := range params {
		signed[key] = value
	}
	signed["Action"] = action
	signed["Version"] = "2015-01-09"
	signed["Format"] = "JSON"
	signed["AccessKeyId"] = strings.TrimSpace(cred.AliyunKey)
	signed["SignatureMethod"] = "HMAC-SHA1"
	signed["SignatureVersion"] = "1.0"
	signed["SignatureNonce"] = aliyunSignatureNonce()
	signed["Timestamp"] = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	canonical := aliyunCanonicalQuery(signed)
	stringToSign := "GET&%2F&" + aliyunPercentEncode(canonical)
	mac := hmac.New(sha1.New, []byte(cred.AliyunSecret+"&"))
	_, _ = mac.Write([]byte(stringToSign))
	signed["Signature"] = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	reqURL.RawQuery = aliyunCanonicalQuery(signed)
	return reqURL.String(), nil
}

func aliyunSignatureNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err == nil {
		return hex.EncodeToString(b)
	}
	return strconv.FormatInt(time.Now().UnixNano(), 10)
}

func aliyunCanonicalQuery(params map[string]string) string {
	keys := make([]string, 0, len(params))
	for key := range params {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, aliyunPercentEncode(key)+"="+aliyunPercentEncode(params[key]))
	}
	return strings.Join(parts, "&")
}

func aliyunPercentEncode(value string) string {
	encoded := url.QueryEscape(value)
	encoded = strings.ReplaceAll(encoded, "+", "%20")
	encoded = strings.ReplaceAll(encoded, "*", "%2A")
	encoded = strings.ReplaceAll(encoded, "%7E", "~")
	return encoded
}

func aliyunAPIErrorMessage(data []byte) string {
	var resp struct {
		Code    string `json:"Code"`
		Message string `json:"Message"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return ""
	}
	if strings.TrimSpace(resp.Code) == "" {
		return ""
	}
	if strings.TrimSpace(resp.Message) == "" {
		return resp.Code
	}
	return resp.Code + ": " + resp.Message
}

func cloudflareDNSRecordsForHost(host string, cred Credential) ([]cloudflareDNSRecord, error) {
	if strings.TrimSpace(cred.CFToken) == "" {
		return nil, errors.New("Cloudflare API Token 为空")
	}
	// 通配符记录的名称必须保留 *. 前缀，仅在逐级查找 Zone 时剥离
	queryHost := strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	zoneHost := normalizedDomainMonitorHost(host)
	if zoneHost == "" {
		return nil, errors.New("域名为空")
	}
	labels := strings.Split(zoneHost, ".")
	for i := 0; i <= len(labels)-2; i++ {
		zone := strings.Join(labels[i:], ".")
		records, err := cloudflareListDNSRecords(zone, queryHost, cred.CFToken)
		if err != nil {
			if errors.Is(err, errCloudflareZoneNotFound) {
				continue
			}
			return nil, err
		}
		return records, nil
	}
	return nil, fmt.Errorf("Cloudflare 未找到 %s 所属 Zone", zoneHost)
}

var errCloudflareZoneNotFound = errors.New("cloudflare zone not found")

func cloudflareListDNSRecords(zone string, host string, token string) ([]cloudflareDNSRecord, error) {
	reqURL, err := url.Parse(strings.TrimRight(cloudflareAPIBaseURL, "/") + "/zones")
	if err != nil {
		return nil, err
	}
	q := reqURL.Query()
	q.Set("name", zone)
	q.Set("per_page", "1")
	reqURL.RawQuery = q.Encode()
	var zones cloudflareListResponse
	if err := cloudflareAPIRequest(http.MethodGet, reqURL.String(), token, nil, &zones); err != nil {
		return nil, err
	}
	if len(zones.Result) == 0 {
		return nil, errCloudflareZoneNotFound
	}
	zoneID := zones.Result[0].ID
	if zoneID == "" {
		return nil, fmt.Errorf("Cloudflare Zone %s 未返回 ID", zone)
	}
	out := []cloudflareDNSRecord{}
	for _, recordType := range []string{"A", "AAAA"} {
		recordURL, err := url.Parse(strings.TrimRight(cloudflareAPIBaseURL, "/") + "/zones/" + zoneID + "/dns_records")
		if err != nil {
			return nil, err
		}
		q = recordURL.Query()
		q.Set("name", host)
		q.Set("type", recordType)
		q.Set("per_page", "100")
		recordURL.RawQuery = q.Encode()
		var records cloudflareListResponse
		if err := cloudflareAPIRequest(http.MethodGet, recordURL.String(), token, nil, &records); err != nil {
			return nil, err
		}
		for _, record := range records.Result {
			record.ZoneID = zoneID
			record.Name = strings.ToLower(strings.Trim(strings.TrimSpace(record.Name), "."))
			out = append(out, record)
		}
	}
	return out, nil
}

func updateCloudflareDNSRecordContent(record cloudflareDNSRecord, cred Credential, content string) error {
	if record.ZoneID == "" {
		return errors.New("Cloudflare DNS 记录缺少 Zone ID")
	}
	if record.ID == "" {
		return errors.New("Cloudflare DNS 记录缺少记录 ID")
	}
	endpoint := strings.TrimRight(cloudflareAPIBaseURL, "/") + "/zones/" + record.ZoneID + "/dns_records/" + record.ID
	payload := map[string]any{
		"type":    strings.ToUpper(record.Type),
		"name":    record.Name,
		"content": content,
		"proxied": record.Proxied,
	}
	if record.TTL > 0 {
		payload["ttl"] = record.TTL
	}
	var resp cloudflareRecordResponse
	return cloudflareAPIRequest(http.MethodPatch, endpoint, cred.CFToken, payload, &resp)
}

func cloudflareAPIRequest(method string, endpoint string, token string, payload any, target any) error {
	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, endpoint, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 8 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("Cloudflare API 返回 %s: %s", res.Status, strings.TrimSpace(string(data)))
	}
	if target == nil || len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, target); err != nil {
		return err
	}
	if msg := cloudflareAPIErrorMessage(target); msg != "" {
		return errors.New(msg)
	}
	return nil
}

func cloudflareAPIErrorMessage(target any) string {
	var errs []cloudflareAPIError
	success := true
	switch v := target.(type) {
	case *cloudflareListResponse:
		success = v.Success
		errs = v.Errors
	case *cloudflareRecordResponse:
		success = v.Success
		errs = v.Errors
	}
	if success {
		return ""
	}
	parts := []string{}
	for _, err := range errs {
		if err.Message == "" {
			continue
		}
		if err.Code != 0 {
			parts = append(parts, fmt.Sprintf("%d: %s", err.Code, err.Message))
		} else {
			parts = append(parts, err.Message)
		}
	}
	if len(parts) == 0 {
		return "Cloudflare API 返回失败"
	}
	return "Cloudflare API 返回失败: " + strings.Join(parts, "; ")
}

func currentPublicIPs(wantIPv4 bool, wantIPv6 bool, ipServiceURL string, cache map[string][]string) ([]string, error) {
	ipServiceURL = normalizeDynamicDNSIPServiceURL(ipServiceURL)
	key := fmt.Sprintf("%t/%t/%s", wantIPv4, wantIPv6, ipServiceURL)
	if cache != nil {
		if ips, ok := cache[key]; ok {
			return ips, nil
		}
	}
	if ipServiceURL != "" {
		out, err := fetchPublicIPsFromService(ipServiceURL, wantIPv4, wantIPv6)
		if err != nil {
			return nil, err
		}
		if cache != nil {
			cache[key] = out
		}
		return out, nil
	}
	if out, err := currentPublicIPsFromFallbacks(wantIPv4, wantIPv6, cache); err == nil {
		return out, nil
	} else if !wantIPv6 {
		return nil, err
	}
	out := []string{}
	if wantIPv4 {
		ip, err := fetchPublicIP(publicIPv4Endpoint)
		if err != nil {
			return nil, err
		}
		if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
			out = append(out, parsed.String())
		} else {
			return nil, fmt.Errorf("IPv4 服务返回无效地址 %q", ip)
		}
	}
	if wantIPv6 {
		ip, err := fetchPublicIP(publicIPv6Endpoint)
		if err != nil {
			return nil, err
		}
		if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() == nil {
			out = append(out, parsed.String())
		} else if wantIPv4 {
			// api64 may return IPv4 on IPv4-only networks; ignore it when IPv4 was already checked.
		} else {
			return nil, fmt.Errorf("IPv6 服务返回无效地址 %q", ip)
		}
	}
	out = uniqueSortedStrings(out)
	if len(out) == 0 {
		return nil, errors.New("未获取到公网 IP")
	}
	if cache != nil {
		cache[key] = out
	}
	return out, nil
}

func currentPublicIPsFromFallbacks(wantIPv4 bool, wantIPv6 bool, cache map[string][]string) ([]string, error) {
	cacheKey := fmt.Sprintf("%t/%t/auto", wantIPv4, wantIPv6)
	if cache != nil {
		if ips, ok := cache[cacheKey]; ok {
			return ips, nil
		}
	}
	endpoints := []string{}
	if wantIPv4 {
		endpoints = append(endpoints, publicIPv4Endpoint)
	}
	if wantIPv6 {
		endpoints = append(endpoints, publicIPv6Endpoint)
	}
	for _, endpoint := range publicIPFallbackEndpoints {
		endpoints = append(endpoints, endpoint)
	}
	endpoints = uniqueStringsPreserveOrder(endpoints)
	errorsOut := []string{}
	collected := []string{}
	for _, endpoint := range endpoints {
		endpoint = normalizeDynamicDNSIPServiceURL(endpoint)
		if endpoint == "" {
			continue
		}
		key := fmt.Sprintf("%t/%t/%s", wantIPv4, wantIPv6, endpoint)
		if cache != nil {
			if ips, ok := cache[key]; ok {
				return ips, nil
			}
		}
		ips, err := fetchPublicIPsFromService(endpoint, wantIPv4, wantIPv6)
		if err != nil {
			errorsOut = append(errorsOut, fmt.Sprintf("%s: %v", endpoint, err))
			continue
		}
		collected = append(collected, publicIPsNotAlreadyIncluded(collected, ips)...)
		if (!wantIPv4 || containsIPv4(collected)) && (!wantIPv6 || containsIPv6(collected)) {
			break
		}
	}
	if len(collected) > 0 {
		out := uniqueSortedStrings(collected)
		if cache != nil {
			cache[cacheKey] = out
		}
		return out, nil
	}
	if len(errorsOut) == 0 {
		return nil, errors.New("未配置公网 IP 检测接口")
	}
	return nil, errors.New(strings.Join(errorsOut, "; "))
}

func containsIPv4(values []string) bool {
	for _, value := range values {
		if ip := net.ParseIP(value); ip != nil && ip.To4() != nil {
			return true
		}
	}
	return false
}

func containsIPv6(values []string) bool {
	for _, value := range values {
		if ip := net.ParseIP(value); ip != nil && ip.To4() == nil {
			return true
		}
	}
	return false
}

func publicIPsNotAlreadyIncluded(existing []string, next []string) []string {
	seen := map[string]bool{}
	for _, value := range existing {
		if ip := net.ParseIP(value); ip != nil {
			seen[ip.String()] = true
			continue
		}
		seen[strings.TrimSpace(value)] = true
	}
	out := []string{}
	for _, value := range next {
		key := strings.TrimSpace(value)
		if ip := net.ParseIP(value); ip != nil {
			key = ip.String()
		}
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	return out
}

func uniqueStringsPreserveOrder(values []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, value := range values {
		key := strings.ToLower(strings.TrimSpace(value))
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, strings.TrimSpace(value))
	}
	return out
}

func fetchPublicIPsFromService(endpoint string, wantIPv4 bool, wantIPv6 bool) ([]string, error) {
	body, err := fetchPublicIP(endpoint)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, token := range strings.FieldsFunc(body, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	}) {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		ip := net.ParseIP(token)
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			if wantIPv4 {
				out = append(out, ip.String())
			}
			continue
		}
		if wantIPv6 {
			out = append(out, ip.String())
		}
	}
	out = uniqueSortedStrings(out)
	if len(out) == 0 {
		return nil, fmt.Errorf("%s 未返回匹配的公网 IP", endpoint)
	}
	return out, nil
}

func fetchPublicIP(endpoint string) (string, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	res, err := client.Get(endpoint)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 256))
	if err != nil {
		return "", err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return "", fmt.Errorf("%s 返回 %s", endpoint, res.Status)
	}
	return strings.TrimSpace(string(body)), nil
}

func stringSetsEqual(a []string, b []string) bool {
	a = uniqueSortedStrings(a)
	b = uniqueSortedStrings(b)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// extractDDNSDomain 从 caddy-dynamicdns 的 error 消息中提取域名。
// 已知格式：
//
//	"domain komga.cc.cd not found" → "komga.cc.cd"
//	"updating DNS record for example.com: ..." → "example.com"
func extractDDNSDomain(msg string) string {
	// 匹配 "domain X not found" 或 "domain X ..." 格式
	if after, ok := strings.CutPrefix(msg, "domain "); ok {
		// 去掉尾部描述词（"not found"、":"等）
		domain := strings.Fields(after)[0]
		domain = strings.TrimRight(domain, ":")
		if domain != "" && strings.Contains(domain, ".") {
			return domain
		}
	}
	return ""
}

// persistDDNSError 把错误写到包含该域名的 dynamic-dns JSON 条目的 meta。
func persistDDNSError(domain, msg string, at time.Time) error {
	items, err := loadNPMDynamicDNS()
	if err != nil {
		return err
	}
	changed := false
	for i := range items {
		if !items[i].Enabled {
			continue
		}
		matched := false
		for _, d := range items[i].DomainNames {
			// Stored format can be "zone name" (e.g. "komga.cc.cd a") or bare FQDN.
			// domain is the zone extracted from the DDNS error message.
			if d == domain || strings.HasPrefix(d, domain+" ") || strings.HasSuffix(d, "."+domain) {
				matched = true
				break
			}
		}
		if matched {
			if items[i].Meta == nil {
				items[i].Meta = map[string]any{}
			}
			items[i].Meta["last_error"] = msg
			items[i].Meta["last_error_at"] = at.Format(time.RFC3339)
			changed = true
			break
		}
	}
	if !changed {
		return nil
	}
	return saveJSONFile(dynamicDNSPath, items)
}

// persistDDNSErrorAll 把错误写到所有启用的 dynamic-dns 条目（没有具体域名时兜底）。
func persistDDNSErrorAll(msg string, at time.Time) error {
	items, err := loadNPMDynamicDNS()
	if err != nil {
		return err
	}
	changed := false
	for i := range items {
		if !items[i].Enabled {
			continue
		}
		if items[i].Meta == nil {
			items[i].Meta = map[string]any{}
		}
		items[i].Meta["last_error"] = msg
		items[i].Meta["last_error_at"] = at.Format(time.RFC3339)
		changed = true
	}
	if !changed {
		return nil
	}
	return saveJSONFile(dynamicDNSPath, items)
}

// clearDDNSError 清除包含该域名的 dynamic-dns 条目的错误。
func clearDDNSError(domain string) error {
	items, err := loadNPMDynamicDNS()
	if err != nil {
		return err
	}
	changed := false
	for i := range items {
		if items[i].Meta == nil {
			continue
		}
		matched := false
		for _, d := range items[i].DomainNames {
			if d == domain || strings.HasPrefix(d, domain+" ") || strings.HasSuffix(d, "."+domain) {
				matched = true
				break
			}
		}
		if matched {
			delete(items[i].Meta, "last_error")
			delete(items[i].Meta, "last_error_at")
			changed = true
			break
		}
	}
	if !changed {
		return nil
	}
	return saveJSONFile(dynamicDNSPath, items)
}

// clearAllDDNSErrors 清除所有 dynamic-dns 条目的错误（全局成功时用）。
func clearAllDDNSErrors() error {
	items, err := loadNPMDynamicDNS()
	if err != nil {
		return err
	}
	changed := false
	for i := range items {
		if items[i].Meta == nil {
			continue
		}
		if _, ok := items[i].Meta["last_error"]; ok {
			delete(items[i].Meta, "last_error")
			delete(items[i].Meta, "last_error_at")
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return saveJSONFile(dynamicDNSPath, items)
}
