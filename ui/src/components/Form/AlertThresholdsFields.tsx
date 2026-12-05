import type { AlertThresholds } from "src/api/backend";
import { NumberField, SelectField, SwitchField, TextField } from "./AlertFields";

// 巡检周期选项：与后端 15s~10m 的允许范围对应。
const intervalOptions = [
	{ value: "15s", label: "15 秒" },
	{ value: "30s", label: "30 秒" },
	{ value: "1m", label: "1 分钟" },
	{ value: "2m", label: "2 分钟" },
	{ value: "5m", label: "5 分钟" },
	{ value: "10m", label: "10 分钟" },
];

// HH:MM 校验，与后端 parseClockMinutes 保持一致。
const clockRe = /^([01]\d|2[0-3]):[0-5]\d$/;

interface Props {
	cfg: AlertThresholds;
	onChange: <K extends keyof AlertThresholds>(key: K, value: AlertThresholds[K]) => void;
	// 展示当前日志体积，让用户改阈值时能对照。
	logFileSizeBytes?: number;
}

// ThresholdForEvent 按事件渲染其所需阈值。
//
// 设计要点：阈值跟随「勾选了哪些事件」出现，用户勾上「错误率飙升」
// 就当场看到错误率阈值输入框，不必去别的页面找。
// 返回 null 表示该事件无需阈值。
export function ThresholdForEvent({ eventId, cfg, onChange, logFileSizeBytes }: Props & { eventId: string }) {
	const logSizeText =
		typeof logFileSizeBytes === "number" && logFileSizeBytes > 0
			? `当前 ${(logFileSizeBytes / (1024 * 1024)).toFixed(1)} MB`
			: undefined;

	switch (eventId) {
		case "upstream_unhealthy":
			return (
				<div className="row g-2 mt-1">
					<div className="col-md-4">
						<NumberField
							id="alert-upstream-confirm"
							label="连续不健康次数"
							value={cfg.upstreamConfirmSamples}
							min={1}
							max={10}
							onChange={(value) => onChange("upstreamConfirmSamples", value)}
							help="连续确认后才告警，抑制抖动"
						/>
					</div>
				</div>
			);

		case "health_check_misconfigured":
			return (
				<div className="row g-2 mt-1">
					<div className="col-md-4">
						<NumberField
							id="alert-health-min-count"
							label="失败次数阈值"
							value={cfg.healthCheckMinCount}
							min={1}
							max={10}
							onChange={(value) => onChange("healthCheckMinCount", value)}
							help="达到该次数判定为「疑似配错」"
						/>
					</div>
				</div>
			);

		case "log_size_exceeded":
			return (
				<div className="row g-2 mt-1">
					<div className="col-md-4">
						<NumberField
							id="alert-log-size"
							label="日志体积阈值"
							value={cfg.logSizeWarnMB}
							min={1}
							max={1024}
							suffix="MB"
							onChange={(value) => onChange("logSizeWarnMB", value)}
							help={logSizeText ?? "caddy.log 超过该体积时告警"}
						/>
					</div>
				</div>
			);

		case "error_rate_spike":
			return (
				<div className="row g-2 mt-1">
					<div className="col-md-3">
						<NumberField
							id="alert-error-rate-threshold"
							label="5xx 占比阈值"
							value={Math.round(cfg.errorRateThreshold * 1000) / 10}
							min={1}
							max={100}
							step={0.1}
							suffix="%"
							onChange={(value) => onChange("errorRateThreshold", value / 100)}
						/>
					</div>
					<div className="col-md-3">
						<NumberField
							id="alert-error-rate-min-requests"
							label="最小请求数"
							value={cfg.errorRateMinRequests}
							min={1}
							max={100000}
							onChange={(value) => onChange("errorRateMinRequests", value)}
							help="样本不足时不告警"
						/>
					</div>
				</div>
			);

		case "latency_spike":
			return (
				<div className="row g-2 mt-1">
					<div className="col-md-3">
						<NumberField
							id="alert-latency-threshold"
							label="P95 延迟阈值"
							value={cfg.latencyThresholdMS}
							min={10}
							max={600000}
							suffix="ms"
							onChange={(value) => onChange("latencyThresholdMS", value)}
						/>
					</div>
				</div>
			);

		default:
			return null;
	}
}

// eventNeedsThreshold 判断该事件是否需要在勾选时展示阈值。
export function eventNeedsThreshold(eventId: string): boolean {
	return [
		"upstream_unhealthy",
		"health_check_misconfigured",
		"log_size_exceeded",
		"error_rate_spike",
		"latency_spike",
	].includes(eventId);
}

// AlertGlobalSettings 观测告警的全局设置：推送开关、巡检周期、免打扰。
//
// 阈值本身分散在各事件下方（ThresholdForEvent），这里只放全局项。
export function AlertGlobalSettings({ cfg, onChange }: Props) {
	const startInvalid = !!cfg.quietHoursStart && !clockRe.test(cfg.quietHoursStart);
	const endInvalid = !!cfg.quietHoursEnd && !clockRe.test(cfg.quietHoursEnd);

	return (
		<div>
			<div className="row g-3 mb-3">
				<div className="col-md-4">
					<SelectField
						id="alert-check-interval"
						label="巡检周期"
						value={cfg.checkInterval}
						options={intervalOptions}
						onChange={(value) => onChange("checkInterval", value)}
						help="影响检测灵敏度与推送及时性"
					/>
				</div>
			</div>

			<div className="mb-2">
				<SwitchField
					id="alert-quiet-enabled"
					label="免打扰时段"
					checked={cfg.quietHoursEnabled}
					onChange={(checked) => onChange("quietHoursEnabled", checked)}
					help="此时段内仅「紧急」级别消息会推送（如域名过期、配置重载失败）"
				/>
			</div>
			{cfg.quietHoursEnabled ? (
				<div className="row g-3">
					<div className="col-md-4">
						<TextField
							id="alert-quiet-start"
							label="开始时间"
							value={cfg.quietHoursStart}
							placeholder="23:00"
							invalid={startInvalid}
							onChange={(value) => onChange("quietHoursStart", value)}
							help={startInvalid ? "格式必须是 HH:MM" : "支持跨零点，如 23:00 到 08:00"}
						/>
					</div>
					<div className="col-md-4">
						<TextField
							id="alert-quiet-end"
							label="结束时间"
							value={cfg.quietHoursEnd}
							placeholder="08:00"
							invalid={endInvalid}
							onChange={(value) => onChange("quietHoursEnd", value)}
							help={endInvalid ? "格式必须是 HH:MM" : undefined}
						/>
					</div>
				</div>
			) : null}
		</div>
	);
}

// blankThresholds 前端兜底默认值，与后端 defaultAlertThresholds 保持一致。
export function blankThresholds(): AlertThresholds {
	return {
		enabled: true,
		checkInterval: "1m",
		upstreamConfirmSamples: 2,
		healthCheckMinCount: 3,
		logSizeWarnMB: 64,
		errorRateEnabled: false,
		errorRateThreshold: 0.1,
		errorRateMinRequests: 20,
		latencyEnabled: false,
		latencyThresholdMS: 2000,
		quietHoursEnabled: false,
		quietHoursStart: "23:00",
		quietHoursEnd: "08:00",
	};
}
