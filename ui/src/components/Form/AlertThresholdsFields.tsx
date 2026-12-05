import { getIn, useFormikContext } from "formik";
import type { AlertThresholds } from "src/api/backend";
import { CollapsibleSection, NumberField, SelectField, SwitchField, TextField } from "./AlertFields";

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
	name?: string;
	// 展示当前日志体积，让用户改阈值时能对照。
	logFileSizeBytes?: number;
}

// AlertThresholdsFields 观测告警阈值表单。
//
// 通过 Formik context 读写，父页面只需把它放进 <Form> 并保证
// initialValues 里有 observabilityAlerts 对象。
export function AlertThresholdsFields({ name = "observabilityAlerts", logFileSizeBytes }: Props) {
	const { values, setFieldValue } = useFormikContext<any>();
	const cfg: AlertThresholds = {
		...blankThresholds(),
		...(getIn(values, name) || {}),
	};

	const set = <K extends keyof AlertThresholds>(key: K, value: AlertThresholds[K]) => {
		setFieldValue(`${name}.${key}`, value);
	};

	// 总开关关闭时，子项禁用置灰而不是隐藏，让用户知道有能力存在。
	const disabled = !cfg.enabled;
	const errorRateDisabled = disabled || !cfg.errorRateEnabled;
	const latencyDisabled = disabled || !cfg.latencyEnabled;
	const quietDisabled = disabled || !cfg.quietHoursEnabled;

	const startInvalid = !!cfg.quietHoursStart && !clockRe.test(cfg.quietHoursStart);
	const endInvalid = !!cfg.quietHoursEnd && !clockRe.test(cfg.quietHoursEnd);

	const logSizeText =
		typeof logFileSizeBytes === "number" && logFileSizeBytes > 0
			? `当前日志 ${(logFileSizeBytes / (1024 * 1024)).toFixed(1)} MB`
			: "";

	return (
		<div>
			<div className="mb-3">
				<SwitchField
					id="alert-enabled"
					label="启用观测告警"
					checked={cfg.enabled}
					onChange={(checked) => set("enabled", checked)}
					help="定期评估运行观测数据，异常时推送通知。关闭后不再产生观测类推送。"
				/>
			</div>

			<div className="row g-3 mb-3">
				<div className="col-md-4">
					<SelectField
						id="alert-check-interval"
						label="巡检周期"
						value={cfg.checkInterval}
						options={intervalOptions}
						disabled={disabled}
						help="越短越灵敏，但会更频繁读取指标与日志"
						onChange={(value) => set("checkInterval", value)}
					/>
				</div>
			</div>

			{/* 基础规则：默认展开 */}
			<CollapsibleSection title="基础规则" summary="默认开启" defaultOpen>
				<div className="row g-3">
					<div className="col-md-4">
						<NumberField
							id="alert-upstream-confirm"
							label="上游连续不健康次数"
							value={cfg.upstreamConfirmSamples}
							min={1}
							max={10}
							disabled={disabled}
							onChange={(value) => set("upstreamConfirmSamples", value)}
							help="连续采样确认后才告警，抑制单次抖动"
						/>
					</div>
					<div className="col-md-4">
						<NumberField
							id="alert-health-min-count"
							label="健康检查失败次数"
							value={cfg.healthCheckMinCount}
							min={1}
							max={10}
							disabled={disabled}
							onChange={(value) => set("healthCheckMinCount", value)}
							help="达到该次数才判定为「疑似配错」"
						/>
					</div>
					<div className="col-md-4">
						<NumberField
							id="alert-log-size"
							label="日志体积阈值"
							value={cfg.logSizeWarnMB}
							min={1}
							max={1024}
							suffix="MB"
							disabled={disabled}
							onChange={(value) => set("logSizeWarnMB", value)}
							help={logSizeText || "caddy.log 超过该体积时告警"}
						/>
					</div>
				</div>
			</CollapsibleSection>

			{/* 高级规则：默认收起，避免噪声 */}
			<CollapsibleSection
				title="高级规则"
				summary={cfg.errorRateEnabled || cfg.latencyEnabled ? "已启用部分规则" : "默认关闭"}
			>
				<div className="mb-3">
					<SwitchField
						id="alert-error-rate-enabled"
						label="错误率告警"
						checked={cfg.errorRateEnabled}
						disabled={disabled}
						onChange={(checked) => set("errorRateEnabled", checked)}
						help="5xx 响应占比超过阈值时推送"
					/>
				</div>
				<div className="row g-3 mb-4">
					<div className="col-md-4">
						<NumberField
							id="alert-error-rate-threshold"
							label="错误率阈值"
							value={Math.round(cfg.errorRateThreshold * 1000) / 10}
							min={1}
							max={100}
							step={0.1}
							suffix="%"
							disabled={errorRateDisabled}
							onChange={(value) => set("errorRateThreshold", value / 100)}
							help="例如 10 表示 10%"
						/>
					</div>
					<div className="col-md-4">
						<NumberField
							id="alert-error-rate-min-requests"
							label="最小请求数"
							value={cfg.errorRateMinRequests}
							min={1}
							max={100000}
							disabled={errorRateDisabled}
							onChange={(value) => set("errorRateMinRequests", value)}
							help="样本不足时不告警，避免小流量误报"
						/>
					</div>
				</div>

				<div className="mb-3">
					<SwitchField
						id="alert-latency-enabled"
						label="延迟告警"
						checked={cfg.latencyEnabled}
						disabled={disabled}
						onChange={(checked) => set("latencyEnabled", checked)}
						help="P95 响应延迟超过阈值时推送"
					/>
				</div>
				<div className="row g-3">
					<div className="col-md-4">
						<NumberField
							id="alert-latency-threshold"
							label="延迟阈值"
							value={cfg.latencyThresholdMS}
							min={10}
							max={600000}
							suffix="ms"
							disabled={latencyDisabled}
							onChange={(value) => set("latencyThresholdMS", value)}
						/>
					</div>
				</div>
			</CollapsibleSection>

			{/* 免打扰 */}
			<CollapsibleSection title="免打扰" summary={cfg.quietHoursEnabled ? "已启用" : "默认关闭"}>
				<div className="mb-3">
					<SwitchField
						id="alert-quiet-enabled"
						label="启用静默时段"
						checked={cfg.quietHoursEnabled}
						disabled={disabled}
						onChange={(checked) => set("quietHoursEnabled", checked)}
						help="此时段内仅推送「紧急」级别消息（如域名过期、重载失败）"
					/>
				</div>
				<div className="row g-3">
					<div className="col-md-4">
						<TextField
							id="alert-quiet-start"
							label="开始时间"
							value={cfg.quietHoursStart}
							placeholder="23:00"
							disabled={quietDisabled}
							invalid={startInvalid}
							onChange={(value) => set("quietHoursStart", value)}
							help={startInvalid ? "格式必须是 HH:MM" : "支持跨零点，如 23:00 到 08:00"}
						/>
					</div>
					<div className="col-md-4">
						<TextField
							id="alert-quiet-end"
							label="结束时间"
							value={cfg.quietHoursEnd}
							placeholder="08:00"
							disabled={quietDisabled}
							invalid={endInvalid}
							onChange={(value) => set("quietHoursEnd", value)}
							help={endInvalid ? "格式必须是 HH:MM" : undefined}
						/>
					</div>
				</div>
			</CollapsibleSection>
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
