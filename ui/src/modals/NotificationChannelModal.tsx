import EasyModal, { type InnerModalProps } from "ez-modal-react";
import { useState } from "react";
import Alert from "react-bootstrap/Alert";
import Modal from "react-bootstrap/Modal";
import {
	createNotificationChannel,
	type NotificationCategory,
	type NotificationChannel,
	type NotificationEventSpec,
	type NotificationGate,
	updateNotificationChannel,
} from "src/api/backend";
import { Button } from "src/components";
import { SelectField } from "src/components/Form/AlertFields";
import {
	ThresholdForEvent,
	blankThresholds,
	eventNeedsThreshold,
	intervalOptions,
} from "src/components/Form/AlertThresholdsFields";
import { useAlertThresholds, useSetAlertThresholds } from "src/hooks";
import { useConfirmClose } from "src/hooks/useConfirmClose";
import { showSuccess } from "src/notifications";
import { ConfirmDiscardModal } from "./ConfirmDiscardModal";

export const notificationChannelTypes = [
	{ value: "webhook", label: "Webhook" },
	{ value: "bark", label: "Bark" },
	{ value: "serverchan", label: "Server酱" },
	{ value: "gotify", label: "Gotify" },
	{ value: "telegram", label: "Telegram" },
	{ value: "wecom", label: "企业微信机器人" },
	{ value: "dingtalk", label: "钉钉机器人" },
	{ value: "feishu", label: "飞书机器人" },
];

export const notificationChannelLabel = (type: string) =>
	notificationChannelTypes.find((item) => item.value === type)?.label || type;

const createEmptyChannel = (): NotificationChannel => ({
	name: "",
	type: "webhook",
	url: "",
	method: "POST",
	headers: "",
	bodyTemplate: "",
	proxyUrl: "",
	token: "",
	secret: "",
	chatId: "",
	events: [],
	enabled: true,
});

const needsURL = (type: string) => ["webhook", "wecom", "dingtalk", "feishu", "gotify"].includes(type);
const needsToken = (type: string) => ["bark", "serverchan", "gotify", "telegram"].includes(type);
const needsChatID = (type: string) => type === "telegram";

interface ShowProps {
	channel?: NotificationChannel;
	events: NotificationEventSpec[];
	// categories 由后端下发，用于分组展示；缺失时回退为平铺列表。
	categories?: NotificationCategory[];
	// gates 是各开关的当前状态。关闭时对应事件不可选，避免「勾了却收不到」。
	gates?: Record<string, NotificationGate>;
	onSaved?: () => void | Promise<void>;
}

interface Props extends InnerModalProps, ShowProps {}

const showNotificationChannelModal = (props: ShowProps) => {
	EasyModal.show(NotificationChannelModal, props);
};

const initialChannel = (channel?: NotificationChannel): NotificationChannel => ({
	...createEmptyChannel(),
	...(channel || {}),
	events: channel?.events ? [...channel.events] : [],
	enabled: channel?.enabled ?? true,
});

const NotificationChannelModal = EasyModal.create(
	({ visible, remove, channel, events, categories, gates, onSaved }: Props) => {
	const { handleClose, showConfirm, handleConfirm, handleCancel, dirtyRef } = useConfirmClose(remove);
	const [draft, setDraft] = useState<NotificationChannel>(() => initialChannel(channel));
	const [saving, setSaving] = useState(false);
	const [errorMsg, setErrorMsg] = useState("");
	const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
	const isEdit = !!draft.id;

	// 观测告警阈值：勾选需要阈值的事件时就地配置。
	const alertQuery = useAlertThresholds();
	const { mutate: saveAlerts } = useSetAlertThresholds();
	const alertCfg = { ...blankThresholds(), ...(alertQuery.data || {}) };
	const updateAlertThreshold = <K extends keyof typeof alertCfg>(
		key: K,
		value: (typeof alertCfg)[K],
	) => {
		saveAlerts(
			{ ...alertCfg, [key]: value },
			{ onError: (err: any) => setErrorMsg(err.message) },
		);
	};

	const validate = (d: NotificationChannel): Record<string, string> => {
		const errs: Record<string, string> = {};
		if (!d.name?.trim()) errs.name = "error.required";
		if (needsURL(d.type) && !d.url?.trim()) errs.url = "error.required";
		if (needsToken(d.type) && !d.token?.trim()) errs.token = "error.required";
		if (needsChatID(d.type) && !d.chatId?.trim()) errs.chatId = "error.required";
		return errs;
	};

	const updateDraft = (key: keyof NotificationChannel, value: any) => {
		dirtyRef.current = true;
		setDraft((prev) => {
			const next = { ...prev, [key]: value };
			setFieldErrors(validate(next));
			return next;
		});
	};

	const toggleEvent = (event: string) => {
		const selectedEvents = draft.events || [];
		const checked = !selectedEvents.includes(event);
		updateDraft(
			"events",
			checked
				? [...selectedEvents, event]
				: selectedEvents.filter((item) => item !== event),
		);
		// 勾选时启用对应规则，取消时关闭。
		syncRuleForEvent(event, checked);
	};

	// 勾选「错误率飙升」「延迟飙升」时自动启用对应规则，
	// 否则事件仍被 gate 挡住、勾了也不会产生消息。
	function syncRuleForEvent(eventId: string, checked: boolean) {
		if (eventId === "error_rate_spike" && alertCfg.errorRateEnabled !== checked) {
			updateAlertThreshold("errorRateEnabled", checked);
		}
		if (eventId === "latency_spike" && alertCfg.latencyEnabled !== checked) {
			updateAlertThreshold("latencyEnabled", checked);
		}
	}

	// 事件是否因开关关闭而暂时不可能触发。
	// 例如「启用观测告警」关闭时，观测类事件不会被产生，勾选它们没有意义。
	const eventGate = (event: NotificationEventSpec): NotificationGate | null => {
		if (!event.gatedBy) {
			return null;
		}
		const gate = gates?.[event.gatedBy];
		if (!gate || gate.enabled) {
			return null;
		}
		return gate;
	};

	// 某分类下是否所有事件都被 gate 关闭（用于整类订阅的提示）。
	const categoryGates = (members: NotificationEventSpec[]) => {
		const found: NotificationGate[] = [];
		for (const event of members) {
			const gate = eventGate(event);
			if (gate && !found.some((item) => item.label === gate.label)) {
				found.push(gate);
			}
		}
		return found;
	};

	// 观测类分组：这些事件的检测节奏由「巡检周期」控制。
	const isObservabilityCategory = (categoryId: string) =>
		categoryId === "upstream" || categoryId === "runtime";

	// 按分类分组事件；无分类信息时回退为一个「全部消息」组，保持旧行为。
	const groupedEvents = (() => {
		const groups: Array<{ id: string; name: string; events: NotificationEventSpec[] }> = [];
		const byId = new Map<string, NotificationEventSpec[]>();
		for (const event of events) {
			const category = event.category || "system";
			if (!byId.has(category)) {
				byId.set(category, []);
			}
			const list = byId.get(category);
			if (list) {
				list.push(event);
			}
		}
		const ordered = categories?.length
			? categories
			: Array.from(byId.keys()).map((id) => ({ id, name: id }));
		for (const category of ordered) {
			const list = byId.get(category.id);
			if (list?.length) {
				groups.push({ id: category.id, name: category.name, events: list });
			}
		}
		// 兜底：未在 categories 中声明但出现在事件里的分类。
		for (const [id, list] of byId) {
			if (!ordered.some((category) => category.id === id)) {
				groups.push({ id, name: id, events: list });
			}
		}
		return groups;
	})();

	// 某分类是否整体订阅（以分类 ID 形式存在 events 里）。
	const categorySelected = (categoryId: string) => (draft.events || []).includes(categoryId);

	// 分类勾选：选中时写入分类 ID 并清掉该类下的单个事件，保持配置简洁。
	const toggleCategory = (categoryId: string, members: NotificationEventSpec[], checked: boolean) => {
		const memberIds = new Set(members.map((event) => event.id));
		let next = (draft.events || []).filter(
			(item) => item !== categoryId && !memberIds.has(item),
		);
		if (checked) {
			next = [...next, categoryId];
		}
		updateDraft("events", next);
		// 整类订阅会覆盖分类下的可选规则；取消时一并关闭它们。
		syncRulesForCategory(members, checked);
	};

	// 单个事件是否已勾选：直接勾选或所属分类已整体订阅。
	const eventChecked = (event: NotificationEventSpec) =>
		(draft.events || []).includes(event.id) || categorySelected(event.category);

	// 分类整选时，把该分类下的可选规则一并启用；
	// 取消整选时关闭它们，避免留下「订阅没了但规则还开着」的悬空状态。
	function syncRulesForCategory(members: NotificationEventSpec[], checked: boolean) {
		for (const event of members) {
			syncRuleForEvent(event.id, checked);
		}
	}

	const severityClass = (severity: string) => {
		switch (severity) {
			case "critical":
				return "bg-red-lt text-red";
			case "warning":
				return "bg-yellow-lt text-yellow";
			case "recovery":
				return "bg-green-lt text-green";
			default:
				return "bg-secondary-lt text-secondary";
		}
	};
	const severityLabel = (severity: string) => {
		switch (severity) {
			case "critical":
				return "紧急";
			case "warning":
				return "警告";
			case "recovery":
				return "恢复";
			default:
				return "信息";
		}
	};

	const save = async () => {
		if (saving) return;
		const errs = validate(draft);
		setFieldErrors(errs);
		if (Object.keys(errs).length > 0) return;
		setSaving(true);
		setErrorMsg("");
		try {
			if (draft.id) {
				await updateNotificationChannel(draft);
			} else {
				await createNotificationChannel(draft);
			}
			await onSaved?.();
			showSuccess("推送渠道已保存");
			remove();
		} catch (err: any) {
			setErrorMsg(err.message || "保存推送渠道失败");
		} finally {
			setSaving(false);
		}
	};

	return (
		<><Modal show={visible} onHide={handleClose} backdrop="static" keyboard size="lg">
			<form
				onSubmit={(event) => {
					event.preventDefault();
					save();
				}}
			>
				<Modal.Header closeButton={!saving}>
					<Modal.Title>{isEdit ? "编辑推送渠道" : "新增推送渠道"}</Modal.Title>
				</Modal.Header>
				<Modal.Body>
					<Alert variant="danger" show={!!errorMsg} onClose={() => setErrorMsg("")} dismissible>
						{errorMsg}
					</Alert>
					<div className="row g-3">
						<div className="col-md-4">
							<label className="form-label required" htmlFor="notifyName">
								名称
							</label>
							<input
								id="notifyName"
								className={`form-control ${fieldErrors.name ? "is-invalid" : ""}`}
								value={draft.name}
								onChange={(event) => updateDraft("name", event.target.value)}
							/>
							{fieldErrors.name && (
								<div className="invalid-feedback d-block">此项为必填</div>
							)}
						</div>
						<div className="col-md-4">
							<label className="form-label required" htmlFor="notifyType">
								渠道
							</label>
							<select
								id="notifyType"
								className="form-control"
								value={draft.type}
								onChange={(event) => updateDraft("type", event.target.value)}
							>
								{notificationChannelTypes.map((item) => (
									<option value={item.value} key={item.value}>
										{item.label}
									</option>
								))}
							</select>
						</div>
						<div className="col-md-4 d-flex align-items-end">
							<label className="form-check mb-2" htmlFor="notifyEnabled">
								<input
									id="notifyEnabled"
									className="form-check-input"
									type="checkbox"
									checked={draft.enabled}
									onChange={(event) => updateDraft("enabled", event.target.checked)}
								/>
								<span className="form-check-label">启用</span>
							</label>
						</div>
						{needsURL(draft.type) ? (
							<div className="col-md-6">
								<label className="form-label required" htmlFor="notifyUrl">
									请求地址
								</label>
								<input
									id="notifyUrl"
									className={`form-control ${fieldErrors.url ? "is-invalid" : ""}`}
									value={draft.url || ""}
									onChange={(event) => updateDraft("url", event.target.value)}
								/>
								{fieldErrors.url && (
									<div className="invalid-feedback d-block">此项为必填</div>
								)}
							</div>
						) : null}
						{needsToken(draft.type) ? (
							<div className="col-md-6">
								<label className="form-label required" htmlFor="notifyToken">
									Token / Key
								</label>
								<input
									id="notifyToken"
									className={`form-control ${fieldErrors.token ? "is-invalid" : ""}`}
									type="password"
									value={draft.token || ""}
									onChange={(event) => updateDraft("token", event.target.value)}
								/>
								{fieldErrors.token && (
									<div className="invalid-feedback d-block">此项为必填</div>
								)}
							</div>
						) : null}
						{needsChatID(draft.type) ? (
							<div className="col-md-6">
								<label className="form-label required" htmlFor="notifyChatId">
									Chat ID
								</label>
								<input
									id="notifyChatId"
									className={`form-control ${fieldErrors.chatId ? "is-invalid" : ""}`}
									value={draft.chatId || ""}
									onChange={(event) => updateDraft("chatId", event.target.value)}
								/>
								{fieldErrors.chatId && (
									<div className="invalid-feedback d-block">此项为必填</div>
								)}
							</div>
						) : null}
						<div className="col-md-6">
							<label className="form-label" htmlFor="notifyProxyUrl">
								代理地址
							</label>
							<input
								id="notifyProxyUrl"
								className="form-control"
								value={draft.proxyUrl || ""}
								onChange={(event) => updateDraft("proxyUrl", event.target.value)}
								placeholder="http://127.0.0.1:7890"
							/>
							<small className="text-muted">选填，仅用于该推送渠道请求；支持 http、https、socks5。</small>
						</div>
						{draft.type === "webhook" ? (
							<>
								<div className="col-md-3">
									<label className="form-label" htmlFor="notifyMethod">
										方法
									</label>
									<select
										id="notifyMethod"
										className="form-control"
										value={draft.method || "POST"}
										onChange={(event) => updateDraft("method", event.target.value)}
									>
										<option value="POST">POST</option>
										<option value="PUT">PUT</option>
										<option value="PATCH">PATCH</option>
									</select>
								</div>
								<div className="col-md-9">
									<label className="form-label" htmlFor="notifyHeaders">
										请求头
									</label>
									<input
										id="notifyHeaders"
										className="form-control"
										value={draft.headers || ""}
										onChange={(event) => updateDraft("headers", event.target.value)}
										placeholder="JSON 或每行 Header: Value"
									/>
								</div>
							</>
						) : null}
						<div className="col-12">
							<label className="form-label" htmlFor="notifyTemplate">
								消息模板
							</label>
							<textarea
								id="notifyTemplate"
								className="form-control"
								rows={3}
								value={draft.bodyTemplate || ""}
								onChange={(event) => updateDraft("bodyTemplate", event.target.value)}
								placeholder="{{title}}\n{{message}}\n{{domain}}"
							/>
						</div>
					</div>
					<div className="mt-3">
						<div className="form-label">消息类型</div>
						{groupedEvents.map((group) => {
							const groupGates = categoryGates(group.events);
							// 整类里若存在被 gate 关闭的事件，仍允许整类订阅其余事件，
							// 但用提示说明其中一部分当前不会产生。
							const disabledCount = group.events.filter((event) => eventGate(event)).length;
							return (
								<div className="border rounded mb-2 p-2" key={group.id}>
									<label className="form-check mb-2">
										<input
											className="form-check-input"
											type="checkbox"
											checked={categorySelected(group.id)}
											onChange={(event) =>
												toggleCategory(group.id, group.events, event.target.checked)
											}
										/>
										<span className="form-check-label fw-semibold">
											整类订阅：{group.name}
											{disabledCount > 0 ? (
												<span className="badge bg-secondary-lt ms-1">
													{disabledCount} 项暂不可用
												</span>
											) : null}
										</span>
									</label>
									{/* 事件单列排布：阈值输入框需要足够宽度，
										放在 col-md-6 的半宽列里会被压成一条。 */}
									<div className="ps-4">
										{group.events.map((event) => {
											// 可选规则（错误率/延迟）不再禁用：勾选会自动启用规则并展开阈值，
											// 这才是「配置时一次性配完」的合理路径。
											const gate = eventGate(event);
											return (
												<div key={event.id} className="mb-1">
													<label
														className="form-check"
														title={gate ? gate.hint : event.description}
														htmlFor={`notify-event-${event.id}`}
													>
														<input
															id={`notify-event-${event.id}`}
															className="form-check-input"
															type="checkbox"
															checked={eventChecked(event)}
															disabled={categorySelected(event.category)}
															onChange={() => toggleEvent(event.id)}
														/>
														<span
															className={`form-check-label${gate ? " text-muted" : ""}`}
														>
															{event.name}
															<span
																className={`badge ms-1 ${severityClass(event.severity)}`}
															>
																{severityLabel(event.severity)}
															</span>
														</span>
													</label>
													{/* 勾选该事件时，就地显示它需要的阈值。 */}
													{eventChecked(event) && eventNeedsThreshold(event.id) ? (
														<div className="ps-4 pb-2">
															<ThresholdForEvent
																eventId={event.id}
																cfg={alertCfg}
																onChange={updateAlertThreshold}
															/>
														</div>
													) : null}
												</div>
											);
										})}
									</div>
									{/* 未启用的可选规则：勾选即自动启用，这里只作说明。 */}
									{groupGates.map((gate) => (
										<div className="alert alert-info py-1 px-2 mt-2 mb-0 small" key={gate.label}>
											勾选「{gate.label}」相关事件会自动启用该规则，并展开阈值配置。
										</div>
									))}
									{/* 观测类分组附带巡检周期：它是这些事件的检测节奏，与阈值一起配完。 */}
									{isObservabilityCategory(group.id) ? (
										<div className="mt-2" style={{ maxWidth: 240 }}>
											<SelectField
												id={`alert-interval-${group.id}`}
												label="巡检周期"
												value={alertCfg.checkInterval}
												options={intervalOptions}
												onChange={(value) => updateAlertThreshold("checkInterval", value)}
												help="检测异常的频率；无渠道订阅时不会运行"
											/>
										</div>
									) : null}
								</div>
							);
						})}
						<small className="text-muted">
							不勾选任何类型表示接收全部推送；勾选「整类订阅」会接收该分类下的所有消息（含后续新增）。
							灰色项对应的规则当前未启用，勾选不会产生消息。
						</small>
					</div>
				</Modal.Body>
				<Modal.Footer>
					<Button onClick={handleClose} disabled={saving}>
						取消
					</Button>
					<Button type="submit" actionType="primary" isLoading={saving} disabled={saving}>
						保存渠道
					</Button>
				</Modal.Footer>
			</form>
		</Modal>
		<ConfirmDiscardModal show={showConfirm} onConfirm={handleConfirm} onCancel={handleCancel} />
	</>);
	},
);

export { showNotificationChannelModal };
