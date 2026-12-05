import { IconHelp, IconPlus } from "@tabler/icons-react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import Alert from "react-bootstrap/Alert";
import { deleteNotificationChannel, getNotificationChannels, testNotificationChannel } from "src/api/backend";
import { Button, LoadingPage, useLocalPagination } from "src/components";
import { AlertGlobalSettings, blankThresholds } from "src/components/Form/AlertThresholdsFields";
import { SwitchField } from "src/components/Form/AlertFields";
import { useAlertThresholds, useObservability, useSetAlertThresholds } from "src/hooks";
import { notificationChannelLabel, showHelpModal, showNotificationChannelModal } from "src/modals";
import { showError, showObjectSuccess, showSuccess } from "src/notifications";

export default function NotificationSettingsPage() {
	const queryClient = useQueryClient();
	const { data, isLoading, isError, error } = useQuery({
		queryKey: ["notification-channels"],
		queryFn: getNotificationChannels,
	});
	const channels = data?.channels || [];
	const events = data?.events || [];
	const categories = data?.categories || [];
	const gates = data?.gates || {};
	const { pageItems: channelPageItems, pagination: channelPagination } = useLocalPagination(channels);

	// 观测告警的全局设置（巡检周期、免打扰）。阈值本身在渠道弹窗里随事件配置。
	const alertQuery = useAlertThresholds();
	const { mutate: saveAlerts } = useSetAlertThresholds();
	const observability = useObservability();
	const [savingAlerts, setSavingAlerts] = useState(false);
	const alertCfg = { ...blankThresholds(), ...(alertQuery.data || {}) };

	const updateAlert = <K extends keyof typeof alertCfg>(key: K, value: (typeof alertCfg)[K]) => {
		// 本地即时反馈，保存时统一提交。
		alertQuery.data && Object.assign(alertQuery.data, { [key]: value });
		setSavingAlerts(true);
		saveAlerts(
			{ ...alertCfg, [key]: value },
			{
				onSuccess: () => showObjectSuccess("system-settings", "saved"),
				onError: (err: any) => showError(err.message),
				onSettled: () => setSavingAlerts(false),
			},
		);
	};

	if (isLoading) return <LoadingPage />;
	if (isError) return <Alert variant="danger">{error?.message || "Unknown error"}</Alert>;

	const refresh = () => queryClient.invalidateQueries({ queryKey: ["notification-channels"] });

	const remove = async (id?: number) => {
		if (!id) return;
		try {
			await deleteNotificationChannel(id);
			await refresh();
			showSuccess("推送渠道已删除");
		} catch (err: any) {
			showError(err.message);
		}
	};

	const test = async (id?: number) => {
		if (!id) return;
		try {
			await testNotificationChannel(id);
			await refresh();
			showSuccess("测试推送已发送");
		} catch (err: any) {
			showError(err.message);
		}
	};

	return (
		<>
		<div className="card mt-4">
			<div className="card-status-top bg-azure" />
			<div className="card-header">
				<div className="row w-full align-items-center">
					<div className="col">
						<h2 className="mb-0">推送通知</h2>
						<div className="text-muted small">
							每个渠道可订阅全部消息，也可按分类或单个事件订阅。
						</div>
					</div>
					<div className="col-auto">
						<div className="ms-auto d-flex flex-wrap btn-list">
							<Button
								size="sm"
								onClick={() => showHelpModal("Notifications", "azure")}
								title="功能说明"
								ariaLabel="功能说明"
							>
								<IconHelp size={20} />
							</Button>
							<Button
								size="sm"
								className="btn-azure"
								onClick={() =>
									showNotificationChannelModal({ events, categories, gates, onSaved: refresh })
								}
							>
								<IconPlus size={18} />
								新增渠道
							</Button>
						</div>
					</div>
				</div>
			</div>
			<div className="table-responsive">
				<table className="table card-table table-vcenter">
					<thead>
						<tr>
							<th>名称</th>
							<th>渠道</th>
							<th>消息类型</th>
							<th>状态</th>
							<th>最近发送</th>
							<th className="w-1" />
						</tr>
					</thead>
					<tbody>
						{channelPageItems.map((item) => (
							<tr key={item.id}>
								<td>
									<div>{item.name}</div>
									{item.lastError ? <div className="text-danger small">{item.lastError}</div> : null}
								</td>
								<td>
									<div>{notificationChannelLabel(item.type)}</div>
									{item.proxyUrl ? <div className="text-muted small">代理已启用</div> : null}
								</td>
								<td>
									{item.events?.length
										? item.events
												.map((event) => events.find((spec) => spec.id === event)?.name || event)
												.join("、")
										: "全部"}
								</td>
								<td>{item.enabled ? "启用" : "停用"}</td>
								<td>{item.lastSentAt || "-"}</td>
								<td>
									<div className="btn-list flex-nowrap">
										<Button
											size="sm"
											onClick={() =>
												showNotificationChannelModal({
													channel: item,
													events,
													categories,
													gates,
													onSaved: refresh,
												})
											}
										>
											编辑
										</Button>
										<Button size="sm" onClick={() => test(item.id)}>
											测试
										</Button>
										<Button size="sm" className="btn-red" onClick={() => remove(item.id)}>
											删除
										</Button>
									</div>
								</td>
							</tr>
						))}
						{!channels.length ? (
							<tr>
								<td colSpan={6} className="text-muted text-center py-4">
									暂无推送渠道
								</td>
							</tr>
						) : null}
					</tbody>
				</table>
			</div>
			{channelPagination}
		</div>

		{/* 观测告警：勾选「上游健康」「运行观测」类事件时，阈值在渠道弹窗内就地配置；
		    这里只放全局项（巡检周期、免打扰）。 */}
		<div className="card mt-3">
			<div className="card-status-top bg-orange" />
			<div className="card-header">
				<div className="row w-full align-items-center">
					<div className="col">
						<h2 className="mb-0">观测告警设置</h2>
						<div className="text-muted small">
							基于运行观测数据检测异常。具体阈值在编辑渠道、勾选对应事件时配置。
						</div>
					</div>
					<div className="col-auto">
						{observability.data ? (
							<div className="text-muted small text-end">
								<div>上次采集：{observability.data.collectedAt || "-"}</div>
								{observability.data.healthAlerts?.length ? (
									<div className="text-danger">
										当前 {observability.data.healthAlerts.length} 项健康检查异常
									</div>
								) : (
									<div className="text-success">当前无健康检查异常</div>
								)}
							</div>
						) : null}
					</div>
				</div>
			</div>
			<div className="card-body">
				<div className="mb-3">
					<SwitchField
						id="alert-push-enabled"
						label="发送观测告警推送"
						checked={alertCfg.enabled}
						disabled={savingAlerts}
						onChange={(checked) => updateAlert("enabled", checked)}
						help="检测始终在运行，运行观测页面随时可查看异常；本开关只决定是否推送通知。"
					/>
				</div>
				<AlertGlobalSettings cfg={alertCfg} onChange={updateAlert} />
			</div>
		</div>
		</>
	);
}
