import { IconHelp } from "@tabler/icons-react";
import { Form, Formik } from "formik";
import { type ReactNode, useState } from "react";
import Alert from "react-bootstrap/Alert";
import { Button, LoadingPage } from "src/components";
import { AlertThresholdsFields, blankThresholds } from "src/components/Form/AlertThresholdsFields";
import { useObservability, useSystemSettings, useSetSystemSettings } from "src/hooks";
import { T } from "src/locale";
import { showHelpModal } from "src/modals";
import { showObjectSuccess } from "src/notifications";

// ObservabilityAlertsPage 观测告警阈值设置。
//
// 独立成页放在「运行观测」子菜单下：阈值是观测能力的一部分，
// 放在系统设置里不易被发现。
//
// 注意：阈值仍持久化在 settings.json 的 observability_alerts 里，
// 这里只提交该字段，其余系统设置保持原值不动。
export default function ObservabilityAlertsPage() {
	const query = useSystemSettings();
	const { mutate: setSettings } = useSetSystemSettings();
	const observability = useObservability();
	const [errorMsg, setErrorMsg] = useState<ReactNode | null>(null);
	const [isSubmitting, setIsSubmitting] = useState(false);
	const { data, isLoading, isError, error } = query;

	if (isLoading) return <LoadingPage />;
	if (isError) return <Alert variant="danger">{error?.message || "加载设置失败"}</Alert>;
	if (!data) return null;

	// 只保留阈值相关字段；保存时把其它系统设置原样带回去。
	const initialValues = {
		observabilityAlerts: { ...blankThresholds(), ...(data.observabilityAlerts || {}) },
	};
	const baseSettings = {
		acmeContactEmail: data.acmeContactEmail || "",
		observabilityAlerts: data.observabilityAlerts,
	};

	return (
		<Formik
			initialValues={initialValues}
			enableReinitialize
			onSubmit={(values: any, { setSubmitting }: any) => {
				setIsSubmitting(true);
				setErrorMsg(null);
				setSettings(
					{ ...baseSettings, observabilityAlerts: values.observabilityAlerts },
					{
						onError: (err: any) => setErrorMsg(err.message),
						onSuccess: () => showObjectSuccess("system-settings", "saved"),
						onSettled: () => {
							setIsSubmitting(false);
							setSubmitting(false);
						},
					},
				);
			}}
		>
			{() => (
				<Form>
					<div className="card mt-4">
						<div className="card-status-top bg-azure" />
						<div className="card-header">
							<div className="row w-full align-items-center">
								<div className="col">
									<h2 className="card-title mb-0">观测告警</h2>
									<div className="text-muted small">
										基于运行观测数据做异常检测，命中阈值时通过推送渠道发送通知。
									</div>
								</div>
								<div className="col-auto">
									<Button
										size="sm"
										onClick={() => showHelpModal("Observability", "azure")}
										title="功能说明"
										ariaLabel="功能说明"
									>
										<IconHelp size={20} />
									</Button>
								</div>
							</div>
						</div>
						<div className="card-body">
							<Alert
								variant="danger"
								show={!!errorMsg}
								onClose={() => setErrorMsg(null)}
								dismissible
							>
								{errorMsg}
							</Alert>

							{observability.data ? (
								<div className="mb-3 text-muted small">
									上次采集：{observability.data.collectedAt || "-"}
									{observability.data.healthAlerts?.length ? (
										<span className="text-danger ms-2">
											当前 {observability.data.healthAlerts.length} 项健康检查异常
										</span>
									) : (
										<span className="text-success ms-2">当前无健康检查异常</span>
									)}
								</div>
							) : null}

							<AlertThresholdsFields
								name="observabilityAlerts"
								logFileSizeBytes={observability.data?.logFileSizeBytes}
							/>
						</div>
						<div className="card-footer text-end">
							<Button
								type="submit"
								actionType="primary"
								className="bg-azure"
								isLoading={isSubmitting}
								disabled={isSubmitting}
							>
								<T id="save" />
							</Button>
						</div>
					</div>
				</Form>
			)}
		</Formik>
	);
}
