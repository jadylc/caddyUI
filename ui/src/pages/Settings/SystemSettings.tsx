import { IconHelp } from "@tabler/icons-react";
import { Field, Form, Formik } from "formik";
import { type ReactNode, useState } from "react";
import Alert from "react-bootstrap/Alert";
import { Button, LoadingPage } from "src/components";
import { AlertThresholdsFields, blankThresholds } from "src/components/Form/AlertThresholdsFields";
import { useObservability, useSystemSettings, useSetSystemSettings } from "src/hooks";
import { T } from "src/locale";
import { showHelpModal } from "src/modals";
import { showObjectSuccess } from "src/notifications";

export default function SystemSettingsPage() {
	const query = useSystemSettings();
	const { mutate: setSettings } = useSetSystemSettings();
	// 观测数据用于展示当前日志体积，让用户改阈值时有参照。
	const observability = useObservability();
	const [errorMsg, setErrorMsg] = useState<ReactNode | null>(null);
	const [isSubmitting, setIsSubmitting] = useState(false);
	const { data, isLoading, isError, error } = query;

	if (isLoading) return <LoadingPage />;
	if (isError) return <Alert variant="danger">{error?.message || "Unknown error"}</Alert>;
	if (!data) return null;

	// 旧后端可能不返回 observabilityAlerts，前端补默认值避免表单崩溃。
	const initialValues = {
		acmeContactEmail: data.acmeContactEmail || "",
		observabilityAlerts: { ...blankThresholds(), ...(data.observabilityAlerts || {}) },
	};

	return (
		<Formik
			initialValues={initialValues}
			enableReinitialize
			onSubmit={(values: any, { setSubmitting }: any) => {
				setIsSubmitting(true);
				setErrorMsg(null);
				setSettings(values, {
					onError: (err: any) => setErrorMsg(err.message),
					onSuccess: () => showObjectSuccess("system-settings", "saved"),
					onSettled: () => {
						setIsSubmitting(false);
						setSubmitting(false);
					},
				});
			}}
		>
			{() => (
				<Form>
					{/* 基础设置 */}
					<div className="card mt-4">
						<div className="card-status-top bg-lime" />
						<div className="card-header">
							<div className="row w-full align-items-center">
								<div className="col">
									<h2 className="card-title mb-0">
										<T id="system-settings" />
									</h2>
								</div>
								<div className="col-auto">
									<Button
										size="sm"
										onClick={() => showHelpModal("SystemSettings", "lime")}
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
							<Field name="acmeContactEmail">
								{({ field }: any) => (
									<div className="mb-3">
										<label className="form-label" htmlFor="acmeContactEmail">
											<T id="settings.acme-email" />
											<IconHelp
												size={16}
												className="ms-1 text-secondary cursor-pointer"
												onClick={() => showHelpModal("ACMEEmail", "lime")}
											/>
										</label>
										<input
											id="acmeContactEmail"
											className="form-control"
											placeholder="noreply-random@localhost"
											{...field}
										/>
										<small className="text-secondary">
											<T id="settings.acme-email.help" />
										</small>
									</div>
								)}
							</Field>
						</div>
					</div>

					{/* 观测告警阈值 */}
					<div className="card mt-3">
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
									{observability.data ? (
										<div className="text-muted small text-end">
											<div>
												上次采集：
												{observability.data.collectedAt || "-"}
											</div>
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
							<AlertThresholdsFields
								name="observabilityAlerts"
								logFileSizeBytes={observability.data?.logFileSizeBytes}
							/>
						</div>
					</div>

					{/* 统一保存 */}
					<div className="card mt-3">
						<div className="card-footer text-end">
							<Button
								type="submit"
								actionType="primary"
								className="bg-lime"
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
