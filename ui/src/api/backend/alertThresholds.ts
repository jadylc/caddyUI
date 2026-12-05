import * as api from "./base";
import type { AlertThresholds } from "./models";

// 观测告警阈值读写。阈值是全局一份，供所有渠道共用；
// 放在推送通知页面配置，让用户勾选事件时就地完成阈值设置。
export async function getAlertThresholds(): Promise<AlertThresholds> {
	return await api.get({
		url: "/caddy/observability/alerts",
	});
}

export async function updateAlertThresholds(data: AlertThresholds): Promise<AlertThresholds> {
	return await api.put({
		url: "/caddy/observability/alerts",
		data,
	});
}
