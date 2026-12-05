import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
	type AlertThresholds,
	getAlertThresholds,
	updateAlertThresholds,
} from "src/api/backend";

const useAlertThresholds = (options = {}) => {
	return useQuery<AlertThresholds, Error>({
		queryKey: ["alert-thresholds"],
		queryFn: getAlertThresholds,
		staleTime: 0,
		...options,
	});
};

const useSetAlertThresholds = () => {
	const queryClient = useQueryClient();
	return useMutation<AlertThresholds, Error, AlertThresholds>({
		mutationFn: (values) => updateAlertThresholds(values),
		onSuccess: (data) => {
			queryClient.setQueryData(["alert-thresholds"], data);
			// 阈值变化会影响推送页的 gate 状态，一并刷新。
			queryClient.invalidateQueries({ queryKey: ["notification-channels"] });
			queryClient.invalidateQueries({ queryKey: ["observability"] });
		},
	});
};

export { useAlertThresholds, useSetAlertThresholds };
