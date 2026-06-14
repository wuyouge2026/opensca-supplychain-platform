import request from "./request";

export const getSystemConfig = () => request.get("/system/config");
export const updateSystemConfig = (data: any) => request.put("/system/config", data);
export const getEngineConfig = () => request.get("/system/engines");
export const updateEngineConfig = (data: any) => request.put("/system/engines", data);
export const getSystemLogs = (params?: any) => request.get("/system/logs", { params });
export const getSystemHealth = () => request.get("/system/health");
