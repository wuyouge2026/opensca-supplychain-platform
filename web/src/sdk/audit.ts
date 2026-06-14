import request from "./request";

export const getAuditLogs = (params?: any) => request.get("/audit", { params });
export const getAuditDetail = (id: string) => request.get(`/audit/${id}`);
