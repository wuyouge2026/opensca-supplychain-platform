import request from "./request";

export const getFindings = (params?: any) => request.get("/findings", { params });
export const getFinding = (id: string) => request.get("/findings/" + id);
export const updateFindingStatus = (id: string, data: any) => request.put("/findings/" + id + "/status", data);
export const bulkUpdateFindings = (data: any) => request.put("/findings/status", data);
export const getFindingTimeline = (id: string) => request.get("/findings/" + id + "/timeline");
export const getFindingEvidence = (id: string) => request.get("/findings/" + id + "/evidence");
export const getFindingRetest = (id: string) => request.get("/findings/" + id + "/retest");
export const acceptRisk = (id: string) => request.post("/findings/" + id + "/accept");
export const markFalsePositive = (id: string) => request.post("/findings/" + id + "/false-positive");