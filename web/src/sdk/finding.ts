import request from "./request";

export const getFindings = (params?: any) => request.get("/findings", { params });
export const getFinding = (id: string) => request.get("/findings/" + id);
export const submitReview = (id: string, data: any) => request.post("/findings/" + id + "/review", data);
export const submitRetest = (id: string, data: any) => request.post("/findings/" + id + "/retest", data);
export const getFindingTimeline = (id: string) => request.get("/findings/" + id);