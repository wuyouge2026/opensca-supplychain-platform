import request from "./request";

export const createScan = (data: any) => request.post("/scans", data);
export const getScans = () => request.get("/scans");
export const getScan = (id: string) => request.get("/scans/" + id);
export const cancelScan = (id: string) => request.post("/scans/" + id + "/cancel");
export const retryScan = (id: string) => request.post("/scans/" + id + "/retry");
export const getScanResult = (id: string) => request.get("/scans/" + id);
export const getScanLog = (id: string) => request.get("/scans/" + id);
export const getScanAssets = (id: string) => request.get("/scans/" + id);
export const getScanFindings = (id: string) => request.get("/findings?scanTaskId=" + id);
export const getScanSbom = (id: string) => request.get("/sbom?scanTaskId=" + id);