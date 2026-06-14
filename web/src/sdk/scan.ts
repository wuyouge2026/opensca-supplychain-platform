import request from "./request";

export const createScan = (data: any) => request.post("/scan", data);
export const getScans = () => request.get("/scan");
export const getScan = (id: string) => request.get("/scan/" + id);
export const cancelScan = (id: string) => request.post("/scan/" + id + "/cancel");
export const retryScan = (id: string) => request.post("/scan/" + id + "/retry");
export const getScanResult = (id: string) => request.get("/scan/" + id + "/result");
export const getScanLog = (id: string) => request.get("/scan/" + id + "/log");
export const getScanAssets = (id: string) => request.get("/scan/" + id + "/assets");
export const getScanFindings = (id: string) => request.get("/scan/" + id + "/findings");
export const getScanSbom = (id: string) => request.get("/scan/" + id + "/sbom");