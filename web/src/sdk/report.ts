import request from "./request";

export const getReports = (params?: any) => request.get("/reports", { params });
export const getReport = (id: string) => request.get("/reports/" + id);
export const downloadReport = (id: string) =>
  request.get("/reports/" + id + "/download", { responseType: "blob" });
