import request from "./request";

export const getReports = () => request.get("/reports");
export const downloadReport = (scanId: string, format: string) =>
  request.get("/reports/" + scanId + "/download?format=" + format, { responseType: "blob" });
