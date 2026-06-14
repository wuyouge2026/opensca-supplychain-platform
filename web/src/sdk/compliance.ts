import request from "./request";

export const getControls = () => request.get("/compliance/controls");
export const checkCompliance = (scanId: string) =>
  request.get(`/compliance/check/${scanId}`);
