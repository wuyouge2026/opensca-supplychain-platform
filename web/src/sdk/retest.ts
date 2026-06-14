import request from "./request";

export const createRetest = (id: string, data: any) =>
  request.post(`/findings/${id}/retest`, data);
export const getRetests = () => request.get("/retests");
export const getRetest = (id: string) => request.get(`/retests/${id}`);
