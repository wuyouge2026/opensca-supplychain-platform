import request from "./request";

export const exportEvidence = (projectId: string) =>
  request.get(`/projects/${projectId}/evidence/export`, { responseType: "blob" });
