import request from "./request";

export const getProjects = () => request.get("/projects");
export const getProject = (id: string) => request.get(`/projects/${id}`);
export const createProject = (data: any) => request.post("/projects", data);
export const updateProject = (id: string, data: any) => request.put(`/projects/${id}`, data);
export const deleteProject = (id: string) => request.delete(`/projects/${id}`);
export const getProjectOverview = (id: string) => request.get(`/projects/${id}/overview`);
export const getProjectAssets = (id: string) => request.get(`/projects/${id}/assets`);
export const getProjectFindings = (id: string) => request.get(`/projects/${id}/findings`);
export const getProjectSbom = (id: string) => request.get(`/projects/${id}/sbom`);
export const getProjectScans = (id: string) => request.get(`/projects/${id}/scans`);
export const getProjectReports = (id: string) => request.get(`/projects/${id}/reports`);
export const exportEvidence = (id: string) =>
  request.get(`/projects/${id}/evidence/export`, { responseType: "blob" });
