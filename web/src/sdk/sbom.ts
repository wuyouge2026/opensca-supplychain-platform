import request from "./request";

export const uploadSbom = (data: any) => request.post("/sbom", data);
export const getSboms = (params?: any) => request.get("/sbom", { params });
export const getSbom = (id: string) => request.get(`/sbom/${id}`);
export const downloadSbom = (id: string) =>
  request.get(`/sbom/${id}/download`, { responseType: "blob" });
export const compareSbom = (base: string, target: string) =>
  request.get(`/sbom/compare?base=${base}&target=${target}`);
export const getSbomComponents = (id: string) => request.get(`/sbom/${id}/components`);
export const getSbomLicenses = (id: string) => request.get(`/sbom/${id}/licenses`);
export const getSbomVulnerabilities = (id: string) =>
  request.get(`/sbom/${id}/vulnerabilities`);
export const exportCycloneDx = (id: string) => request.get(`/sbom/${id}/download`);
export const exportSpdx = (id: string) => request.get(`/sbom/${id}/download`);
export const getSbomStatistics = (id: string) => request.get(`/sbom/${id}/statistics`);
