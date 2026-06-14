import request from "./request";

export const uploadSbom = (data: any) => request.post("/sbom", data);
export const getSboms = () => request.get("/sbom");
export const getSbom = (id: string) => request.get(`/sbom/${id}`);
export const compareSbom = (base: string, target: string) =>
  request.get(`/sbom/compare?base=${base}&target=${target}`);
export const getSbomComponents = (id: string) => request.get(`/sbom/${id}/components`);
export const getSbomLicenses = (id: string) => request.get(`/sbom/${id}/licenses`);
export const getSbomVulnerabilities = (id: string) =>
  request.get(`/sbom/${id}/vulnerabilities`);
export const exportCycloneDx = (id: string) => request.get(`/sbom/${id}/cyclonedx`);
export const exportSpdx = (id: string) => request.get(`/sbom/${id}/spdx`);
export const getSbomStatistics = (id: string) => request.get(`/sbom/${id}/statistics`);
