import request from "./request";

export const getAssets = (params?: any) => request.get("/assets", { params });
export const getAsset = (id: string) => request.get(`/assets/${id}`);
export const createAsset = (data: any) => request.post("/assets", data);
export const updateAsset = (id: string, data: any) => request.put(`/assets/${id}`, data);
export const deleteAsset = (id: string) => request.delete(`/assets/${id}`);
export const getAssetVulnerabilities = (id: string) =>
  request.get(`/assets/${id}/vulnerabilities`);
export const getAssetSupplier = (id: string) => request.get(`/assets/${id}/supplier`);
export const getAssetSbom = (id: string) => request.get(`/assets/${id}/sbom`);
