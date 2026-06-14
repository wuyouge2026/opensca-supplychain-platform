import request from "./request";

export const getSuppliers = () => request.get("/suppliers");
export const getSupplier = (id: string) => request.get(`/suppliers/${id}`);
export const createSupplier = (data: any) => request.post("/suppliers", data);
export const updateSupplier = (id: string, data: any) => request.put(`/suppliers/${id}`, data);
export const deleteSupplier = (id: string) => request.delete(`/suppliers/${id}`);
export const getSupplierAssets = (id: string) => request.get(`/suppliers/${id}/assets`);
export const getSupplierScore = (id: string) => request.get(`/suppliers/${id}/score`);
export const getSupplierAudit = (id: string) => request.get(`/suppliers/${id}/audit`);
