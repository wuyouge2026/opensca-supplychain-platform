import request from "./request";

export const getTenants = () => request.get("/tenants");
export const getTenant = (id: string) => request.get("/tenants/" + id);
export const createTenant = (data: any) => request.post("/tenants", data);
export const updateTenant = (id: string, data: any) => request.put("/tenants/" + id, data);
export const deleteTenant = (id: string) => request.delete("/tenants/" + id);
export const getTenantStats = (id: string) => request.get("/tenants/" + id + "/stats");