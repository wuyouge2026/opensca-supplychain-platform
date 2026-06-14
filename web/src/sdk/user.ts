import request from "./request";

export const getUsers = () => request.get("/users");
export const getUser = (id: string) => request.get(`/users/${id}`);
export const createUser = (data: any) => request.post("/users", data);
export const updateUser = (id: string, data: any) => request.put(`/users/${id}`, data);
export const deleteUser = (id: string) => request.delete(`/users/${id}`);
export const getUserRoles = () => request.get("/users/roles");
export const updateUserRole = (id: string, role: string) =>
  request.put(`/users/${id}/role`, { role });
