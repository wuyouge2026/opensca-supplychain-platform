import request from "./request";

export const login = (data: any) => request.post("/auth/login", data);
export const logout = () => request.post("/auth/logout");
export const refreshToken = () => request.post("/auth/refresh");
export const currentUser = () => request.get("/auth/me");