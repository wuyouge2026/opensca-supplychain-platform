import request from "./request";

export const getWorkspaces = () => request.get("/workspaces");
export const getWorkspace = (id: string) => request.get("/workspaces/" + id);
export const createWorkspace = (data: any) => request.post("/workspaces", data);
export const updateWorkspace = (id: string, data: any) => request.put("/workspaces/" + id, data);
export const deleteWorkspace = (id: string) => request.delete("/workspaces/" + id);
export const workspaceProjects = (id: string) => request.get("/workspaces/" + id + "/projects");