import request from "./request";

export const getMembers = (projectId: string) =>
  request.get(`/projects/${projectId}/members`);
export const addMember = (projectId: string, data: any) =>
  request.post(`/projects/${projectId}/members`, data);
export const updateMember = (projectId: string, userId: string, data: any) =>
  request.put(`/projects/${projectId}/members/${userId}`, data);
export const removeMember = (projectId: string, userId: string) =>
  request.delete(`/projects/${projectId}/members/${userId}`);
export const getMemberPermissions = (projectId: string, userId: string) =>
  request.get(`/projects/${projectId}/members/${userId}/permissions`);
