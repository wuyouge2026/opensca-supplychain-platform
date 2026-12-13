export interface User {
  id: string;
  username: string;
  email: string;
  phone?: string;
  avatar?: string;
  /** 主角色：仅展示/日志用（后端 R20 派生），不得用于任何权限判定。 */
  role: string;
  /** 角色集合：判权的唯一依据（见 access/identity）；缺席时回退单值 role（旧后端响应）。 */
  roles?: string[];
  status: "enabled" | "disabled";
  createdAt: string;
}

export interface LoginRequest {
  username: string;
  password: string;
}

export interface LoginResponse {
  token: string;
  username: string;
  role: string;
  /** 角色集合（判权用），与 role 由后端同一份集合派生。 */
  roles?: string[];
  message: string;
}
