export interface User {
  id: string;
  username: string;
  email: string;
  phone?: string;
  avatar?: string;
  role: string;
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
  message: string;
}
