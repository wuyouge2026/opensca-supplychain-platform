export interface Tenant {
  id: string;
  name: string;
  code: string;
  description?: string;
  createdAt: string;
}

export interface TenantStats {
  projectCount: number;
  scanCount: number;
  userCount: number;
}
