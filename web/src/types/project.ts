export interface Project {
  id: string;
  name: string;
  description: string;
  tenantId: string;
  workspaceId: string;
  ownerId: string;
  riskScore: number;
  scanCount: number;
  findingCount: number;
  assetCount: number;
  createdAt: string;
}

export interface ProjectOverview {
  totalScans: number;
  totalComponents: number;
  totalFindings: number;
  riskScore: number;
  riskLevel: string;
  lastScanAt: string;
}
