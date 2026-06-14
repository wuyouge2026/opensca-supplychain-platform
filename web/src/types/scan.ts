export type ScanStatus = "pending" | "running" | "completed" | "failed";

export interface Scan {
  id: string;
  projectId: string;
  projectName: string;
  status: ScanStatus;
  progress: number;
  engine: string;
  createdAt: string;
  completedAt?: string;
}

export interface ScanResult {
  scanId: string;
  status: string;
  projectName: string;
  overallScore: number;
  overallLevel: string;
  totalComponents: number;
  totalFindings: number;
  reportPaths: string[];
}

export interface ScanLog {
  timestamp: string;
  level: string;
  message: string;
}
