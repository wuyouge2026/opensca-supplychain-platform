export type Severity = "critical" | "high" | "medium" | "low";

export interface Finding {
  id: string;
  title: string;
  cve: string;
  component: string;
  version: string;
  severity: Severity;
  status: string;
  projectId: string;
  discoveredAt: string;
}

export interface FindingDetail extends Finding {
  description: string;
  recommendation: string;
  affectedVersion: string;
  fixedVersion: string;
  cvss: number;
  timeline: FindingEvent[];
  evidence?: any[];
}

export interface FindingEvent {
  action: string;
  user: string;
  timestamp: string;
  detail: string;
}
