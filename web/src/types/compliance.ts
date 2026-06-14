export interface ComplianceControl {
  id: string;
  name: string;
  description: string;
  severity: string;
  status: "compliant" | "partial" | "non_compliant" | "not_covered";
  matchedRules: string[];
  evaluationItems: string[];
}

export interface ComplianceCheckResult {
  projectName: string;
  scanId: string;
  controls: ComplianceControl[];
  compliantCount: number;
  partialCount: number;
  nonCompliantCount: number;
  totalCount: number;
  overallStatus: string;
}
