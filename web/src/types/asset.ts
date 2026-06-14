export interface Asset {
  id: string;
  name: string;
  version: string;
  ecosystem: string;
  supplier: string;
  riskScore: number;
  license: string;
}

export interface AssetDetail extends Asset {
  purl: string;
  vulnerabilities: AssetVuln[];
  supplierInfo?: any;
  sbomRef?: string;
}

export interface AssetVuln {
  cveId: string;
  severity: string;
  cvss: number;
  description: string;
}
