export interface Sbom {
  id: string;
  projectId: string;
  format: "cyclonedx" | "spdx";
  version: string;
  componentCount: number;
  createdAt: string;
}

export interface SbomComponent {
  name: string;
  version: string;
  purl: string;
  license: string;
  hashes: string[];
}

export interface SbomDiff {
  added: SbomComponent[];
  removed: SbomComponent[];
  versionChanged: { name: string; from: string; to: string }[];
  licenseChanged: { name: string; from: string; to: string }[];
  summary: { added: number; removed: number; changed: number; total: number };
}
