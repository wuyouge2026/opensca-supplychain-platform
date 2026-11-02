export interface Report {
  id: string;
  name: string;
  projectName: string;
  format: string;
  status: string;
  generatedAt: string;
  score?: number;
  level?: string;
  components?: number;
  findings?: number;
}
