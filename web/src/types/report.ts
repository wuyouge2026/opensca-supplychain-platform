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

/** 综合报告生成请求（POST /api/projects/{projectId}/reports/composite）。 */
export interface CompositeReportRequest {
  /** 检测表评估作业 ID（综合报告以作业为锚点） */
  assessmentId: number;
  /** 绑定的扫描任务 ID（可选；作业已绑定主扫描时可省略） */
  scanTaskId?: number;
  /** 报告参数（报告编号/密级/日期/签署栏；缺省由后端自动生成编号与评估日期） */
  params?: Record<string, unknown>;
}

/** 综合报告生成响应（report 表登记行）。 */
export interface CompositeReportResult {
  reportId: number;
  objectKey: string;
  sizeBytes: number;
}
