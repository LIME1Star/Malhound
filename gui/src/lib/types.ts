// Shared finding shapes, mirroring the orchestrator's findings table.
export interface Finding {
  id: number;
  sample_id: number;
  stage: string;
  kind: string;
  data: any;
  created_at: number;
}

export interface Sample {
  id: number;
  investigation_id: number;
  sha256: string;
  file_name: string;
  size: number;
  analysis_status: string;
}
