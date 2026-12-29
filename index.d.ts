export interface BoundaryFinding {
  rule_id: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  title: string;
  file: string;
  line: number;
}

export interface ScanReport {
  ok: boolean;
  target: string;
  files_scanned: number;
  security_score_100: number;
  counts_by_severity: Record<string, number>;
  findings: BoundaryFinding[];
  advisory: string;
}

export interface EvalCalibrationReport {
  ok: boolean;
  items_calibrated: number;
  grand_mean_score: number;
  pooled_retest_std_pts: number;
  mean_retest_spread_pts: number;
  single_item_95pct_noise_floor_pts: number;
  suite_minimum_detectable_effect_pts: number;
  recommendation: string;
  advisory: string;
}

export function scanPath(targetPath?: string): ScanReport;
export function scanMarkdown(targetPath?: string): string;
export function calibrateEvals(jsonlPath: string): EvalCalibrationReport;
