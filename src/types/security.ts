export type SeverityLevel = 'Critical' | 'High' | 'Medium' | 'Low';

export interface Finding {
  id: string;
  rule_id: string;
  tool: string;
  vulnerability_name: string;
  category: string;
  severity: SeverityLevel;
  confidence: string;
  file_name: string;
  line_number: number;
  vulnerable_line: string;
  code_snippet: string;
  explanation: string;
  security_impact: string;
  recommended_solution: string;
  before_code: string;
  after_code: string;
  change_explanation: string;
}

export interface ToolEngineStatus {
  name: string;
  installed: boolean;
  executed?: boolean;
  status: string;
  findings_count?: number;
  message: string;
  install_command: string | null;
}

export interface ToolAvailabilityMap {
  ast_engine: ToolEngineStatus;
  bandit: ToolEngineStatus;
  semgrep: ToolEngineStatus;
}

export interface ScannedFileSummary {
  file_name: string;
  lines_of_code: number;
  size_bytes: number;
  findings_count: number;
  parse_error: string | null;
}

export interface ScanSummary {
  score: number;
  max_score: number;
  rating: string;
  total_files_scanned: number;
  total_vulnerabilities: number;
  severity_counts: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  weights: Record<string, number>;
  disclaimer: string;
}

export interface ScanReport {
  report_metadata: {
    tool: string;
    generated_at: string;
    notice: string;
  };
  summary: ScanSummary;
  tools: ToolAvailabilityMap;
  scanned_files: ScannedFileSummary[];
  parse_errors: string[];
  findings: Finding[];
}

export interface UploadedPythonFile {
  id: string;
  filename: string;
  content: string;
  sizeBytes: number;
  lineCount: number;
}

export interface DeliverableFile {
  id: string;
  label: string;
  relativePath: string;
  purpose: string;
  language: string;
  sizeBytes: number;
  lineCount: number;
  content: string;
}

export type ActiveView = 'scanner' | 'dashboard' | 'compare' | 'export' | 'deliverables';
