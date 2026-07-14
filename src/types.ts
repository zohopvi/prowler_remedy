export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational' | string;
export type FindingStatus = 'PASS' | 'FAIL' | 'MANUAL' | string;

export interface OcsfFinding {
  message?: string;
  metadata?: {
    event_code?: string;
    product?: { name?: string; version?: string };
  };
  severity?: Severity;
  status_code?: FindingStatus;
  status_detail?: string;
  finding_info?: {
    title?: string;
    desc?: string;
    uid?: string;
    created_time_dt?: string;
  };
  cloud?: {
    account?: { uid?: string; name?: string };
    region?: string;
    provider?: string;
  };
  resources?: Array<{
    uid?: string;
    name?: string;
    type?: string;
    group?: { name?: string };
    region?: string;
  }>;
  remediation?: {
    desc?: string;
    references?: string[];
  };
  risk_details?: string;
  time_dt?: string;
  unmapped?: {
    scan_id?: string;
    categories?: string[];
    additional_urls?: string[];
    compliance?: Record<string, string[]>;
  };
}

export interface CustomerProfile {
  id: string;
  name: string;
  accountId: string;
  roleArn: string;
  regions: string[];
  environment: 'Development' | 'Staging' | 'Production';
  repository: string;
  statePrefix: string;
  compliance: string[];
  tags: Record<string, string>;
}

export interface HistoryEvent {
  id: string;
  type: 'upload' | 'view' | 'generated' | 'verification' | 'customer';
  title: string;
  detail: string;
  timestamp: string;
  checkId?: string;
  accountId?: string;
  status?: string;
}

export interface ReportState {
  name: string;
  importedAt: string;
  findings: OcsfFinding[];
}
