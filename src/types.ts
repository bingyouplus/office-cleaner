export type RiskLevel = "safe" | "caution" | "deep";

export type RuleCategory =
  | "cad"
  | "wps"
  | "office"
  | "comm_browser"
  | "system";

export type RuleTargetKind = "directory_scan" | "recycle_bin";

export interface CleanRule {
  id: string;
  name: string;
  category: RuleCategory;
  description: string;
  risk: RiskLevel;
  defaultChecked: boolean;
  targetKind: RuleTargetKind;
  pathPatterns: string[];
  extensions: string[];
  filenamePrefixes: string[];
  minAgeDays: number;
  protectProcesses: string[];
  safetyNote: string;
}

export interface ScannedFileItem {
  path: string;
  sizeBytes: number;
  modifiedTs: number;
}

export interface RuleScanResult {
  rule: CleanRule;
  totalBytes: number;
  fileCount: number;
  sampleFiles: ScannedFileItem[];
  activeProcesses: string[];
  skippedLockedOrDenied: number;
}

export interface RunningAppAlert {
  appLabel: string;
  processName: string;
  advice: string;
}

export interface ScanSummary {
  scannedAt: string;
  durationMs: number;
  totalReclaimableBytes: number;
  safeReclaimableBytes: number;
  totalFileCount: number;
  runningAlerts: RunningAppAlert[];
  results: RuleScanResult[];
}

export interface DiskSpaceInfo {
  drive: string;
  totalBytes: number;
  availableBytes: number;
  usedBytes: number;
  usedPercent: number;
  isPortableMode: boolean;
  currentExePath: string;
  dataDirPath: string;
}

export interface CleanRequest {
  ruleIds: string[];
  useRecycleBin: boolean;
  ignoreRunningProcesses: boolean;
}

export interface RuleCleanDetail {
  ruleId: string;
  ruleName: string;
  freedBytes: number;
  deletedCount: number;
  skippedCount: number;
}

export interface CleanReport {
  finishedAt: string;
  triggerMode: "manual" | "scheduled" | string;
  freedBytes: number;
  deletedCount: number;
  skippedCount: number;
  skippedRunningRules: string[];
  useRecycleBin: boolean;
  details: RuleCleanDetail[];
}

export type ScheduleFrequency = "daily" | "weekly" | "monthly";

export interface ScheduleConfig {
  enabled: boolean;
  frequency: ScheduleFrequency;
  timeOfDay: string;
  dayOfPeriod: number;
  runOnlyWhenIdle: boolean;
  useRecycleBin: boolean;
  selectedRuleIds: string[];
  registeredExePath: string | null;
}

export interface ScheduleStatus {
  config: ScheduleConfig;
  taskExistsInOs: boolean;
  pathDrifted: boolean;
  currentExePath: string;
  taskName: string;
}

export interface AppConfig {
  useRecycleBin: boolean;
  globalRecentGuardHours: number;
  excludedPaths: string[];
  customRuleAgeDays: Record<string, number>;
  schedule: ScheduleConfig;
}

export interface LargeFileEntry {
  path: string;
  name: string;
  sizeBytes: number;
  modifiedTs: number;
  tag: string;
  advice: string;
}

export interface OfficeStorageAdvisorItem {
  appName: string;
  path: string;
  sizeBytes: number;
  advice: string;
  exists: boolean;
}
