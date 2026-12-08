import { invoke, isTauri } from "@tauri-apps/api/core";

export type RiskLevel = "safe" | "caution" | "deep";
export type RuleCategory = "cad" | "wps" | "office" | "comm_browser" | "system";
export type ScheduleFrequency = "daily" | "weekly" | "monthly";
export type DedupCat = "all" | "archive" | "media" | "doc" | "cad" | "other";

export interface CleanRule {
  id: string; name: string; category: RuleCategory; description: string; risk: RiskLevel;
  defaultChecked: boolean; targetKind: "directory_scan" | "recycle_bin"; volatileCache: boolean;
  pathPatterns: string[]; extensions: string[]; filenamePrefixes: string[];
  minAgeDays: number; protectProcesses: string[]; safetyNote: string;
}
export interface ScannedFileItem { path: string; sizeBytes: number; modifiedTs: number; }
export interface RuleScanResult {
  rule: CleanRule; totalBytes: number; fileCount: number; sampleFiles: ScannedFileItem[];
  activeProcesses: string[]; skippedLockedOrDenied: number;
}
export interface ScanSummary {
  scannedAt: string; durationMs: number; totalReclaimableBytes: number; safeReclaimableBytes: number;
  totalFileCount: number; runningAlerts: { appLabel: string; processName: string; advice: string }[];
  results: RuleScanResult[];
}
export interface DiskSpaceInfo {
  drive: string; totalBytes: number; availableBytes: number; usedBytes: number;
  usedPercent: number; isPortableMode: boolean; currentExePath: string; dataDirPath: string;
}
export interface CleanReport {
  finishedAt: string; durationMs: number; triggerMode: string; freedBytes: number;
  deletedCount: number; skippedCount: number; skippedRunningRules: string[]; useRecycleBin: boolean;
  details: { ruleId: string; ruleName: string; freedBytes: number; deletedCount: number; skippedCount: number }[];
}
export interface CleanActionResult { report: CleanReport; updatedSummary: ScanSummary | null; disk: DiskSpaceInfo; }
export interface ScheduleConfig {
  enabled: boolean; frequency: ScheduleFrequency; timeOfDay: string; dayOfPeriod: number;
  runOnlyWhenIdle: boolean; useRecycleBin: boolean; selectedRuleIds: string[]; registeredExePath: string | null;
}
export interface ScheduleStatus {
  config: ScheduleConfig; taskExistsInOs: boolean; pathDrifted: boolean; currentExePath: string; taskName: string;
}
export interface DedupConfig {
  enabled: boolean; scanDirs: string[]; minSizeKb: number; idleMinutes: number;
  windowAllDay: boolean; windowStart: string; windowEnd: string;
  skipCadDrawings?: boolean; registeredExePath: string | null;
}
export interface DupFileItem {
  path: string; name: string; createdTs: number; modifiedTs: number;
  isKeeper: boolean; isEarliest: boolean; suggestedRemove: boolean; roleTag: string;
}
export interface DupGroup {
  hash: string; sizeBytes: number; reclaimableBytes: number; category: string; files: DupFileItem[];
}
export interface DedupReport {
  scannedAt: string; finishedTs: number; durationMs: number; triggerMode: string;
  interruptedByUser: boolean; scannedFiles: number; cacheHits: number;
  totalWastedBytes: number; groups: DupGroup[];
}
export interface DedupPresetDir { label: string; path: string; }
export interface DedupOverview {
  config: DedupConfig; taskExistsInOs: boolean; currentIdleSecs: number;
  presets: DedupPresetDir[]; lastReport: DedupReport | null;
}
export interface DedupDeleteResult {
  freedBytes: number; deletedCount: number; skippedModifiedOrProtected: number; report: DedupReport;
}
export interface AppConfig {
  useRecycleBin: boolean; globalRecentGuardHours: number; excludedPaths: string[];
  customRuleAgeDays: Record<string, number>; schedule: ScheduleConfig; dedup?: DedupConfig;
}
export interface LargeFileEntry {
  path: string; name: string; sizeBytes: number; modifiedTs: number; tag: string; advice: string;
}
export interface OfficeStorageAdvisorItem {
  appName: string; path: string; sizeBytes: number; advice: string; exists: boolean;
}
export interface TargetDriveOption { mountPoint: string; availableBytes: number; totalBytes: number; }
export interface WpsFolderStatus {
  id: string; kind: "cloud_sync" | "local_backup" | string; title: string; path: string;
  cDriveBytes: number; fileCount: number; alreadyMigrated: boolean;
  targetBroken: boolean; hasCloudStubs: boolean;
  migratedTarget: string | null; manualGuide: string;
}
export interface WpsRelocationOverview {
  wpsInstalledOnC: boolean; totalCBytes: number; shouldAlert: boolean;
  editorRunning: string[]; daemonRunning: string[];
  targetDrives: TargetDriveOption[]; folders: WpsFolderStatus[];
}
export interface WpsRelocateResult {
  folderId: string; newTargetPath: string; freedCBytes: number;
  movedFiles: number; durationMs: number; overview: WpsRelocationOverview;
}
export interface DriveFitOption {
  mountPoint: string; targetRoot: string; availableBytes: number; totalBytes: number; canFit: boolean;
}
export interface UserFolderItem {
  id: string; name: string; currentPath: string; onCDrive: boolean;
  sizeBytes: number; fileCount: number; onedriveManaged: boolean; hasCloudStubs: boolean;
}
export interface UserFoldersOverview {
  anyOnC: boolean; countOnC: number; totalCBytes: number; requiredBytes: number;
  selfInSource: boolean; onedriveFolders: string[]; activeApps: string[];
  drives: DriveFitOption[]; folders: UserFolderItem[];
}
export interface UserFoldersRelocateResult {
  targetBackupRoot: string; migratedFolders: string[]; freedCBytes: number;
  movedFiles: number; durationMs: number; overview: UserFoldersOverview;
}

export const api = {
  checkOrgAuth: () => (isTauri() ? invoke<boolean>("check_org_auth") : Promise.resolve(true)),
  getRulesCatalog: () => (isTauri() ? invoke<CleanRule[]>("get_rules_catalog") : Promise.resolve([])),
  getDiskOverview: () => isTauri()
    ? invoke<DiskSpaceInfo>("get_disk_overview")
    : Promise.resolve<DiskSpaceInfo>({
        drive: "C:\\", totalBytes: 274877906944, availableBytes: 30064771072, usedBytes: 244813135872,
        usedPercent: 89.1, isPortableMode: true, currentExePath: "D:\\Tools\\OfficeClean.exe", dataDirPath: "C:\\OfficeClean",
      }),
  scanJunk: () => invoke<ScanSummary>("scan_junk"),
  cleanSelected: (request: { ruleIds: string[]; useRecycleBin: boolean; ignoreRunningProcesses: boolean }) =>
    invoke<CleanActionResult>("clean_selected", { request }),
  getAppConfig: () => invoke<AppConfig>("get_app_config"),
  updateAppConfig: (newConfig: AppConfig) => invoke<AppConfig>("update_app_config", { newConfig }),
  getScheduleInfo: () => invoke<ScheduleStatus>("get_schedule_info"),
  saveSchedule: (schedule: ScheduleConfig) => invoke<ScheduleStatus>("save_schedule", { schedule }),
  repairSchedulePath: () => invoke<ScheduleStatus>("repair_schedule_path"),
  getCleanHistory: () => (isTauri() ? invoke<CleanReport[]>("get_clean_history") : Promise.resolve([])),
  scanLargeFiles: (minSizeMb: number, limit: number) => invoke<LargeFileEntry[]>("scan_large_files", { minSizeMb, limit }),
  getStorageAdvisors: () => invoke<OfficeStorageAdvisorItem[]>("get_storage_advisors"),
  getWpsRelocation: () => (isTauri() ? invoke<WpsRelocationOverview>("get_wps_relocation") : Promise.resolve<WpsRelocationOverview | null>(null)),
  relocateWpsDir: (folderId: string, targetDrive: string) => invoke<WpsRelocateResult>("relocate_wps_dir", { folderId, targetDrive }),
  repairWpsJunction: (folderId: string) => invoke<WpsRelocationOverview>("repair_wps_junction", { folderId }),
  getUserFoldersStatus: () => (isTauri() ? invoke<UserFoldersOverview>("get_user_folders_status") : Promise.resolve<UserFoldersOverview | null>(null)),
  relocateUserFolders: (targetDrive: string) => invoke<UserFoldersRelocateResult>("relocate_user_folders", { targetDrive }),
  getDedupState: () => (isTauri() ? invoke<DedupOverview>("get_dedup_state") : Promise.resolve<DedupOverview | null>(null)),
  saveDedupSettings: (config: DedupConfig) => invoke<DedupOverview>("save_dedup_settings", { config }),
  runDedupNow: (config: DedupConfig) => invoke<DedupReport>("run_dedup_now", { config }),
  deleteDedupFiles: (paths: string[]) => invoke<DedupDeleteResult>("delete_dedup_files", { paths }),
  pickFoldersDialog: () => invoke<string[]>("pick_folders_dialog"),
  openInExplorer: (path: string) => invoke<void>("open_in_explorer", { path }),
};

export function fmtBytes(b: number): string {
  if (!b || b <= 0) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(Math.floor(Math.log(b) / Math.log(1024)), u.length - 1);
  const v = b / Math.pow(1024, i);
  return `${v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)} ${u[i]}`;
}

const p2 = (n: number) => (n < 10 ? `0${n}` : `${n}`);
export function fmtDateTime(ts: number): string {
  if (!ts || ts <= 0) return "-";
  const d = new Date(ts > 1e11 ? ts : ts * 1000);
  return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`;
}
export const fmtDate = (ts: number) => (ts > 0 ? fmtDateTime(ts).slice(0, 10) : "-");

export const CATEGORIES: Record<RuleCategory, { title: string; sub: string; order: number }> = {
  cad: { title: "CAD 制图软件专项", sub: "AutoCAD / 中望 / 浩辰 临时交换碎片、组件缓存与超期快照", order: 1 },
  wps: { title: "WPS Office 办公专项", sub: "WPS 运行缓存、内置网页与 14 天前旧自动备份瘦身", order: 2 },
  office: { title: "Microsoft Office 专项", sub: "Word / Excel / PPT 加载项缓存、遥测日志与过期恢复文件", order: 3 },
  comm_browser: { title: "办公沟通与多账号浏览器", sub: "Edge / Chrome 全 Profile 网页缓存及微信/企微/钉钉/飞书小程序缓存", order: 4 },
  system: { title: "Windows 系统与显卡缓存", sub: "临时目录、崩溃转储 (*.dmp)、CAD 显卡着色器缓存与回收站", order: 5 },
};

export const RISKS: Record<RiskLevel, { label: string; cls: string; hint: string }> = {
  safe: { label: "安全推荐", cls: "b-safe", hint: "纯缓存与过期垃圾，支持后台自动静默清理" },
  caution: { label: "谨慎核实", cls: "b-warn", hint: "历史快照/备份或回收站，建议人工核实后勾选" },
  deep: { label: "需管理员", cls: "b-deep", hint: "系统级缓存，需右键以管理员身份运行本程序" },
};

export const WEEKDAYS = [[1, "每周一"], [2, "每周二"], [3, "每周三"], [4, "每周四"], [5, "每周五（推荐）"], [6, "每周六"], [7, "每周日"]] as const;
export const DEDUP_CATS: readonly [DedupCat, string][] = [
  ["all", "全部类型"],
  ["doc", "办公文档与PDF"],
  ["archive", "安装包与压缩包"],
  ["media", "视频与图片"],
  ["cad", "CAD图纸(谨慎)"],
  ["other", "其他"],
];
export const TRIGGER_LABELS: Record<string, string> = {
  scheduled: "定期自动清理",
  profile_relocate: "个人资料整体迁移",
  wps_relocate: "WPS无损搬迁",
  dedup_clean: "重复文件清理",
  manual: "手动清理",
};
