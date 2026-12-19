import { invoke, isTauri } from "@tauri-apps/api/core";

export type RiskLevel = "safe" | "caution" | "deep";
export type RuleCategory = "cad" | "wps" | "office" | "comm_browser" | "system";
export type ScheduleFrequency = "daily" | "weekly" | "monthly";
export type DedupTypeKey = "office" | "pdf_doc" | "image" | "video" | "audio" | "cad" | "archive" | "other";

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
  skippedDeniedDirs?: number; hasNetworkFiles?: boolean; warnings?: string[];
  totalWastedBytes: number; groups: DupGroup[];
}
export interface DedupProgress {
  running: boolean; stage: string; stageLabel: string;
  scannedFiles: number; matchedCandidates: number; processedCandidates: number;
  skippedDeniedDirs: number; currentPath: string; elapsedMs: number;
}
export interface DedupDirCheck {
  inputPath: string; resolvedPath: string; isNetwork: boolean;
  reachable: boolean; credUser: string | null; statusLabel: string; detail: string;
}
export interface DedupPresetDir { label: string; path: string; }
export interface DedupOverview {
  config: DedupConfig; taskExistsInOs: boolean; currentIdleSecs: number;
  presets: DedupPresetDir[]; lastReport: DedupReport | null;
}
export interface DedupDeleteResult {
  freedBytes: number; deletedCount: number;
  nasDeletedCount?: number; permissionDeniedCount?: number;
  skippedModifiedOrProtected: number; report: DedupReport;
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
  mountPoint: string; targetRoot: string; availableBytes: number; totalBytes: number;
  writable: boolean; blockReason: string | null; canFit: boolean;
}
export interface UserFolderItem {
  id: string; name: string; currentPath: string; onCDrive: boolean;
  sizeBytes: number; fileCount: number; onedriveManaged: boolean; hasCloudStubs: boolean;
}
export interface UserFoldersOverview {
  currentUser: string; isElevated: boolean;
  anyOnC: boolean; countOnC: number; totalCBytes: number; requiredBytes: number;
  selfInSource: boolean; onedriveFolders: string[]; activeApps: string[];
  drives: DriveFitOption[]; folders: UserFolderItem[];
}
export interface UserFoldersRelocateResult {
  targetBackupRoot: string; migratedFolders: string[]; freedCBytes: number;
  movedFiles: number; durationMs: number; overview: UserFoldersOverview;
}
export type StartupAdvice = "recommend_disable" | "optional" | "protected";
export interface StartupEntry {
  id: string; name: string; rawKey: string; command: string; sourceLabel: string;
  enabled: boolean; requiresAdmin: boolean; canToggle: boolean;
  advice: StartupAdvice; reason: string;
}
export interface SystemTweakItem {
  id: string; title: string; category: string; description: string;
  safetyNote: string; recommended: boolean; optimized: boolean;
}
export interface OptimizerOverview {
  isElevated: boolean; startupItems: StartupEntry[]; tweaks: SystemTweakItem[];
  recommendDisableCount: number; pendingTweaksCount: number;
  hasBackup: boolean; backupUpdatedAt: string | null;
}
export interface OptimizerActionResult {
  disabledStartups: number; appliedTweaks: number; overview: OptimizerOverview;
}
export interface LockingProcessItem {
  pid: number; name: string; exePath: string;
  kind: "safe_bg" | "active_editor" | "explorer" | "system" | "normal" | string;
  reason: string; canKill: boolean;
}
export interface FileLockReport {
  targetPath: string; exists: boolean;
  processes: LockingProcessItem[]; lockHintFiles: string[];
}
export interface AppRemnantItem {
  id: string; appName: string; path: string; oldVersion: string; keptVersion: string;
  sizeBytes: number; modifiedTs: number; requiresAdmin: boolean; canClean: boolean;
}
export interface HeavyFolderItem {
  path: string; name: string; sizeBytes: number; fileCount: number; tag: string; advice: string;
}
export interface ContextMenuItem {
  clsid: string; name: string; dllPath: string; scopeLabel: string;
  enabled: boolean; advice: "recommend_disable" | "optional" | "keep" | string; reason: string;
}
export interface ContextMenuOverview {
  items: ContextMenuItem[]; recommendCount: number;
  hasBackup: boolean; backupUpdatedAt: string | null;
}
export interface FirstAidResult {
  actionId: string; success: boolean; message: string;
}
export interface ChatCleanBucket {
  id: string; appName: string; categoryTitle: string; pathHint: string;
  sizeBytes: number; fileCount: number; cleanable: boolean; defaultChecked: boolean;
  safetyNote: string; sampleFiles: string[];
}
export interface ChatStorageOverview {
  detectedRoots: string[]; minAgeDays: number;
  cleanableBytes: number; protectedBytes: number; buckets: ChatCleanBucket[];
}
export interface SimpleCleanResult {
  freedBytes: number; deletedCount: number; skippedCount: number; message: string;
}
export interface SystemGiantsOverview {
  isElevated: boolean; hasBattery: boolean; deviceKindLabel: string; totalRamBytes: number;
  hiberEnabled: boolean; hiberMode: "off" | "reduced" | "full" | string; hiberModeLabel: string;
  hiberfilBytes: number; estSaveReducedBytes: number; estSaveOffBytes: number;
  pagefileBytes: number; winUpdateCacheBytes: number; winUpdateFileCount: number; winUpdatePaths: string[];
}
export interface DuplicateFontItem {
  path: string; fileName: string; primaryPath: string; sizeBytes: number; modifiedTs: number;
}
export interface FontFixOverview {
  systemFontCount: number; userFontCount: number; fontCacheBytes: number; fontCacheFiles: number;
  duplicateFonts: DuplicateFontItem[]; duplicateTotalBytes: number;
}
export interface DiskHealthItem {
  name: string; mediaType: string; sizeBytes: number; healthLevel: "ok" | "warn" | "high" | string; statusLabel: string;
}
export interface ZombieProcessItem {
  pid: number; name: string; roleLabel: string; memoryBytes: number; runningMins: number;
  exePath: string; reason: string; defaultChecked: boolean;
}
export interface CrashEventItem {
  timestampTs: number; timeStr: string; appLabel: string; faultModule: string;
  eventKind: string; diagnosis: string; reportPath: string;
}
export interface WorkstationHealthOverview {
  uptimeSecs: number; uptimeLabel: string; uptimeLevel: "ok" | "warn" | "high" | string; uptimeAdvice: string;
  totalMemBytes: number; usedMemBytes: number; memUsedPercent: number; memLevel: "ok" | "warn" | "high" | string; memAdvice: string;
  cFreeBytes: number; cTotalBytes: number; cLevel: "ok" | "warn" | "high" | string; cAdvice: string;
  disks: DiskHealthItem[]; zombies: ZombieProcessItem[]; zombieTotalMemBytes: number; recentCrashes: CrashEventItem[];
}
export interface MemTrimResult {
  beforeUsedBytes: number; afterUsedBytes: number; freedRamBytes: number;
  beforePercent: number; afterPercent: number; trimmedProcesses: number;
  standbyPurged: boolean; message: string;
}
export interface CompactAppItem {
  name: string; path: string; tag: string;
  logicalBytes: number; physicalBytes: number; savedBytes: number;
  estFurtherSaveBytes: number; ratioPercent: number;
  isCompressed: boolean; activeRunning: boolean; requiresAdmin: boolean;
}
export interface CompactActionResult {
  item: CompactAppItem; result: SimpleCleanResult;
}
export interface OrphanAppDataItem {
  name: string; path: string; scopeLabel: string;
  sizeBytes: number; fileCount: number; lastActiveTs: number; inactiveDays: number;
}
export interface AwakeGuardStatus {
  active: boolean; keepScreenOn: boolean; modeLabel: string; untilTs: number; remainingSecs: number;
}
export interface UpdateCheckInfo {
  checkedOk: boolean; currentVersion: string; latestVersion: string; hasUpdate: boolean;
  releaseTitle: string; releaseNotes: string; publishedAt: string; htmlUrl: string;
  assetName: string; assetSize: number; assetUrl: string; expectedSha256: string;
  installKind: "single_swap" | "nsis_setup" | string; statusMsg: string;
}
export interface UpdateApplyResult {
  success: boolean; newVersion: string; message: string;
}
export interface RogueRuleItem {
  id: string; title: string; tier: "must_block" | "optional_block" | string;
  description: string; targetsHint: string; blocked: boolean; installedLocally: boolean;
}
export interface CustomRogueBlockItem {
  id: string; exeName: string; publisher: string; certThumbprint: string; addedAt: string;
}
export interface RogueFeedStatus {
  feedVersion: string; updatedAt: string; syncIntervalDays: number;
  lastSyncTs: number; nextDueTs: number; isDue: boolean;
  sourceKind: "cloud_synced" | "builtin_snapshot" | string;
  certTotal: number; certBlockedActive: number; srpActive: boolean; lastSyncMsg: string;
}
export interface RogueShieldOverview {
  isElevated: boolean; puaEnabled: boolean; wpsAdblockActive: boolean;
  mustBlockTotal: number; mustBlockActive: number;
  feed: RogueFeedStatus; rules: RogueRuleItem[]; customBlocks: CustomRogueBlockItem[];
}
export interface InstallerInspectReport {
  filePath: string; fileName: string; sizeBytes: number; sha256: string;
  hasSignature: boolean; publisher: string; issuer: string; certThumbprint: string;
  certAlreadyBlocked: boolean; riskLevel: "safe" | "caution" | "danger" | string;
  verdictTitle: string; summaryAdvice: string; findings: string[]; canCustomBlock: boolean;
}
export interface LanPrintShareStatus {
  printRpcFixed: boolean; smbNasUnlocked: boolean; statusSummary: string;
}
export interface WinUpdateGuardStatus {
  noAutoReboot: boolean; lockGpuDrivers: boolean; pausedUntil: string; isPaused: boolean;
}
export interface UsbDriveInfo {
  mountPoint: string; label: string; totalBytes: number; availableBytes: number; immunized: boolean;
}
export interface UsbRescueReport {
  drive: string; unhiddenFolders: number; unhiddenFiles: number;
  quarantinedMaliciousLnks: number; quarantinedWormScripts: number;
  immunized: boolean; recoveredSamples: string[]; summaryMsg: string;
}
export interface HostsShieldStatus {
  active: boolean; blockedDomainCount: number; availableDomainCount: number;
  customIntranetLines: number; feedVersion: string;
}
export interface DpiFixItem {
  exePath: string; exeName: string; mode: string; modeLabel: string; existsOnDisk: boolean;
}
export interface AssocCandidateApp {
  name: string; exePath: string;
}
export interface FileAssocItem {
  ext: string; category: string; progId: string; currentAppName: string; currentExePath: string;
  health: "healthy" | "broken" | "hijacked" | "unassigned" | string;
  problemDetail: string; candidates: AssocCandidateApp[];
}
export interface RescueCandidateItem {
  id: string; appKind: "cad" | "wps" | "office" | string; appLabel: string;
  sourcePath: string; displayName: string; restoreExt: string;
  sizeBytes: number; modifiedTs: number; ageLabel: string;
}
export interface RescueRestoreResult {
  restoredPath: string; sizeBytes: number; message: string;
}
export interface BatchRenameRequest {
  folderPath: string; includeSubdirs: boolean; extFilter: string;
  findText: string; replaceText: string; stripCopySuffix: boolean;
  prefix: string; suffix: string; numberMode: "none" | "prefix" | "suffix" | string;
  numberStart: number; numberPad: number; numberSep: string;
}
export interface RenamePreviewRow {
  oldPath: string; oldName: string; newPath: string; newName: string;
  relDir: string; changed: boolean; conflict: boolean; conflictReason: string;
}
export interface BatchRenamePreview {
  folderPath: string; totalMatched: number; changedCount: number; conflictCount: number;
  canUndo: boolean; lastUndoSummary: string | null; rows: RenamePreviewRow[];
}
export interface BatchRenameResult {
  renamedCount: number; canUndo: boolean; lastUndoSummary: string | null; message: string;
}
export interface ManifestExportResult {
  csvPath: string; rowCount: number; totalBytes: number; message: string;
}
export interface SyncPair {
  id: string; name: string; sourceDir: string; targetDir: string;
  skipTempLocks: boolean; lastSyncedAt: string | null;
}
export interface SyncDiffItem {
  relPath: string; action: "add" | "update" | "newer_on_target" | string;
  sizeBytes: number; srcMtime: number; dstMtime: number;
}
export interface SyncPreviewReport {
  sourceDir: string; targetDir: string; addCount: number; updateCount: number;
  unchangedCount: number; skippedNewerOnTarget: number; transferBytes: number;
  samples: SyncDiffItem[];
}
export interface SyncExecuteResult {
  copiedFiles: number; copiedBytes: number; skippedNewerOnTarget: number;
  durationMs: number; syncedAt: string; message: string;
}
export interface FastSearchRequest {
  roots: string[]; query: string; category: string; maxAgeDays: number; limit: number;
}
export interface FastSearchHit {
  path: string; name: string; parentDir: string; category: string;
  sizeBytes: number; modifiedTs: number;
}
export interface FastSearchReport {
  durationMs: number; scannedFiles: number; truncated: boolean; hits: FastSearchHit[];
}
export interface NetCheckStep {
  id: string; title: string; status: "ok" | "warn" | "fail" | string;
  latencyMs: number | null; summary: string; advice: string;
}
export interface NetAdapterInfo {
  name: string; description: string; macAddress: string; ipv4: string;
  subnetMask: string; gateway: string; dnsServers: string[];
  dhcpEnabled: boolean; linkSpeedLabel: string; linkSpeedMbps: number;
  isWireless: boolean; isUp: boolean;
}
export interface NetDiagReport {
  checkedAt: string; nasHost: string; nasCredUser: string | null;
  overallLevel: "ok" | "warn" | "fail" | string; overallSummary: string;
  adapters: NetAdapterInfo[]; steps: NetCheckStep[];
}
export interface IpSwitchProfile {
  id: string; name: string; adapterName: string; dhcp: boolean;
  ip: string; subnetMask: string; gateway: string; dns1: string; dns2: string;
}
export interface IpSwitchOverview {
  isElevated: boolean; adapters: NetAdapterInfo[]; profiles: IpSwitchProfile[];
}
export interface GpuBindingItem {
  exePath: string; exeName: string; appLabel: string; highPerfBound: boolean; existsOnDisk: boolean;
}
export interface GpuBindingOverview {
  detectedGpus: string[]; hasDualGpu: boolean; items: GpuBindingItem[];
}
export interface WorkstationAssetCard {
  generatedAt: string; hostname: string; username: string; osVersion: string;
  uptimeLabel: string; cpuModel: string; ramSummary: string;
  gpus: string[]; networkSummary: string[]; disksSummary: string[]; formattedText: string;
}

let onAuthDenied: (() => void) | null = null;
export const bindAuthGuard = (cb: () => void) => { onAuthDenied = cb; };

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!isTauri()) {
    onAuthDenied?.();
    throw new Error("请向粤建二院申请权限");
  }
  try {
    return await invoke<T>(cmd, args);
  } catch (e) {
    if (String(e).includes("请向粤建二院申请权限")) onAuthDenied?.();
    throw e;
  }
}

export const api = {
  checkOrgAuth: () => (isTauri() ? invoke<boolean>("check_org_auth").catch(() => false) : Promise.resolve(false)),
  getRulesCatalog: () => call<CleanRule[]>("get_rules_catalog"),
  getDiskOverview: () => call<DiskSpaceInfo>("get_disk_overview"),
  scanJunk: () => call<ScanSummary>("scan_junk"),
  cleanSelected: (request: { ruleIds: string[]; useRecycleBin: boolean; ignoreRunningProcesses: boolean }) =>
    call<CleanActionResult>("clean_selected", { request }),
  getAppConfig: () => call<AppConfig>("get_app_config"),
  updateAppConfig: (newConfig: AppConfig) => call<AppConfig>("update_app_config", { newConfig }),
  getScheduleInfo: () => call<ScheduleStatus>("get_schedule_info"),
  saveSchedule: (schedule: ScheduleConfig) => call<ScheduleStatus>("save_schedule", { schedule }),
  repairSchedulePath: () => call<ScheduleStatus>("repair_schedule_path"),
  getCleanHistory: () => call<CleanReport[]>("get_clean_history"),
  scanLargeFiles: (minSizeMb: number, limit: number) => call<LargeFileEntry[]>("scan_large_files", { minSizeMb, limit }),
  getStorageAdvisors: () => call<OfficeStorageAdvisorItem[]>("get_storage_advisors"),
  getWpsRelocation: () => call<WpsRelocationOverview>("get_wps_relocation"),
  relocateWpsDir: (folderId: string, targetDrive: string) => call<WpsRelocateResult>("relocate_wps_dir", { folderId, targetDrive }),
  repairWpsJunction: (folderId: string) => call<WpsRelocationOverview>("repair_wps_junction", { folderId }),
  getUserFoldersStatus: () => call<UserFoldersOverview>("get_user_folders_status"),
  relocateUserFolders: (targetDrive: string) => call<UserFoldersRelocateResult>("relocate_user_folders", { targetDrive }),
  getDedupState: () => call<DedupOverview>("get_dedup_state"),
  saveDedupSettings: (config: DedupConfig) => call<DedupOverview>("save_dedup_settings", { config }),
  runDedupNow: (config: DedupConfig) => call<DedupReport>("run_dedup_now", { config }),
  deleteDedupFiles: (paths: string[]) => call<DedupDeleteResult>("delete_dedup_files", { paths }),
  getDedupProgress: () => call<DedupProgress>("get_dedup_progress"),
  cancelDedupScan: () => call<void>("cancel_dedup_scan"),
  inspectDedupDirs: (dirs: string[]) => call<DedupDirCheck[]>("inspect_dedup_dirs", { dirs }),
  pickFoldersDialog: () => call<string[]>("pick_folders_dialog"),
  openInExplorer: (path: string) => call<void>("open_in_explorer", { path }),
  getOptimizerState: () => call<OptimizerOverview>("get_optimizer_state"),
  setStartupEnabled: (id: string, enabled: boolean) => call<OptimizerOverview>("set_startup_enabled", { id, enabled }),
  setSystemTweak: (id: string, optimize: boolean) => call<OptimizerOverview>("set_system_tweak", { id, optimize }),
  applyRecommendedOptimizations: () => call<OptimizerActionResult>("apply_recommended_optimizations"),
  restoreOptimizerBackup: () => call<OptimizerOverview>("restore_optimizer_backup"),
  pickFileDialog: () => call<string | null>("pick_file_dialog"),
  inspectFileLocks: (targetPath: string) => call<FileLockReport>("inspect_file_locks", { targetPath }),
  unlockFileProcesses: (targetPath: string, pids: number[]) => call<FileLockReport>("unlock_file_processes", { targetPath, pids }),
  scanAppRemnants: () => call<AppRemnantItem[]>("scan_app_remnants"),
  cleanAppRemnants: (paths: string[]) => call<SimpleCleanResult>("clean_app_remnants", { paths }),
  scanHeavyFolders: (limit: number) => call<HeavyFolderItem[]>("scan_heavy_folders", { limit }),
  getContextMenus: () => call<ContextMenuOverview>("get_context_menus"),
  setContextMenuState: (clsid: string, enabled: boolean) => call<ContextMenuOverview>("set_context_menu_state", { clsid, enabled }),
  applyRecommendedContextMenus: () => call<ContextMenuOverview>("apply_recommended_context_menus"),
  restoreContextMenus: () => call<ContextMenuOverview>("restore_context_menus"),
  runFirstAid: (actionId: string) => call<FirstAidResult>("run_first_aid", { actionId }),
  scanChatStorage: (minAgeDays: number) => call<ChatStorageOverview>("scan_chat_storage", { minAgeDays }),
  cleanChatStorage: (bucketIds: string[], minAgeDays: number) => call<SimpleCleanResult>("clean_chat_storage", { bucketIds, minAgeDays }),
  getSystemGiants: () => call<SystemGiantsOverview>("get_system_giants"),
  setHibernationMode: (mode: string) => call<SimpleCleanResult>("set_hibernation_mode", { mode }),
  cleanWindowsUpdateCache: () => call<SimpleCleanResult>("clean_windows_update_cache"),
  getFontFixOverview: () => call<FontFixOverview>("get_font_fix_overview"),
  rebuildFontCache: () => call<SimpleCleanResult>("rebuild_font_cache"),
  cleanDuplicateFonts: (paths: string[]) => call<SimpleCleanResult>("clean_duplicate_fonts", { paths }),
  getWorkstationHealth: () => call<WorkstationHealthOverview>("get_workstation_health"),
  killZombieProcesses: (pids: number[]) => call<SimpleCleanResult>("kill_zombie_processes", { pids }),
  trimSystemMemory: (deepStandby: boolean) => call<MemTrimResult>("trim_system_memory", { deepStandby }),
  scanCompactableApps: () => call<CompactAppItem[]>("scan_compactable_apps"),
  inspectCompactDir: (targetDir: string) => call<CompactAppItem>("inspect_compact_dir", { targetDir }),
  compactAppDirectory: (targetDir: string, compress: boolean) => call<CompactActionResult>("compact_app_directory", { targetDir, compress }),
  cleanWinsxsStore: () => call<SimpleCleanResult>("clean_winsxs_store"),
  scanOrphanedAppdata: (minInactiveDays: number) => call<OrphanAppDataItem[]>("scan_orphaned_appdata", { minInactiveDays }),
  cleanOrphanedAppdata: (paths: string[]) => call<SimpleCleanResult>("clean_orphaned_appdata", { paths }),
  getAwakeStatus: () => call<AwakeGuardStatus>("get_awake_status"),
  setAwakeGuard: (minutes: number, untilMorning: boolean, keepScreenOn: boolean) =>
    call<AwakeGuardStatus>("set_awake_guard", { minutes, untilMorning, keepScreenOn }),
  checkAppUpdate: () => call<UpdateCheckInfo>("check_app_update"),
  performOnlineUpdate: () => call<UpdateApplyResult>("perform_online_update"),
  getRogueShield: () => call<RogueShieldOverview>("get_rogue_shield"),
  setRogueRule: (ruleId: string, block: boolean) => call<RogueShieldOverview>("set_rogue_rule", { ruleId, block }),
  applyRecommendedRogueShield: () => call<RogueShieldOverview>("apply_recommended_rogue_shield"),
  restoreAllRogueShield: () => call<RogueShieldOverview>("restore_all_rogue_shield"),
  inspectInstallerFile: (filePath: string) => call<InstallerInspectReport>("inspect_installer_file", { filePath }),
  blockCustomRogueExe: (filePath: string) => call<RogueShieldOverview>("block_custom_rogue_exe", { filePath }),
  removeCustomRogueBlock: (id: string) => call<RogueShieldOverview>("remove_custom_rogue_block", { id }),
  trashDangerousInstaller: (filePath: string) => call<SimpleCleanResult>("trash_dangerous_installer", { filePath }),
  syncRogueFeed: (force: boolean) => call<RogueShieldOverview>("sync_rogue_feed", { force }),
  getLanPrintShareStatus: () => call<LanPrintShareStatus>("get_lan_print_share_status"),
  setLanPrintShareFix: (enable: boolean) => call<LanPrintShareStatus>("set_lan_print_share_fix", { enable }),
  getWinUpdateGuard: () => call<WinUpdateGuardStatus>("get_win_update_guard"),
  setWinUpdateGuard: (noAutoReboot: boolean | null, lockGpuDrivers: boolean | null, pauseDays: number | null) =>
    call<WinUpdateGuardStatus>("set_win_update_guard", { noAutoReboot, lockGpuDrivers, pauseDays }),
  listUsbDrives: () => call<UsbDriveInfo[]>("list_usb_drives"),
  rescueUsbDrive: (driveRoot: string, immunize: boolean) => call<UsbRescueReport>("rescue_usb_drive", { driveRoot, immunize }),
  getHostsShieldStatus: () => call<HostsShieldStatus>("get_hosts_shield_status"),
  setHostsAdShield: (enable: boolean) => call<HostsShieldStatus>("set_hosts_ad_shield", { enable }),
  getDpiFixes: () => call<DpiFixItem[]>("get_dpi_fixes"),
  setExeDpiFix: (exePath: string, mode: string) => call<DpiFixItem[]>("set_exe_dpi_fix", { exePath, mode }),
  diagnoseFileAssociations: () => call<FileAssocItem[]>("diagnose_file_associations"),
  repairFileAssociation: (ext: string, targetExe: string) => call<FileAssocItem[]>("repair_file_association", { ext, targetExe }),
  openDefaultAppsPanel: (ext: string) => call<void>("open_default_apps_panel", { ext }),
  openFileDefault: (path: string) => call<void>("open_file_default", { path }),
  scanUnsavedRescues: (maxAgeDays: number) => call<RescueCandidateItem[]>("scan_unsaved_rescues", { maxAgeDays }),
  restoreRescueFile: (sourcePath: string, restoreExt: string) =>
    call<RescueRestoreResult>("restore_rescue_file", { sourcePath, restoreExt }),
  previewBatchRename: (request: BatchRenameRequest) =>
    call<BatchRenamePreview>("preview_batch_rename", { request }),
  executeBatchRename: (request: BatchRenameRequest) =>
    call<BatchRenameResult>("execute_batch_rename", { request }),
  undoLastBatchRename: () => call<BatchRenameResult>("undo_last_batch_rename"),
  exportFolderManifestCsv: (folderPath: string, includeSubdirs: boolean) =>
    call<ManifestExportResult>("export_folder_manifest_csv", { folderPath, includeSubdirs }),
  getSyncPairs: () => call<SyncPair[]>("get_sync_pairs"),
  saveSyncPair: (pair: SyncPair) => call<SyncPair[]>("save_sync_pair", { pair }),
  removeSyncPair: (id: string) => call<SyncPair[]>("remove_sync_pair", { id }),
  previewIncrementalSync: (sourceDir: string, targetDir: string, skipTempLocks: boolean) =>
    call<SyncPreviewReport>("preview_incremental_sync", { sourceDir, targetDir, skipTempLocks }),
  executeIncrementalSync: (pairId: string | null, sourceDir: string, targetDir: string, skipTempLocks: boolean) =>
    call<SyncExecuteResult>("execute_incremental_sync", { pairId, sourceDir, targetDir, skipTempLocks }),
  getDefaultSearchRoots: () => call<string[]>("get_default_search_roots"),
  fastSearchFiles: (request: FastSearchRequest) => call<FastSearchReport>("fast_search_files", { request }),
  runNetworkDiagnostics: (nasHost: string) => call<NetDiagReport>("run_network_diagnostics", { nasHost }),
  getIpSwitchOverview: () => call<IpSwitchOverview>("get_ip_switch_overview"),
  saveIpProfile: (profile: IpSwitchProfile) => call<IpSwitchOverview>("save_ip_profile", { profile }),
  deleteIpProfile: (id: string) => call<IpSwitchOverview>("delete_ip_profile", { id }),
  applyIpProfile: (profileId: string) => call<IpSwitchOverview>("apply_ip_profile", { profileId }),
  getGpuBindings: () => call<GpuBindingOverview>("get_gpu_bindings"),
  setAppHighPerfGpu: (exePath: string, enableHighPerf: boolean) =>
    call<GpuBindingOverview>("set_app_high_perf_gpu", { exePath, enableHighPerf }),
  applyAllRecommendedGpu: () => call<GpuBindingOverview>("apply_all_recommended_gpu"),
  getWorkstationAssetCard: () => call<WorkstationAssetCard>("get_workstation_asset_card"),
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

export interface DedupTypeSpec {
  key: DedupTypeKey;
  label: string;
  extsHint: string;
  exts: readonly string[];
}

export const DEDUP_FILE_TYPES: readonly DedupTypeSpec[] = [
  {
    key: "office",
    label: "Office 办公文档",
    extsHint: "Word / Excel / PPT / WPS 文字表格演示 / CSV / Visio / 思维导图 (.doc, .docx, .xls, .xlsx, .ppt, .pptx, .wps, .et, .dps, .csv, .rtf, .vsdx, .xmind 等)",
    exts: ["doc", "docx", "docm", "dot", "dotx", "wps", "wpt", "xls", "xlsx", "xlsm", "xlsb", "xlt", "xltx", "et", "ett", "csv", "ppt", "pptx", "pptm", "pps", "ppsx", "pot", "potx", "dps", "dpt", "rtf", "odt", "ods", "odp", "vsd", "vsdx", "mpp", "one", "xmind", "mmap"],
  },
  {
    key: "pdf_doc",
    label: "PDF / 版式与文本",
    extsHint: "PDF / 电子发票公文 OFD / CAJ / 电子书 / 纯文本 (.pdf, .ofd, .caj, .epub, .txt, .md, .xml, .json, .html 等)",
    exts: ["pdf", "ofd", "caj", "epub", "mobi", "chm", "txt", "md", "log", "xml", "json", "yaml", "yml", "ini", "html", "htm", "mht", "mhtml"],
  },
  {
    key: "image",
    label: "图片与设计素材",
    extsHint: "照片 / 截图 / 高清扫描 / PS与矢量图 / 相机RAW (.jpg, .jpeg, .png, .gif, .bmp, .webp, .heic, .tif, .psd, .ai, .svg, .cdr, .raw 等)",
    exts: ["jpg", "jpeg", "png", "gif", "bmp", "webp", "heic", "heif", "avif", "ico", "jfif", "tif", "tiff", "psd", "psb", "ai", "eps", "svg", "cdr", "indd", "raw", "cr2", "cr3", "nef", "arw", "dng", "tga", "exr"],
  },
  {
    key: "video",
    label: "视频与动画",
    extsHint: "现场录像 / 会议录屏 / 无人机视频 (.mp4, .mov, .mkv, .avi, .wmv, .flv, .webm, .m4v, .mpg, .ts, .mts, .rmvb 等)",
    exts: ["mp4", "mov", "mkv", "avi", "wmv", "flv", "webm", "m4v", "mpg", "mpeg", "3gp", "ts", "mts", "m2ts", "rm", "rmvb", "vob", "ogv", "asf", "f4v", "swf"],
  },
  {
    key: "audio",
    label: "音频与录音",
    extsHint: "会议录音 / 语音素材 (.mp3, .wav, .m4a, .flac, .aac, .ogg, .wma, .amr, .opus, .ape 等)",
    exts: ["mp3", "wav", "flac", "aac", "m4a", "ogg", "wma", "ape", "opus", "amr", "aiff", "mid", "midi", "pcm"],
  },
  {
    key: "cad",
    label: "CAD / BIM 工程图纸",
    extsHint: "AutoCAD / Revit / 天正 / SketchUp / 三维模型 (.dwg, .dxf, .dwt, .rvt, .rfa, .nwd, .ifc, .skp, .step, .stl, .ctb 等)",
    exts: ["dwg", "dxf", "dwt", "dws", "dgn", "rvt", "rfa", "rte", "nwd", "nwc", "nwf", "ifc", "skp", "3dm", "step", "stp", "iges", "igs", "stl", "obj", "fbx", "max", "prt", "sldprt", "sldasm", "slddrw", "ctb", "stb", "pc3", "pmp", "shx", "vlx", "lsp", "fas", "arx", "lin", "pat"],
  },
  {
    key: "archive",
    label: "压缩包与安装包",
    extsHint: "归档压缩包 / 镜像 / 安装程序 (.zip, .rar, .7z, .tar, .gz, .iso, .cab, .exe, .msi 等)",
    exts: ["zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "zst", "cab", "iso", "dmg", "img", "wim", "gho", "exe", "msi", "msix", "appx", "apk", "bat", "cmd"],
  },
  {
    key: "other",
    label: "其他格式",
    extsHint: "未归入以上 7 大常规类别的其他扩展名文件",
    exts: [],
  },
];

const EXT_TO_TYPE: Map<string, DedupTypeKey> = (() => {
  const m = new Map<string, DedupTypeKey>();
  for (const spec of DEDUP_FILE_TYPES) {
    for (const e of spec.exts) m.set(e, spec.key);
  }
  return m;
})();

export function resolveDedupGroupType(g: DupGroup): DedupTypeKey {
  for (const f of g.files) {
    const name = f.name || f.path.split(/[\\/]/).pop() || "";
    const dot = name.lastIndexOf(".");
    if (dot > 0 && dot < name.length - 1) {
      const hit = EXT_TO_TYPE.get(name.slice(dot + 1).toLowerCase());
      if (hit) return hit;
    }
  }
  if (DEDUP_FILE_TYPES.some((t) => t.key === g.category)) return g.category as DedupTypeKey;
  return "other";
}
export const TRIGGER_LABELS: Record<string, string> = {
  scheduled: "定期自动清理",
  profile_relocate: "个人资料整体迁移",
  wps_relocate: "WPS无损搬迁",
  dedup_clean: "重复文件清理",
  sys_optimize: "开机与系统加速",
  app_remnant: "旧版软件残骸清理",
  chat_clean: "微信/企微专项瘦身",
  deep_giant: "C盘隐形巨兽瘦身",
  wof_compact: "软件透明无损压缩",
  orphan_appdata: "卸载遗留孤儿目录清理",
  font_fix: "重复冲突字体清理",
  manual: "手动清理",
};
