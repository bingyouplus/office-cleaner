import { invoke, isTauri } from "@tauri-apps/api/core";
import type {
  AppConfig,
  CleanReport,
  CleanRequest,
  CleanRule,
  DiskSpaceInfo,
  LargeFileEntry,
  OfficeStorageAdvisorItem,
  ScanSummary,
  ScheduleConfig,
  ScheduleStatus,
} from "./types";

export const api = {
  async getRulesCatalog(): Promise<CleanRule[]> {
    if (!isTauri()) return [];
    return invoke<CleanRule[]>("get_rules_catalog");
  },

  async getDiskOverview(): Promise<DiskSpaceInfo> {
    if (!isTauri()) {
      return {
        drive: "C:\\",
        totalBytes: 256 * 1024 * 1024 * 1024,
        availableBytes: 28 * 1024 * 1024 * 1024,
        usedBytes: 228 * 1024 * 1024 * 1024,
        usedPercent: 89.1,
        isPortableMode: true,
        currentExePath: "D:\\Tools\\office-cleaner.exe",
        dataDirPath: "C:\\Users\\OfficeUser\\AppData\\Local\\OfficeClean",
      };
    }
    return invoke<DiskSpaceInfo>("get_disk_overview");
  },

  async scanJunk(): Promise<ScanSummary> {
    return invoke<ScanSummary>("scan_junk");
  },

  async cleanSelected(request: CleanRequest): Promise<CleanReport> {
    return invoke<CleanReport>("clean_selected", { request });
  },

  async getAppConfig(): Promise<AppConfig> {
    return invoke<AppConfig>("get_app_config");
  },

  async updateAppConfig(newConfig: AppConfig): Promise<AppConfig> {
    return invoke<AppConfig>("update_app_config", { newConfig });
  },

  async getScheduleInfo(): Promise<ScheduleStatus> {
    return invoke<ScheduleStatus>("get_schedule_info");
  },

  async saveSchedule(schedule: ScheduleConfig): Promise<ScheduleStatus> {
    return invoke<ScheduleStatus>("save_schedule", { schedule });
  },

  async repairSchedulePath(): Promise<ScheduleStatus> {
    return invoke<ScheduleStatus>("repair_schedule_path");
  },

  async getCleanHistory(): Promise<CleanReport[]> {
    if (!isTauri()) return [];
    return invoke<CleanReport[]>("get_clean_history");
  },

  async scanLargeFiles(minSizeMb: number, limit: number): Promise<LargeFileEntry[]> {
    return invoke<LargeFileEntry[]>("scan_large_files", { minSizeMb, limit });
  },

  async getStorageAdvisors(): Promise<OfficeStorageAdvisorItem[]> {
    return invoke<OfficeStorageAdvisorItem[]>("get_storage_advisors");
  },

  async openInExplorer(path: string): Promise<void> {
    return invoke<void>("open_in_explorer", { path });
  },
};
