import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  FolderOpen,
  HardDrive,
  History,
  RefreshCw,
  Search,
  ShieldCheck,
  Sparkles,
  Trash2,
  Wrench,
} from "lucide-react";
import { api } from "./api";
import type {
  AppConfig,
  CleanReport,
  CleanRule,
  DiskSpaceInfo,
  LargeFileEntry,
  OfficeStorageAdvisorItem,
  RuleCategory,
  RuleScanResult,
  ScanSummary,
  ScheduleConfig,
  ScheduleStatus,
} from "./types";
import {
  CATEGORY_META,
  formatBytes,
  formatTimestamp,
  RISK_META,
  WEEKDAY_OPTIONS,
} from "./utils";

type ActiveTab = "clean" | "schedule" | "advisor" | "history";

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<ActiveTab>("clean");
  const [disk, setDisk] = useState<DiskSpaceInfo | null>(null);
  const [rulesCatalog, setRulesCatalog] = useState<CleanRule[]>([]);
  const [scanSummary, setScanSummary] = useState<ScanSummary | null>(null);
  const [selectedRuleIds, setSelectedRuleIds] = useState<Set<string>>(new Set());
  const [expandedRuleIds, setExpandedRuleIds] = useState<Set<string>>(new Set());

  const [useRecycleBin, setUseRecycleBin] = useState<boolean>(true);
  const [ignoreRunningProcs, setIgnoreRunningProcs] = useState<boolean>(false);

  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [isCleaning, setIsCleaning] = useState<boolean>(false);
  const [lastCleanReport, setLastCleanReport] = useState<CleanReport | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // 定时清理状态
  const [scheduleStatus, setScheduleStatus] = useState<ScheduleStatus | null>(null);
  const [draftSchedule, setDraftSchedule] = useState<ScheduleConfig | null>(null);
  const [scheduleSavedMsg, setScheduleSavedMsg] = useState<string | null>(null);
  const [isSavingSchedule, setIsSavingSchedule] = useState<boolean>(false);

  // 空间诊断与大文件扫描
  const [advisors, setAdvisors] = useState<OfficeStorageAdvisorItem[]>([]);
  const [largeFiles, setLargeFiles] = useState<LargeFileEntry[]>([]);
  const [minLargeMb, setMinLargeMb] = useState<number>(100);
  const [isScanningLarge, setIsScanningLarge] = useState<boolean>(false);

  // 历史记录与安全白名单
  const [historyList, setHistoryList] = useState<CleanReport[]>([]);
  const [appConfig, setAppConfig] = useState<AppConfig | null>(null);
  const [newExcludedPath, setNewExcludedPath] = useState<string>("");

  const refreshBaseState = async () => {
    try {
      const [diskInfo, catalog, hist] = await Promise.all([
        api.getDiskOverview(),
        api.getRulesCatalog(),
        api.getCleanHistory(),
      ]);
      setDisk(diskInfo);
      setRulesCatalog(catalog);
      setHistoryList(hist);

      const defaultChecked = new Set(
        catalog.filter((r) => r.defaultChecked).map((r) => r.id)
      );
      if (selectedRuleIds.size === 0 && defaultChecked.size > 0) {
        setSelectedRuleIds(defaultChecked);
      }

      try {
        const [cfg, sched] = await Promise.all([
          api.getAppConfig(),
          api.getScheduleInfo(),
        ]);
        setAppConfig(cfg);
        setUseRecycleBin(cfg.useRecycleBin);
        setScheduleStatus(sched);
        setDraftSchedule(sched.config);
      } catch {
        // 非 Tauri 纯网页预览时忽略
      }
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  useEffect(() => {
    void refreshBaseState();
  }, []);

  const handleScanJunk = async () => {
    setErrorMsg(null);
    setLastCleanReport(null);
    setIsScanning(true);
    try {
      const summary = await api.scanJunk();
      setScanSummary(summary);
      // 首次扫描默认勾选 defaultChecked 且有体积的项
      const nextChecked = new Set<string>();
      for (const r of summary.results) {
        if (r.rule.defaultChecked && r.totalBytes > 0) {
          nextChecked.add(r.rule.id);
        }
      }
      setSelectedRuleIds(nextChecked);
      const diskInfo = await api.getDiskOverview();
      setDisk(diskInfo);
    } catch (err) {
      setErrorMsg(`扫描失败：${String(err)}`);
    } finally {
      setIsScanning(false);
    }
  };

  const handleCleanSelected = async () => {
    if (selectedRuleIds.size === 0) return;
    setErrorMsg(null);
    setIsCleaning(true);
    try {
      const report = await api.cleanSelected({
        ruleIds: Array.from(selectedRuleIds),
        useRecycleBin,
        ignoreRunningProcesses: ignoreRunningProcs,
      });
      setLastCleanReport(report);
      // 清理后刷新磁盘、日志与重新快速扫描
      const [diskInfo, hist, updatedScan] = await Promise.all([
        api.getDiskOverview(),
        api.getCleanHistory(),
        api.scanJunk(),
      ]);
      setDisk(diskInfo);
      setHistoryList(hist);
      setScanSummary(updatedScan);
    } catch (err) {
      setErrorMsg(`清理执行出错：${String(err)}`);
    } finally {
      setIsCleaning(false);
    }
  };

  const toggleRuleSelection = (id: string) => {
    setSelectedRuleIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleExpandSample = (id: string) => {
    setExpandedRuleIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  // 计算当前已勾选可释放总字节数
  const selectedTotalBytes = useMemo(() => {
    if (!scanSummary) return 0;
    return scanSummary.results
      .filter((r) => selectedRuleIds.has(r.rule.id))
      .reduce((acc, cur) => acc + cur.totalBytes, 0);
  }, [scanSummary, selectedRuleIds]);

  // 历史累计释放空间
  const totalHistoricalFreed = useMemo(() => {
    return historyList.reduce((acc, item) => acc + item.freedBytes, 0);
  }, [historyList]);

  // 按分类组织扫描结果（未扫描时也展示规则目录，方便用户先看有哪些能力）
  const groupedResults = useMemo(() => {
    const baseList: RuleScanResult[] = scanSummary
      ? scanSummary.results
      : rulesCatalog.map((rule) => ({
          rule,
          totalBytes: 0,
          fileCount: 0,
          sampleFiles: [],
          activeProcesses: [],
          skippedLockedOrDenied: 0,
        }));

    const groups = new Map<RuleCategory, RuleScanResult[]>();
    for (const item of baseList) {
      const list = groups.get(item.rule.category) ?? [];
      list.push(item);
      groups.set(item.rule.category, list);
    }

    return Array.from(groups.entries()).sort(
      (a, b) => CATEGORY_META[a[0]].order - CATEGORY_META[b[0]].order
    );
  }, [scanSummary, rulesCatalog]);

  const handleSaveSchedule = async () => {
    if (!draftSchedule) return;
    setIsSavingSchedule(true);
    setScheduleSavedMsg(null);
    setErrorMsg(null);
    try {
      const status = await api.saveSchedule(draftSchedule);
      setScheduleStatus(status);
      setDraftSchedule(status.config);
      setScheduleSavedMsg(
        status.config.enabled
          ? "已成功同步至 Windows 系统任务计划程序！平时后台 0 内存驻留。"
          : "已关闭并移除 Windows 定时自动清理任务。"
      );
    } catch (err) {
      setErrorMsg(`保存定时任务失败：${String(err)}`);
    } finally {
      setIsSavingSchedule(false);
    }
  };

  const handleRepairDrift = async () => {
    setErrorMsg(null);
    try {
      const status = await api.repairSchedulePath();
      setScheduleStatus(status);
      setDraftSchedule(status.config);
      setScheduleSavedMsg("已将计划任务自动更新为当前最新程序路径！");
    } catch (err) {
      setErrorMsg(`路径修复失败：${String(err)}`);
    }
  };

  const loadAdvisorsOnce = async () => {
    try {
      const list = await api.getStorageAdvisors();
      setAdvisors(list);
    } catch (err) {
      setErrorMsg(`读取办公存储建议失败：${String(err)}`);
    }
  };

  useEffect(() => {
    if (activeTab === "advisor" && advisors.length === 0) {
      void loadAdvisorsOnce();
    }
  }, [activeTab]);

  const handleScanLargeFiles = async () => {
    setIsScanningLarge(true);
    setErrorMsg(null);
    try {
      const files = await api.scanLargeFiles(minLargeMb, 40);
      setLargeFiles(files);
    } catch (err) {
      setErrorMsg(`扫描大文件失败：${String(err)}`);
    } finally {
      setIsScanningLarge(false);
    }
  };

  const handleAddExcludedPath = async () => {
    const trimmed = newExcludedPath.trim();
    if (!trimmed || !appConfig) return;
    if (appConfig.excludedPaths.includes(trimmed)) {
      setNewExcludedPath("");
      return;
    }
    const updated: AppConfig = {
      ...appConfig,
      excludedPaths: [...appConfig.excludedPaths, trimmed],
    };
    const saved = await api.updateAppConfig(updated);
    setAppConfig(saved);
    setNewExcludedPath("");
  };

  const handleRemoveExcludedPath = async (target: string) => {
    if (!appConfig) return;
    const updated: AppConfig = {
      ...appConfig,
      excludedPaths: appConfig.excludedPaths.filter((p) => p !== target),
    };
    const saved = await api.updateAppConfig(updated);
    setAppConfig(saved);
  };

  const diskProgressClass = !disk
    ? "fill-normal"
    : disk.usedPercent >= 88
    ? "fill-danger"
    : disk.usedPercent >= 75
    ? "fill-warn"
    : "fill-normal";

  return (
    <div className="app-layout">
      {/* 左侧导航栏 */}
      <aside className="sidebar">
        <div className="brand-box">
          <div className="brand-icon">
            <Sparkles size={20} />
          </div>
          <div>
            <div className="brand-title">办公清道夫</div>
            <div className="brand-sub">CAD · WPS · Office 专版</div>
          </div>
        </div>

        <nav className="nav-list">
          <button
            className={`nav-btn ${activeTab === "clean" ? "active" : ""}`}
            onClick={() => setActiveTab("clean")}
          >
            <Trash2 size={17} />
            <span>一键安全清理</span>
          </button>
          <button
            className={`nav-btn ${activeTab === "schedule" ? "active" : ""}`}
            onClick={() => setActiveTab("schedule")}
          >
            <CalendarClock size={17} />
            <span>定期自动清理</span>
          </button>
          <button
            className={`nav-btn ${activeTab === "advisor" ? "active" : ""}`}
            onClick={() => setActiveTab("advisor")}
          >
            <Search size={17} />
            <span>空间诊断与大文件</span>
          </button>
          <button
            className={`nav-btn ${activeTab === "history" ? "active" : ""}`}
            onClick={() => setActiveTab("history")}
          >
            <History size={17} />
            <span>清理日志与白名单</span>
          </button>
        </nav>

        <div className="sidebar-footer">
          <div style={{ fontWeight: 700, marginBottom: 4, display: "flex", alignItems: "center", gap: 5 }}>
            <ShieldCheck size={15} />
            办公原件安全承诺
          </div>
          底层锁定保护所有 <b>.dwg / .docx / .xlsx / .pptx / .pdf</b> 图纸文档及微信聊天记录，绝不误删正式工作成果。
        </div>
      </aside>

      {/* 右侧内容区 */}
      <main className="main-area">
        {/* 顶部 C 盘健康仪表盘 */}
        <section className="card">
          <div className="disk-header">
            <div className="disk-stats">
              <div className="disk-title-row">
                <div className="disk-label">
                  <HardDrive size={19} color="#2563eb" />
                  <span>系统盘 ({disk?.drive ?? "C:\\"}) 空间状态</span>
                  {disk && disk.usedPercent >= 88 && (
                    <span className="badge badge-deep">C盘空间告急 ({disk.usedPercent}%)</span>
                  )}
                  {disk?.isPortableMode && (
                    <span className="badge badge-neutral">绿色便携模式</span>
                  )}
                </div>
                <div className="disk-numbers">
                  可用 <b>{disk ? formatBytes(disk.availableBytes) : "--"}</b> / 共{" "}
                  {disk ? formatBytes(disk.totalBytes) : "--"}
                </div>
              </div>
              <div className="progress-track">
                <div
                  className={`progress-fill ${diskProgressClass}`}
                  style={{ width: `${Math.min(disk?.usedPercent ?? 0, 100)}%` }}
                />
              </div>
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  fontSize: 12,
                  color: "var(--text-muted)",
                  marginTop: 7,
                }}
              >
                <span>已用空间：{disk ? formatBytes(disk.usedBytes) : "--"}</span>
                <span>历史累计已为您释放：{formatBytes(totalHistoricalFreed)}</span>
              </div>
            </div>

            {activeTab === "clean" && (
              <div style={{ display: "flex", gap: 10 }}>
                <button
                  className="btn btn-primary"
                  onClick={handleScanJunk}
                  disabled={isScanning || isCleaning}
                >
                  <RefreshCw size={16} className={isScanning ? "spin" : ""} />
                  <span>{isScanning ? "正在深度扫描..." : "扫描 C 盘办公垃圾"}</span>
                </button>
              </div>
            )}
          </div>
        </section>

        {/* 绿色单文件移动路径漂移提醒 */}
        {scheduleStatus?.pathDrifted && (
          <div className="alert-banner alert-warn">
            <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
              <Wrench size={18} />
              <div>
                <b>检测到程序位置发生变动：</b>您开启了定期自动清理，但当前单文件路径与上次注册任务时不一致，会导致定时清理失效。
              </div>
            </div>
            <button className="btn btn-outline btn-sm" onClick={handleRepairDrift}>
              一键修复任务路径
            </button>
          </div>
        )}

        {/* 全局错误提示 */}
        {errorMsg && (
          <div className="alert-banner alert-warn">
            <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <AlertTriangle size={17} />
              <span>{errorMsg}</span>
            </div>
            <button className="btn btn-outline btn-sm" onClick={() => setErrorMsg(null)}>
              关闭
            </button>
          </div>
        )}

        {/* ==================== TAB 1: 一键安全清理 ==================== */}
        {activeTab === "clean" && (
          <>
            {/* 正在运行的办公软件保护告警 */}
            {scanSummary && scanSummary.runningAlerts.length > 0 && (
              <div className="alert-banner alert-info">
                <div>
                  <div style={{ fontWeight: 700, marginBottom: 4 }}>
                    检测到以下办公软件正在运行（已开启进程防误删保护锁）：
                  </div>
                  {scanSummary.runningAlerts.map((al) => (
                    <div key={al.processName} style={{ fontSize: 12.5, marginTop: 2 }}>
                      • <b>{al.appLabel}</b>：{al.advice}
                    </div>
                  ))}
                  <label
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: 6,
                      marginTop: 8,
                      fontSize: 12.5,
                      cursor: "pointer",
                    }}
                  >
                    <input
                      type="checkbox"
                      checked={ignoreRunningProcs}
                      onChange={(e) => setIgnoreRunningProcs(e.target.checked)}
                    />
                    <span>仍然尝试清理上述软件未被锁定的旧缓存文件</span>
                  </label>
                </div>
              </div>
            )}

            {/* 本次清理完成反馈 */}
            {lastCleanReport && (
              <div className="alert-banner alert-success">
                <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
                  <CheckCircle2 size={20} />
                  <div>
                    <b>清理完成！共释放 {formatBytes(lastCleanReport.freedBytes)} 空间</b>（处理{" "}
                    {lastCleanReport.deletedCount} 个文件
                    {lastCleanReport.useRecycleBin ? "，已安全移入回收站" : "，已直接清理"}
                    {lastCleanReport.skippedRunningRules.length > 0 &&
                      `；已自动避让运行中的软件：${lastCleanReport.skippedRunningRules.join("、")}`}
                    ）
                  </div>
                </div>
              </div>
            )}

            {/* 分类清理项列表 */}
            {groupedResults.map(([cat, items]) => {
              const meta = CATEGORY_META[cat];
              const catBytes = items.reduce((s, r) => s + r.totalBytes, 0);
              return (
                <section className="category-block" key={cat}>
                  <div className="category-header">
                    <div>
                      <div style={{ fontWeight: 700, fontSize: 14.5 }}>{meta.title}</div>
                      <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                        {meta.subtitle}
                      </div>
                    </div>
                    <div style={{ fontWeight: 700, color: catBytes > 0 ? "var(--brand-primary)" : "var(--text-muted)" }}>
                      {scanSummary ? formatBytes(catBytes) : "待扫描"}
                    </div>
                  </div>

                  <div>
                    {items.map((item) => {
                      const { rule } = item;
                      const riskMeta = RISK_META[rule.risk];
                      const isChecked = selectedRuleIds.has(rule.id);
                      const isExpanded = expandedRuleIds.has(rule.id);

                      return (
                        <div className="rule-row" key={rule.id}>
                          <div className="rule-main">
                            <div className="rule-left">
                              <input
                                type="checkbox"
                                className="rule-checkbox"
                                checked={isChecked}
                                onChange={() => toggleRuleSelection(rule.id)}
                              />
                              <div>
                                <div className="rule-title">
                                  <span>{rule.name}</span>
                                  <span className={`badge ${riskMeta.className}`} title={riskMeta.hint}>
                                    {riskMeta.label}
                                  </span>
                                  {item.activeProcesses.length > 0 && (
                                    <span className="badge badge-caution">
                                      运行保护中 ({item.activeProcesses.join(", ")})
                                    </span>
                                  )}
                                </div>
                                <div className="rule-desc">{rule.description}</div>
                                <div className="rule-safety">🛡️ {rule.safetyNote}</div>
                              </div>
                            </div>

                            <div className="rule-right">
                              <div className="rule-size">
                                {scanSummary ? formatBytes(item.totalBytes) : "--"}
                              </div>
                              <div className="rule-count">
                                {scanSummary ? `${item.fileCount} 项` : "点击上方扫描"}
                              </div>
                              {item.sampleFiles.length > 0 && (
                                <button
                                  className="btn btn-outline btn-sm"
                                  style={{ marginTop: 6 }}
                                  onClick={() => toggleExpandSample(rule.id)}
                                >
                                  <span>{isExpanded ? "收起明细" : "预览明细"}</span>
                                  {isExpanded ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                                </button>
                              )}
                            </div>
                          </div>

                          {isExpanded && item.sampleFiles.length > 0 && (
                            <div className="sample-list">
                              {item.sampleFiles.map((f) => (
                                <div className="sample-item" key={f.path}>
                                  <span className="mono-path">{f.path}</span>
                                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
                                    <b>{formatBytes(f.sizeBytes)}</b>
                                    {rule.targetKind !== "recycle_bin" && (
                                      <button
                                        className="btn btn-outline btn-sm"
                                        onClick={() => api.openInExplorer(f.path)}
                                      >
                                        定位
                                      </button>
                                    )}
                                  </div>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </section>
              );
            })}

            {/* 底部悬浮操作栏 */}
            <div className="action-bar">
              <div style={{ display: "flex", alignItems: "center", gap: 18, flexWrap: "wrap" }}>
                <label style={{ display: "flex", alignItems: "center", gap: 7, cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={useRecycleBin}
                    onChange={(e) => setUseRecycleBin(e.target.checked)}
                    style={{ width: 16, height: 16, accentColor: "var(--brand-primary)" }}
                  />
                  <span>
                    <b>安全清理至系统回收站（强烈推荐）</b>
                    <span style={{ fontSize: 12, color: "var(--text-muted)", marginLeft: 6 }}>
                      万一需要找回临时快照可随时从回收站还原
                    </span>
                  </span>
                </label>
              </div>

              <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
                <div style={{ fontSize: 13.5 }}>
                  已选预计释放：
                  <b style={{ fontSize: 16, color: "var(--success)", marginLeft: 4 }}>
                    {formatBytes(selectedTotalBytes)}
                  </b>
                </div>
                <button
                  className="btn btn-success"
                  disabled={
                    !scanSummary ||
                    selectedRuleIds.size === 0 ||
                    selectedTotalBytes === 0 ||
                    isCleaning ||
                    isScanning
                  }
                  onClick={handleCleanSelected}
                >
                  <Trash2 size={16} />
                  <span>{isCleaning ? "正在安全清理中..." : "立即安全清理"}</span>
                </button>
              </div>
            </div>
          </>
        )}

        {/* ==================== TAB 2: 定期自动清理 ==================== */}
        {activeTab === "schedule" && draftSchedule && (
          <section className="card">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 16 }}>
              <div>
                <h2 style={{ fontSize: 16, fontWeight: 700 }}>Windows 定期无感自动清理设置</h2>
                <p style={{ fontSize: 13, color: "var(--text-secondary)", marginTop: 4 }}>
                  对接 Windows 原生「任务计划程序」，<b>平时无需常驻后台、0 内存占用</b>。到点静默运行，若检测到您正在使用 CAD / WPS / Office 会自动避让跳过；电脑关机错过时间会在下次开机后自动补执行。
                </p>
              </div>
              <span
                className={`badge ${
                  scheduleStatus?.taskExistsInOs ? "badge-safe" : "badge-neutral"
                }`}
              >
                {scheduleStatus?.taskExistsInOs ? "系统计划任务已激活" : "未开启定时任务"}
              </span>
            </div>

            {scheduleSavedMsg && (
              <div className="alert-banner alert-success" style={{ marginTop: 14 }}>
                <span>{scheduleSavedMsg}</span>
              </div>
            )}

            <div style={{ marginTop: 18, padding: "14px 16px", background: "var(--bg-muted)", borderRadius: 8 }}>
              <label style={{ display: "flex", alignItems: "center", gap: 10, fontWeight: 700, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={draftSchedule.enabled}
                  onChange={(e) =>
                    setDraftSchedule({ ...draftSchedule, enabled: e.target.checked })
                  }
                  style={{ width: 18, height: 18, accentColor: "var(--brand-primary)" }}
                />
                <span>启用定期自动清理 C 盘办公垃圾</span>
              </label>

              <div className="form-grid">
                <div className="form-field">
                  <label>执行频率</label>
                  <select
                    className="select"
                    value={draftSchedule.frequency}
                    onChange={(e) =>
                      setDraftSchedule({
                        ...draftSchedule,
                        frequency: e.target.value as ScheduleConfig["frequency"],
                      })
                    }
                  >
                    <option value="daily">每天自动清理</option>
                    <option value="weekly">每周固定一天（推荐办公电脑）</option>
                    <option value="monthly">每月固定日期</option>
                  </select>
                </div>

                {draftSchedule.frequency === "weekly" && (
                  <div className="form-field">
                    <label>每周执行日</label>
                    <select
                      className="select"
                      value={draftSchedule.dayOfPeriod}
                      onChange={(e) =>
                        setDraftSchedule({
                          ...draftSchedule,
                          dayOfPeriod: Number(e.target.value),
                        })
                      }
                    >
                      {WEEKDAY_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                {draftSchedule.frequency === "monthly" && (
                  <div className="form-field">
                    <label>每月几号 (1~28日)</label>
                    <input
                      type="number"
                      className="input"
                      min={1}
                      max={28}
                      value={draftSchedule.dayOfPeriod}
                      onChange={(e) =>
                        setDraftSchedule({
                          ...draftSchedule,
                          dayOfPeriod: Math.min(28, Math.max(1, Number(e.target.value) || 1)),
                        })
                      }
                    />
                  </div>
                )}

                <div className="form-field">
                  <label>触发时间（建议午休 12:30 或下班前）</label>
                  <input
                    type="time"
                    className="input"
                    value={draftSchedule.timeOfDay}
                    onChange={(e) =>
                      setDraftSchedule({ ...draftSchedule, timeOfDay: e.target.value })
                    }
                  />
                </div>
              </div>

              <div style={{ display: "flex", gap: 24, marginTop: 14, flexWrap: "wrap" }}>
                <label style={{ display: "flex", alignItems: "center", gap: 7, cursor: "pointer", fontSize: 13 }}>
                  <input
                    type="checkbox"
                    checked={draftSchedule.useRecycleBin}
                    onChange={(e) =>
                      setDraftSchedule({ ...draftSchedule, useRecycleBin: e.target.checked })
                    }
                  />
                  <span>定时清理的文件移入回收站（双重保险）</span>
                </label>

                <label style={{ display: "flex", alignItems: "center", gap: 7, cursor: "pointer", fontSize: 13 }}>
                  <input
                    type="checkbox"
                    checked={draftSchedule.runOnlyWhenIdle}
                    onChange={(e) =>
                      setDraftSchedule({ ...draftSchedule, runOnlyWhenIdle: e.target.checked })
                    }
                  />
                  <span>仅当鼠标键盘空闲时才启动执行</span>
                </label>
              </div>
            </div>

            <div style={{ marginTop: 18 }}>
              <div style={{ fontWeight: 700, marginBottom: 8 }}>
                纳入自动清理的安全规则范围（仅允许勾选「安全推荐」级别项，杜绝后台误删备份）：
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(320px, 1fr))", gap: 8 }}>
                {rulesCatalog
                  .filter((r) => r.risk === "safe")
                  .map((rule) => {
                    const checked = draftSchedule.selectedRuleIds.includes(rule.id);
                    return (
                      <label
                        key={rule.id}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 8,
                          padding: "8px 12px",
                          border: "1px solid var(--border-subtle)",
                          borderRadius: 8,
                          cursor: "pointer",
                          fontSize: 13,
                        }}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => {
                            const next = checked
                              ? draftSchedule.selectedRuleIds.filter((id) => id !== rule.id)
                              : [...draftSchedule.selectedRuleIds, rule.id];
                            setDraftSchedule({ ...draftSchedule, selectedRuleIds: next });
                          }}
                        />
                        <span>{rule.name}</span>
                      </label>
                    );
                  })}
              </div>
            </div>

            <div style={{ marginTop: 20, display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                绑定程序路径：<span className="mono-path">{scheduleStatus?.currentExePath || "-"}</span>
              </div>
              <button
                className="btn btn-primary"
                onClick={handleSaveSchedule}
                disabled={isSavingSchedule}
              >
                <CalendarClock size={16} />
                <span>{isSavingSchedule ? "正在写入系统计划..." : "保存并同步定时任务"}</span>
              </button>
            </div>
          </section>
        )}

        {/* ==================== TAB 3: 空间诊断与大文件 ==================== */}
        {activeTab === "advisor" && (
          <>
            <section className="card">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
                <div>
                  <h2 style={{ fontSize: 15.5, fontWeight: 700 }}>
                    办公电脑 C 盘「治本」瘦身向导（不可盲删但强烈建议迁移至 D 盘的目录）
                  </h2>
                  <p style={{ fontSize: 12.5, color: "var(--text-secondary)", marginTop: 2 }}>
                    许多办公电脑 C 盘爆满是因为 WPS 云同步、微信群聊图纸 PDF 默认存在 C 盘。按下方指引在原软件内一键更改位置最安全！
                  </p>
                </div>
                <button className="btn btn-outline btn-sm" onClick={loadAdvisorsOnce}>
                  刷新占用统计
                </button>
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                {advisors.map((item) => (
                  <div
                    key={item.path}
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: 14,
                      padding: "11px 14px",
                      background: "var(--bg-muted)",
                      borderRadius: 8,
                      border: "1px solid var(--border-subtle)",
                    }}
                  >
                    <div>
                      <div style={{ fontWeight: 600, display: "flex", alignItems: "center", gap: 8 }}>
                        <span>{item.appName}</span>
                        <span className="badge badge-neutral">
                          {item.exists ? formatBytes(item.sizeBytes) : "未检测到此目录"}
                        </span>
                      </div>
                      <div className="mono-path" style={{ fontSize: 11.5, marginTop: 2 }}>
                        {item.path}
                      </div>
                      <div style={{ fontSize: 12.5, color: "#0369a1", marginTop: 4 }}>
                        💡 {item.advice}
                      </div>
                    </div>
                    {item.exists && (
                      <button
                        className="btn btn-outline btn-sm"
                        onClick={() => api.openInExplorer(item.path)}
                      >
                        <FolderOpen size={14} />
                        <span>打开目录</span>
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </section>

            <section className="card">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
                <div>
                  <h2 style={{ fontSize: 15.5, fontWeight: 700 }}>
                    C 盘个人目录大文件 Top 40 定位（只读不自动删）
                  </h2>
                  <p style={{ fontSize: 12.5, color: "var(--text-secondary)", marginTop: 2 }}>
                    快速揪出散落在桌面、下载目录、聊天文件夹里的超大安装包、录屏视频或旧备份压缩包。
                  </p>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <select
                    className="select"
                    value={minLargeMb}
                    onChange={(e) => setMinLargeMb(Number(e.target.value))}
                  >
                    <option value={50}>大于 50 MB</option>
                    <option value={100}>大于 100 MB</option>
                    <option value={300}>大于 300 MB</option>
                    <option value={500}>大于 500 MB</option>
                  </select>
                  <button
                    className="btn btn-primary"
                    onClick={handleScanLargeFiles}
                    disabled={isScanningLarge}
                  >
                    <Search size={15} />
                    <span>{isScanningLarge ? "正在扫描大文件..." : "开始扫描大文件"}</span>
                  </button>
                </div>
              </div>

              {largeFiles.length > 0 && (
                <div style={{ marginTop: 14, display: "flex", flexDirection: "column", gap: 8 }}>
                  {largeFiles.map((file) => (
                    <div
                      key={file.path}
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: 12,
                        padding: "10px 14px",
                        border: "1px solid var(--border-subtle)",
                        borderRadius: 8,
                      }}
                    >
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <div style={{ fontWeight: 600, display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                          <span>{file.name}</span>
                          <span className="badge badge-info badge-neutral">{file.tag}</span>
                          <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
                            修改于 {formatTimestamp(file.modifiedTs)}
                          </span>
                        </div>
                        <div className="mono-path" style={{ fontSize: 11.5, marginTop: 2 }}>
                          {file.path}
                        </div>
                        <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 3 }}>
                          {file.advice}
                        </div>
                      </div>
                      <div style={{ display: "flex", alignItems: "center", gap: 10, flexShrink: 0 }}>
                        <b style={{ fontSize: 14.5 }}>{formatBytes(file.sizeBytes)}</b>
                        <button
                          className="btn btn-outline btn-sm"
                          onClick={() => api.openInExplorer(file.path)}
                        >
                          <FolderOpen size={14} />
                          <span>定位文件</span>
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </>
        )}

        {/* ==================== TAB 4: 清理日志与白名单 ==================== */}
        {activeTab === "history" && (
          <>
            <section className="card">
              <h2 style={{ fontSize: 15.5, fontWeight: 700, marginBottom: 6 }}>
                自定义排除目录白名单（永不扫描与清理的文件夹）
              </h2>
              <p style={{ fontSize: 12.5, color: "var(--text-secondary)", marginBottom: 12 }}>
                如果您有特殊的临时项目目录放在 C 盘不想被触碰，可将完整文件夹路径加入下方保护列表：
              </p>

              <div style={{ display: "flex", gap: 10 }}>
                <input
                  type="text"
                  className="input"
                  style={{ flex: 1 }}
                  placeholder="例如：C:\Users\Administrator\AppData\Local\Temp\MyProjectTemp"
                  value={newExcludedPath}
                  onChange={(e) => setNewExcludedPath(e.target.value)}
                />
                <button className="btn btn-primary" onClick={handleAddExcludedPath}>
                  添加保护目录
                </button>
              </div>

              {appConfig && appConfig.excludedPaths.length > 0 && (
                <div style={{ marginTop: 12, display: "flex", flexDirection: "column", gap: 6 }}>
                  {appConfig.excludedPaths.map((p) => (
                    <div
                      key={p}
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        padding: "7px 12px",
                        background: "var(--bg-muted)",
                        borderRadius: 6,
                      }}
                    >
                      <span className="mono-path">{p}</span>
                      <button
                        className="btn btn-outline btn-sm"
                        onClick={() => handleRemoveExcludedPath(p)}
                      >
                        移除
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="card">
              <h2 style={{ fontSize: 15.5, fontWeight: 700, marginBottom: 12 }}>
                历史清理审计记录（含后台定时任务执行明细）
              </h2>
              {historyList.length === 0 ? (
                <div style={{ color: "var(--text-muted)", fontSize: 13 }}>
                  暂无清理记录，执行一次手动或定时清理后将在此记录释放详情。
                </div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  {historyList.map((rep, idx) => (
                    <div
                      key={`${rep.finishedAt}-${idx}`}
                      style={{
                        padding: "12px 14px",
                        border: "1px solid var(--border-subtle)",
                        borderRadius: 8,
                      }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <b>{rep.finishedAt}</b>
                          <span
                            className={`badge ${
                              rep.triggerMode === "scheduled" ? "badge-safe" : "badge-neutral"
                            }`}
                          >
                            {rep.triggerMode === "scheduled" ? "定期自动清理" : "手动清理"}
                          </span>
                          <span className="badge badge-neutral">
                            {rep.useRecycleBin ? "移入回收站" : "直接删除"}
                          </span>
                        </div>
                        <b style={{ color: "var(--success)", fontSize: 14.5 }}>
                          释放 {formatBytes(rep.freedBytes)}（{rep.deletedCount} 项）
                        </b>
                      </div>
                      {rep.details.length > 0 && (
                        <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 6 }}>
                          明细：
                          {rep.details
                            .map((d) => `${d.ruleName} (${formatBytes(d.freedBytes)})`)
                            .join("；")}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </section>
          </>
        )}
      </main>
    </div>
  );
};
