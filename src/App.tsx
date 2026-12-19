import React, { useEffect, useMemo, useState } from "react";
import {
  Activity, AlertTriangle, ArrowRightLeft, CalendarClock, CheckCircle2, ChevronDown, ChevronUp,
  Files, FolderOpen, HardDrive, History, Lock, Plus, RefreshCw, RotateCcw, Search, ShieldCheck, Sparkles, Trash2, Wrench, Zap,
} from "lucide-react";
import {
  api, bindAuthGuard, CATEGORIES, DEDUP_FILE_TYPES, fmtBytes, fmtDate, fmtDateTime,
  resolveDedupGroupType, RISKS, TRIGGER_LABELS, WEEKDAYS,
  type AppConfig, type AppRemnantItem, type AwakeGuardStatus, type BatchRenamePreview, type BatchRenameRequest,
  type ChatStorageOverview, type CleanReport, type CleanRule,
  type CompactAppItem, type ContextMenuOverview, type DedupConfig, type DedupDirCheck, type DedupOverview,
  type DedupProgress, type DedupReport, type DedupTypeKey,
  type DiskSpaceInfo, type DpiFixItem, type FastSearchReport, type FileAssocItem, type FileLockReport,
  type FontFixOverview, type GpuBindingOverview, type HeavyFolderItem,
  type HostsShieldStatus, type InstallerInspectReport, type IpSwitchOverview, type IpSwitchProfile,
  type LanPrintShareStatus, type LargeFileEntry, type NetDiagReport,
  type OfficeStorageAdvisorItem, type OptimizerOverview, type OrphanAppDataItem, type RescueCandidateItem,
  type RogueShieldOverview, type RuleCategory,
  type RuleScanResult, type ScanSummary, type ScheduleConfig, type ScheduleStatus, type StartupAdvice,
  type SyncPair, type SyncPreviewReport, type SystemGiantsOverview,
  type UpdateCheckInfo, type UsbDriveInfo, type UsbRescueReport, type UserFoldersOverview, type WinUpdateGuardStatus,
  type WorkstationAssetCard, type WorkstationHealthOverview, type WpsRelocationOverview,
} from "./core";

type Tab = "clean" | "schedule" | "advisor" | "dedup" | "daily" | "boost" | "toolkit" | "deepcare" | "history";
type DailySubTab = "rescue" | "rename" | "sync" | "search" | "net" | "gpu_card";
type ToolSubTab = "lock" | "rogue" | "usb_assoc" | "chat_remnant" | "folders" | "menu_aid";
type DeepSubTab = "giant" | "compact" | "font" | "health";

const fmtRemain = (secs: number): string => {
  const h = Math.floor(secs / 3600);
  const m = Math.max(1, Math.ceil((secs % 3600) / 60));
  return h > 0 ? `${h}小时${secs % 3600 >= 60 ? `${Math.floor((secs % 3600) / 60)}分` : ""}` : `${m}分钟`;
};

const isUnderExclusions = (path: string, excludedPaths: string[] | undefined): boolean => {
  if (!excludedPaths?.length) return false;
  const pl = path.replace(/\//g, "\\").toLowerCase();
  return excludedPaths.some((raw) => {
    const ex = raw.trim().replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
    return Boolean(ex) && (pl === ex || pl.startsWith(`${ex}\\`));
  });
};

const buildSmartDedupSet = (rep: DedupReport | null, excluded?: string[]): Set<string> => {
  const next = new Set<string>();
  for (const g of rep?.groups ?? []) {
    const picks = g.files.filter((f) => f.suggestedRemove && !f.isKeeper && !isUnderExclusions(f.path, excluded));
    (picks.length >= g.files.length ? picks.slice(1) : picks).forEach((f) => next.add(f.path));
  }
  return next;
};

const ActionBanner: React.FC<{
  cls: string; icon: React.ReactNode; title: string; sub: string; actionLabel: string;
  onAction: () => void; onDismiss: () => void;
}> = ({ cls, icon, title, sub, actionLabel, onAction, onDismiss }) => (
  <div className={`banner ${cls}`}>
    <div style={{ flex: 1 }}>
      <div className="row">{icon}<b>{title}</b></div>
      <div className="sub" style={{ marginTop: 2 }}>{sub}</div>
    </div>
    <div className="row" style={{ flexShrink: 0 }}>
      <button className="btn btn-p btn-s" onClick={onAction}>{actionLabel}</button>
      <button className="btn btn-o btn-s" onClick={onDismiss}>忽略</button>
    </div>
  </div>
);

export const App: React.FC = () => {
  const [auth, setAuth] = useState<"checking" | "ok" | "denied">("checking");
  const [tab, setTab] = useState<Tab>("clean");
  const [disk, setDisk] = useState<DiskSpaceInfo | null>(null);
  const [catalog, setCatalog] = useState<CleanRule[]>([]);
  const [summary, setSummary] = useState<ScanSummary | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [useTrash, setUseTrash] = useState(true);
  const [ignoreBusy, setIgnoreBusy] = useState(false);
  const [busy, setBusy] = useState("");
  const [lastReport, setLastReport] = useState<CleanReport | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const [schedStatus, setSchedStatus] = useState<ScheduleStatus | null>(null);
  const [draftSched, setDraftSched] = useState<ScheduleConfig | null>(null);
  const [schedMsg, setSchedMsg] = useState<string | null>(null);

  const [profInfo, setProfInfo] = useState<UserFoldersOverview | null>(null);
  const [profDrive, setProfDrive] = useState("");
  const [profConfirmedClose, setProfConfirmedClose] = useState(false);
  const [profMsg, setProfMsg] = useState<string | null>(null);
  const [wpsInfo, setWpsInfo] = useState<WpsRelocationOverview | null>(null);
  const [targetDrive, setTargetDrive] = useState("");
  const [migratingId, setMigratingId] = useState<string | null>(null);
  const [wpsMsg, setWpsMsg] = useState<string | null>(null);

  const [dedupInfo, setDedupInfo] = useState<DedupOverview | null>(null);
  const [draftDedup, setDraftDedup] = useState<DedupConfig | null>(null);
  const [dedupReport, setDedupReport] = useState<DedupReport | null>(null);
  const [dedupSelected, setDedupSelected] = useState<Set<string>>(new Set());
  const [dedupDirInput, setDedupDirInput] = useState("");
  const [dedupTypes, setDedupTypes] = useState<Set<DedupTypeKey>>(new Set());
  const [dedupLimit, setDedupLimit] = useState(80);
  const [dedupMsg, setDedupMsg] = useState<string | null>(null);
  const [dedupProgress, setDedupProgress] = useState<DedupProgress | null>(null);
  const [dedupDirChecks, setDedupDirChecks] = useState<Record<string, DedupDirCheck>>({});
  const [optInfo, setOptInfo] = useState<OptimizerOverview | null>(null);
  const [startupFilter, setStartupFilter] = useState<"all" | StartupAdvice>("all");
  const [optMsg, setOptMsg] = useState<string | null>(null);

  const [toolSub, setToolSub] = useState<ToolSubTab>("lock");
  const [toolMsg, setToolMsg] = useState<string | null>(null);
  const [lockPath, setLockPath] = useState("");
  const [lockReport, setLockReport] = useState<FileLockReport | null>(null);
  const [chatAgeDays, setChatAgeDays] = useState(90);
  const [chatInfo, setChatInfo] = useState<ChatStorageOverview | null>(null);
  const [chatSel, setChatSel] = useState<Set<string>>(new Set());
  const [chatExp, setChatExp] = useState<Set<string>>(new Set());
  const [remnants, setRemnants] = useState<AppRemnantItem[] | null>(null);
  const [remnantSel, setRemnantSel] = useState<Set<string>>(new Set());
  const [heavyFolders, setHeavyFolders] = useState<HeavyFolderItem[] | null>(null);
  const [cmInfo, setCmInfo] = useState<ContextMenuOverview | null>(null);
  const [deepSub, setDeepSub] = useState<DeepSubTab>("giant");
  const [deepMsg, setDeepMsg] = useState<string | null>(null);
  const [giantsInfo, setGiantsInfo] = useState<SystemGiantsOverview | null>(null);
  const [compactApps, setCompactApps] = useState<CompactAppItem[] | null>(null);
  const [orphanDays, setOrphanDays] = useState(90);
  const [orphans, setOrphans] = useState<OrphanAppDataItem[] | null>(null);
  const [orphanSel, setOrphanSel] = useState<Set<string>>(new Set());
  const [fontInfo, setFontInfo] = useState<FontFixOverview | null>(null);
  const [fontSel, setFontSel] = useState<Set<string>>(new Set());
  const [healthInfo, setHealthInfo] = useState<WorkstationHealthOverview | null>(null);
  const [zombieSel, setZombieSel] = useState<Set<number>>(new Set());
  const [awakeInfo, setAwakeInfo] = useState<AwakeGuardStatus | null>(null);
  const [awakeKeepScreen, setAwakeKeepScreen] = useState(false);
  const [rogueInfo, setRogueInfo] = useState<RogueShieldOverview | null>(null);
  const [hostsInfo, setHostsInfo] = useState<HostsShieldStatus | null>(null);
  const [inspectPath, setInspectPath] = useState("");
  const [inspectReport, setInspectReport] = useState<InstallerInspectReport | null>(null);
  const [wuInfo, setWuInfo] = useState<WinUpdateGuardStatus | null>(null);
  const [dpiFixes, setDpiFixes] = useState<DpiFixItem[]>([]);
  const [dpiModePick, setDpiModePick] = useState<"gdi_enhanced" | "app_aware">("gdi_enhanced");
  const [lanShareInfo, setLanShareInfo] = useState<LanPrintShareStatus | null>(null);
  const [usbDrives, setUsbDrives] = useState<UsbDriveInfo[]>([]);
  const [usbTarget, setUsbTarget] = useState("");
  const [usbImmunize, setUsbImmunize] = useState(true);
  const [usbReport, setUsbReport] = useState<UsbRescueReport | null>(null);
  const [assocList, setAssocList] = useState<FileAssocItem[] | null>(null);
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckInfo | null>(null);
  const [updateMsg, setUpdateMsg] = useState<string | null>(null);
  const [dismissed, setDismissed] = useState<{ prof?: boolean; wps?: boolean; dedup?: boolean; update?: boolean }>({});

  const [dailySub, setDailySub] = useState<DailySubTab>("rescue");
  const [dailyMsg, setDailyMsg] = useState<string | null>(null);
  const [rescueDays, setRescueDays] = useState<number>(7);
  const [rescueFilter, setRescueFilter] = useState<"all" | "cad" | "wps" | "office">("all");
  const [rescueList, setRescueList] = useState<RescueCandidateItem[] | null>(null);

  const [renReq, setRenReq] = useState<BatchRenameRequest>({
    folderPath: "", includeSubdirs: false, extFilter: "all",
    findText: "", replaceText: "", stripCopySuffix: true,
    prefix: "", suffix: "", numberMode: "none", numberStart: 1, numberPad: 3, numberSep: "_",
  });
  const [renPreview, setRenPreview] = useState<BatchRenamePreview | null>(null);

  const [syncPairs, setSyncPairs] = useState<SyncPair[]>([]);
  const [syncName, setSyncName] = useState("");
  const [syncSrc, setSyncSrc] = useState("");
  const [syncDst, setSyncDst] = useState("");
  const [syncSkipTemp, setSyncSkipTemp] = useState(true);
  const [syncActiveId, setSyncActiveId] = useState<string | null>(null);
  const [syncPreview, setSyncPreview] = useState<SyncPreviewReport | null>(null);

  const [searchRoots, setSearchRoots] = useState<string[]>([]);
  const [searchRootInput, setSearchRootInput] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [searchCat, setSearchCat] = useState("all");
  const [searchAge, setSearchAge] = useState<number>(0);
  const [searchReport, setSearchReport] = useState<FastSearchReport | null>(null);

  const [nasDiagHost, setNasDiagHost] = useState("192.168.76.252");
  const [netDiag, setNetDiag] = useState<NetDiagReport | null>(null);
  const [ipSwitch, setIpSwitch] = useState<IpSwitchOverview | null>(null);
  const [ipDraft, setIpDraft] = useState<IpSwitchProfile>({
    id: "", name: "", adapterName: "", dhcp: false,
    ip: "", subnetMask: "255.255.255.0", gateway: "", dns1: "223.5.5.5", dns2: "114.114.114.114",
  });

  const [gpuInfo, setGpuInfo] = useState<GpuBindingOverview | null>(null);
  const [assetCard, setAssetCard] = useState<WorkstationAssetCard | null>(null);

  const copyToClipboard = async (txt: string, okMsg: string) => {
    try {
      await navigator.clipboard.writeText(txt);
      setDailyMsg(okMsg);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = txt;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      setDailyMsg(okMsg);
    }
  };

  const loadDailySub = async (sub: DailySubTab) => {
    if (sub === "rescue") {
      if (!rescueList) setRescueList(await api.scanUnsavedRescues(rescueDays));
    } else if (sub === "sync") {
      const ps = await api.getSyncPairs();
      setSyncPairs(ps);
      if (!syncSrc && ps[0]) {
        setSyncActiveId(ps[0].id);
        setSyncName(ps[0].name);
        setSyncSrc(ps[0].sourceDir);
        setSyncDst(ps[0].targetDir);
        setSyncSkipTemp(ps[0].skipTempLocks);
      }
    } else if (sub === "search") {
      if (!searchRoots.length) setSearchRoots(await api.getDefaultSearchRoots());
    } else if (sub === "net") {
      const [ov, diag] = await Promise.all([
        api.getIpSwitchOverview(),
        netDiag ? Promise.resolve(netDiag) : api.runNetworkDiagnostics(nasDiagHost),
      ]);
      setIpSwitch(ov);
      setNetDiag(diag);
      if (!ipDraft.adapterName && ov.adapters[0]) {
        const a0 = ov.adapters[0];
        setIpDraft((p) => ({
          ...p,
          adapterName: a0.name,
          ip: p.ip || a0.ipv4,
          subnetMask: a0.subnetMask || "255.255.255.0",
          gateway: p.gateway || a0.gateway,
          dns1: a0.dnsServers[0] || "223.5.5.5",
          dns2: a0.dnsServers[1] || "114.114.114.114",
        }));
      }
    } else if (sub === "gpu_card") {
      const [g, c] = await Promise.all([
        gpuInfo ? Promise.resolve(gpuInfo) : api.getGpuBindings(),
        assetCard ? Promise.resolve(assetCard) : api.getWorkstationAssetCard(),
      ]);
      setGpuInfo(g);
      setAssetCard(c);
    }
  };

  const [advisors, setAdvisors] = useState<OfficeStorageAdvisorItem[]>([]);
  const [largeFiles, setLargeFiles] = useState<LargeFileEntry[]>([]);
  const [minMb, setMinMb] = useState(100);
  const [history, setHistory] = useState<CleanReport[]>([]);
  const [cfg, setCfg] = useState<AppConfig | null>(null);
  const [exInput, setExInput] = useState("");

  const runAct = async (tag: string, label: string, fn: () => Promise<void>) => {
    setErr(null); setBusy(tag);
    try { await fn(); } catch (e) {
      const msg = String(e);
      if (msg.includes("请向粤建二院申请权限")) { setAuth("denied"); return; }
      setErr(`${label}：${msg}`);
    } finally { setBusy(""); }
  };
  const syncDiskAndHist = async () => {
    const [d, hist] = await Promise.all([api.getDiskOverview(), api.getCleanHistory()]);
    setDisk(d); setHistory(hist);
  };
  const refreshProfileDirs = async () => {
    const info = await api.getUserFoldersStatus();
    if (info) {
      setProfInfo(info);
      setProfDrive((p) => (p && info.drives.some((d) => d.mountPoint === p && d.canFit) ? p : info.drives.find((d) => d.canFit)?.mountPoint || ""));
    }
  };
  const refreshWps = async () => {
    const info = await api.getWpsRelocation();
    if (info) { setWpsInfo(info); setTargetDrive((p) => p || info.targetDrives[0]?.mountPoint || ""); }
  };
  const refreshDedup = async (exList?: string[]) => {
    const st = await api.getDedupState();
    if (st) {
      setDedupInfo(st); setDraftDedup(st.config); setDedupReport(st.lastReport);
      setDedupSelected(buildSmartDedupSet(st.lastReport, exList ?? cfg?.excludedPaths));
    }
  };
  const refreshOptimizer = async () => {
    const [st, wu, dpis] = await Promise.all([
      api.getOptimizerState(),
      api.getWinUpdateGuard().catch(() => null),
      api.getDpiFixes().catch(() => [] as DpiFixItem[]),
    ]);
    if (st) setOptInfo(st);
    if (wu) setWuInfo(wu);
    setDpiFixes(dpis);
  };
  const loadDeepSub = async (sub: DeepSubTab) => {
    if (sub === "giant") {
      setGiantsInfo(await api.getSystemGiants());
    } else if (sub === "compact") {
      if (!compactApps) setCompactApps(await api.scanCompactableApps());
    } else if (sub === "font") {
      const f = await api.getFontFixOverview();
      setFontInfo(f);
      setFontSel(new Set(f.duplicateFonts.map((d) => d.path)));
    } else {
      const [h, aw] = await Promise.all([api.getWorkstationHealth(), api.getAwakeStatus()]);
      setHealthInfo(h);
      setAwakeInfo(aw);
      setZombieSel(new Set(h.zombies.filter((z) => z.defaultChecked).map((z) => z.pid)));
    }
  };

  const bootApp = async () => {
    setAuth("checking");
    try {
      const allowed = await api.checkOrgAuth();
      if (!allowed) { setAuth("denied"); return; }
      setAuth("ok");
      const [d, rules, hist] = await Promise.all([api.getDiskOverview(), api.getRulesCatalog(), api.getCleanHistory()]);
      setDisk(d); setCatalog(rules); setHistory(hist);
      setSelected(new Set(rules.filter((r) => r.defaultChecked).map((r) => r.id)));
      try {
        const [c, sc] = await Promise.all([api.getAppConfig(), api.getScheduleInfo()]);
        setCfg(c); setUseTrash(c.useRecycleBin); setSchedStatus(sc); setDraftSched(sc.config);
        await Promise.all([
          refreshProfileDirs(),
          refreshWps(),
          refreshDedup(c.excludedPaths),
          refreshOptimizer(),
          api.getAwakeStatus().then(setAwakeInfo).catch(() => {}),
        ]);
        // 后台异步无感检查 GitHub 最新版本 & 每 3 天自动静默热同步开源流氓证书/特征信源（内网离线环境自动静默兜底，绝不弹窗报错）
        void api.checkAppUpdate().then(setUpdateInfo).catch(() => {});
        void api.syncRogueFeed(false).then(setRogueInfo).catch(() => {});
      } catch { /* web preview */ }
    } catch {
      setAuth("denied");
    }
  };

  useEffect(() => {
    bindAuthGuard(() => setAuth("denied"));
    void bootApp();
    const recheckOnWake = () => {
      if (document.visibilityState === "hidden") return;
      void api.checkOrgAuth().then((ok) => { if (!ok) setAuth("denied"); });
    };
    window.addEventListener("focus", recheckOnWake);
    document.addEventListener("visibilitychange", recheckOnWake);
    return () => {
      window.removeEventListener("focus", recheckOnWake);
      document.removeEventListener("visibilitychange", recheckOnWake);
    };
  }, []);

  useEffect(() => {
    if (auth !== "ok" || !awakeInfo?.active) return;
    const timer = window.setInterval(() => {
      void api.getAwakeStatus().then(setAwakeInfo).catch(() => {});
    }, 15_000);
    return () => window.clearInterval(timer);
  }, [auth, awakeInfo?.active]);

  useEffect(() => {
    if (auth !== "ok" || busy !== "dedup") {
      setDedupProgress(null);
      return;
    }
    const poll = () => {
      void api.getDedupProgress().then(setDedupProgress).catch(() => {});
    };
    poll();
    const timer = window.setInterval(poll, 350);
    return () => window.clearInterval(timer);
  }, [auth, busy]);

  useEffect(() => {
    if (auth !== "ok" || tab !== "dedup") return;
    const dirs = draftDedup?.scanDirs ?? [];
    if (!dirs.length) {
      setDedupDirChecks({});
      return;
    }
    let cancelled = false;
    void api.inspectDedupDirs(dirs).then((list) => {
      if (cancelled) return;
      const map: Record<string, DedupDirCheck> = {};
      for (const it of list) map[it.inputPath.toLowerCase()] = it;
      setDedupDirChecks(map);
    }).catch(() => {});
    return () => { cancelled = true; };
  }, [auth, tab, draftDedup?.scanDirs]);

  useEffect(() => {
    if (auth === "ok" && tab === "advisor" && !advisors.length) {
      api.getStorageAdvisors().then(setAdvisors).catch((e) => {
        if (String(e).includes("请向粤建二院申请权限")) setAuth("denied");
        else setErr(String(e));
      });
    }
  }, [auth, tab, advisors.length]);

  const toggleSet = <T,>(setter: React.Dispatch<React.SetStateAction<Set<T>>>, id: T) =>
    setter((p) => { const n = new Set(p); n.has(id) ? n.delete(id) : n.add(id); return n; });

  const addDedupDirs = (dirs: string[]) => {
    if (!draftDedup || !dirs.length) return;
    const next = [...draftDedup.scanDirs];
    for (const raw of dirs) {
      let v = raw.trim().replace(/^"+|"+$/g, "");
      if (/^smb:\/\//i.test(v)) v = `\\\\${v.slice(6).replace(/^\/+/, "").replace(/\//g, "\\")}`;
      else if (/^\\\\\?\\UNC\\/i.test(v)) v = `\\\\${v.slice(8)}`;
      else if (/^UNC\\/i.test(v)) v = `\\\\${v.slice(4)}`;
      else if (v.startsWith("//")) v = `\\\\${v.slice(2).replace(/\//g, "\\")}`;
      if (v && !next.some((x) => x.toLowerCase() === v.toLowerCase())) next.push(v);
    }
    setDraftDedup({ ...draftDedup, scanDirs: next });
  };

  const selectedBytes = useMemo(() => (summary ? summary.results.filter((r) => selected.has(r.rule.id)).reduce((s, r) => s + r.totalBytes, 0) : 0), [summary, selected]);
  const totalFreed = useMemo(() => history.reduce((s, h) => s + h.freedBytes, 0), [history]);
  const dedupSelStats = useMemo(() => {
    let count = 0, bytes = 0;
    for (const g of dedupReport?.groups ?? []) for (const f of g.files) if (dedupSelected.has(f.path)) { count++; bytes += g.sizeBytes; }
    return { count, bytes };
  }, [dedupReport, dedupSelected]);

  const dedupTypeStats = useMemo(() => {
    const m: Record<string, { groups: number; bytes: number }> = {};
    for (const t of DEDUP_FILE_TYPES) m[t.key] = { groups: 0, bytes: 0 };
    for (const g of dedupReport?.groups ?? []) {
      const k = resolveDedupGroupType(g);
      m[k].groups += 1;
      m[k].bytes += g.reclaimableBytes;
    }
    return m;
  }, [dedupReport]);

  const filteredDedupGroups = useMemo(
    () => (dedupReport?.groups ?? []).filter((g) => dedupTypes.size === 0 || dedupTypes.has(resolveDedupGroupType(g))),
    [dedupReport, dedupTypes]
  );

  const filteredSelStats = useMemo(() => {
    let count = 0, bytes = 0;
    for (const g of filteredDedupGroups) for (const f of g.files) if (dedupSelected.has(f.path)) { count++; bytes += g.sizeBytes; }
    return { count, bytes };
  }, [filteredDedupGroups, dedupSelected]);

  const toggleDedupType = (key: DedupTypeKey) => {
    setDedupTypes((prev) => {
      const next = new Set(prev);
      next.has(key) ? next.delete(key) : next.add(key);
      return next;
    });
    setDedupLimit(80);
  };

  const grouped = useMemo(() => {
    const base: RuleScanResult[] = summary ? summary.results
      : catalog.map((rule) => ({ rule, totalBytes: 0, fileCount: 0, sampleFiles: [], activeProcesses: [], skippedLockedOrDenied: 0 }));
    const m = new Map<RuleCategory, RuleScanResult[]>();
    base.forEach((it) => m.set(it.rule.category, [...(m.get(it.rule.category) ?? []), it]));
    return Array.from(m.entries()).sort((a, b) => CATEGORIES[a[0]].order - CATEGORIES[b[0]].order);
  }, [summary, catalog]);

  const updateExclusions = async (next: string[]) => {
    if (!cfg) return;
    const saved = await api.updateAppConfig({ ...cfg, excludedPaths: next });
    setCfg(saved);
    setSummary(null);
    setDedupSelected((prev) => {
      const n = new Set<string>();
      prev.forEach((p) => { if (!isUnderExclusions(p, saved.excludedPaths)) n.add(p); });
      return n;
    });
  };
  const barCls = !disk ? "f-ok" : disk.usedPercent >= 88 ? "f-err" : disk.usedPercent >= 75 ? "f-warn" : "f-ok";
  const hasFitDriveForProf = Boolean(profInfo?.drives.some((d) => d.canFit));
  const selectedProfDriveObj = profInfo?.drives.find((d) => d.mountPoint === profDrive);
  const wastedDedupBytes = dedupReport?.totalWastedBytes ?? 0;

  if (auth === "checking") {
    return <div className="layout" style={{ alignItems: "center", justifyContent: "center" }} />;
  }

  if (auth === "denied") {
    return (
      <div className="layout" style={{ alignItems: "center", justifyContent: "center", padding: 24 }}>
        <div className="card col" style={{ width: 420, alignItems: "center", textAlign: "center", padding: "32px 28px", gap: 14 }}>
          <div className="row" style={{ justifyContent: "center", gap: 10 }}>
            <div className="brand-ico"><Sparkles size={19} /></div>
            <div style={{ textAlign: "left" }}>
              <div style={{ fontWeight: 700, fontSize: 15.5, lineHeight: 1.25 }}>办公清道夫</div>
              <span className="org-tag">粤建二院专用</span>
            </div>
          </div>
          <div style={{ width: 48, height: 48, borderRadius: "50%", background: "#fee2e2", color: "#b91c1c", display: "flex", alignItems: "center", justifyContent: "center", marginTop: 4 }}>
            <Lock size={22} />
          </div>
          <div style={{ fontWeight: 700, fontSize: 18, color: "#0f172a" }}>请向粤建二院申请权限</div>
          <div className="sub">当前设备未获有效授权，软件功能已锁定。</div>
          <button className="btn btn-p" style={{ marginTop: 6 }} onClick={() => void bootApp()}>
            <RefreshCw size={14} /><span>重新验证</span>
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-ico"><Sparkles size={19} /></div>
          <div>
            <div style={{ fontWeight: 700, fontSize: 15, lineHeight: 1.25 }}>办公清道夫</div>
            <span className="org-tag">粤建二院专用</span>
          </div>
        </div>
        <nav className="nav">
          {([
            ["clean", Trash2, "一键安全清理"],
            ["schedule", CalendarClock, "定期自动清理"],
            ["advisor", ArrowRightLeft, "资料与WPS搬家"],
            ["dedup", Files, "闲时文件查重"],
            ["daily", Sparkles, "日常办公提效"],
            ["boost", Zap, "开机与性能优化"],
            ["toolkit", Wrench, "办公急救与深清"],
            ["deepcare", Activity, "深度瘦身与体检"],
            ["history", History, "清理日志与白名单"],
          ] as const).map(([k, Icon, label]) => {
            const boostCount = (optInfo?.recommendDisableCount ?? 0) + (optInfo?.pendingTweaksCount ?? 0);
            return (
              <button key={k} className={tab === k ? "on" : ""} onClick={() => {
                setTab(k);
                if (k === "boost") void refreshOptimizer();
                if (k === "toolkit" && toolSub === "menu_aid") {
                  if (!cmInfo) void api.getContextMenus().then(setCmInfo).catch(() => {});
                  if (!lanShareInfo) void api.getLanPrintShareStatus().then(setLanShareInfo).catch(() => {});
                }
                if (k === "toolkit" && toolSub === "rogue") {
                  if (!rogueInfo) void api.getRogueShield().then(setRogueInfo).catch(() => {});
                  if (!hostsInfo) void api.getHostsShieldStatus().then(setHostsInfo).catch(() => {});
                }
                if (k === "toolkit" && toolSub === "usb_assoc") {
                  void api.listUsbDrives().then((ds) => { setUsbDrives(ds); setUsbTarget((p) => p || ds[0]?.mountPoint || ""); }).catch(() => {});
                  if (!assocList) void api.diagnoseFileAssociations().then(setAssocList).catch(() => {});
                }
                if (k === "deepcare") void runAct("deepInit", "加载深度体检信息失败", () => loadDeepSub(deepSub));
                if (k === "daily") void runAct("dailyInit", "加载日常工具信息失败", () => loadDailySub(dailySub));
              }}>
                <Icon size={16} /><span className="nav-lbl">{label}</span>
                {k === "advisor" && (profInfo?.anyOnC || wpsInfo?.shouldAlert) && <span className="badge b-warn" style={{ marginLeft: "auto" }}>待搬迁</span>}
                {k === "dedup" && wastedDedupBytes > 0 && <span className="badge b-warn" style={{ marginLeft: "auto" }}>{fmtBytes(wastedDedupBytes)}</span>}
                {k === "boost" && boostCount > 0 && <span className="badge b-warn" style={{ marginLeft: "auto" }}>{boostCount}项</span>}
              </button>
            );
          })}
        </nav>
        <div className="promise">
          <div className="row" style={{ fontWeight: 700, marginBottom: 3 }}><ShieldCheck size={14} />办公原件零误删锁</div>
          底层锁定保护所有 <b>.dwg / .docx / .xlsx / .pptx / .pdf</b> 图纸文档及聊天记录。
        </div>
      </aside>

      <main className="main">
        <section className="card row-sb">
          <div style={{ flex: 1, minWidth: 260 }}>
            <div className="row-sb">
              <div className="row" style={{ fontWeight: 700, fontSize: 15.5 }}>
                <HardDrive size={18} color="#2563eb" /><span>系统盘 ({disk?.drive ?? "C:\\"})</span>
                {disk && disk.usedPercent >= 88 && <span className="badge b-deep">空间告急 {disk.usedPercent}%</span>}
                {disk?.isPortableMode && <span className="badge b-gray">绿色便携</span>}
                <span
                  className={`badge ${updateInfo?.hasUpdate ? "b-warn" : "b-gray"}`}
                  style={{ cursor: "pointer" }}
                  title="点击检查是否有在线新版本可升级"
                  onClick={() => void runAct("chkUpd", "检查新版本失败", async () => {
                    setDismissed((p) => ({ ...p, update: false }));
                    const u = await api.checkAppUpdate();
                    setUpdateInfo(u);
                    setUpdateMsg(u.statusMsg);
                  })}
                >
                  {busy === "chkUpd" ? "正在检查更新..." : updateInfo?.hasUpdate ? `🚀 有新版 v${updateInfo.latestVersion}` : `v${updateInfo?.currentVersion ?? "1.0.0-beta.1"} · 检查更新`}
                </span>
                {summary && <span className="badge b-safe">并行扫描 {summary.durationMs} ms</span>}
                {awakeInfo?.active && (
                  <span
                    className="badge b-safe"
                    style={{ cursor: "pointer" }}
                    title="点击跳转至挂机防休眠保活管理"
                    onClick={() => {
                      setTab("deepcare");
                      setDeepSub("health");
                      void loadDeepSub("health");
                    }}
                  >
                    ☕ 挂机防休眠保活中 · 剩余 {fmtRemain(awakeInfo.remainingSecs)}
                  </span>
                )}
              </div>
              <span className="sub">可用 <b>{disk ? fmtBytes(disk.availableBytes) : "--"}</b> / 共 {disk ? fmtBytes(disk.totalBytes) : "--"}</span>
            </div>
            <div className="bar"><div className={barCls} style={{ width: `${Math.min(disk?.usedPercent ?? 0, 100)}%` }} /></div>
            <div className="row-sb xs"><span>已用：{disk ? fmtBytes(disk.usedBytes) : "--"}</span><span>历史累计已释放：{fmtBytes(totalFreed)}</span></div>
          </div>
          {tab === "clean" && (
            <button className="btn btn-p" disabled={busy !== ""} onClick={() => void runAct("scan", "扫描失败", async () => {
              setLastReport(null);
              const [s, d] = await Promise.all([api.scanJunk(), api.getDiskOverview()]);
              setSummary(s); setDisk(d);
              setSelected(new Set(s.results.filter((r) => r.rule.defaultChecked && r.totalBytes > 0).map((r) => r.rule.id)));
              void Promise.all([refreshProfileDirs(), refreshWps()]);
            })}>
              <RefreshCw size={15} className={busy === "scan" ? "spin" : ""} />
              <span>{busy === "scan" ? "多核扫描中..." : "极速扫描办公垃圾"}</span>
            </button>
          )}
        </section>

        {updateMsg && !updateInfo?.hasUpdate && (
          <div className="banner bn-info">
            <span>{updateMsg}</span>
            <button className="btn btn-o btn-s" onClick={() => setUpdateMsg(null)}>关闭</button>
          </div>
        )}

        {updateInfo?.hasUpdate && !dismissed.update && (
          <div className="banner bn-info" style={{ alignItems: "flex-start" }}>
            <div style={{ flex: 1 }}>
              <div className="row">
                <Sparkles size={17} color="#2563eb" />
                <b>发现新版本 v{updateInfo.latestVersion}（当前版本 v{updateInfo.currentVersion}）！</b>
                {updateInfo.publishedAt && <span className="badge b-safe">发布于 {updateInfo.publishedAt}</span>}
                {updateInfo.assetSize > 0 && <span className="badge b-gray">更新包 {fmtBytes(updateInfo.assetSize)} · SHA-256 防篡改核验</span>}
              </div>
              <div className="sub" style={{ marginTop: 3 }}>
                {updateInfo.releaseTitle} — 点击右侧按钮即可自动下载校验并原地无损热替换重启（原有的白名单、定期计划与本机授权配置 100% 保留）。
              </div>
              {updateMsg && <div className="tip" style={{ marginTop: 4 }}>{updateMsg}</div>}
            </div>
            <div className="row" style={{ flexShrink: 0 }}>
              <button
                className="btn btn-p btn-s"
                disabled={busy !== ""}
                onClick={() => void runAct("doUpgrade", "在线升级失败", async () => {
                  const res = await api.performOnlineUpdate();
                  setUpdateMsg(res.message);
                })}
              >
                <Zap size={13} />
                <span>{busy === "doUpgrade" ? "正在下载校验并热升级..." : "立即在线升级"}</span>
              </button>
              <button className="btn btn-o btn-s" disabled={busy === "doUpgrade"} onClick={() => setDismissed((p) => ({ ...p, update: true }))}>
                稍后提醒
              </button>
            </div>
          </div>
        )}

        {tab === "clean" && profInfo?.anyOnC && !dismissed.prof && (
          <ActionBanner
            cls="bn-warn" icon={<ArrowRightLeft size={16} />} actionLabel="前往整体迁移"
            title={`检测到当前用户下有 ${profInfo.countOnC} 个系统资料夹（文档/桌面/下载/图片/收藏夹）默认仍在 C 盘（共占 ${fmtBytes(profInfo.totalCBytes)}）！`}
            sub={hasFitDriveForProf ? `可一键打包统一迁移至「${profInfo.drives.find((d) => d.canFit)?.targetRoot}」下对应文件夹。` : "点击查看各盘符剩余容量对比。"}
            onAction={() => setTab("advisor")} onDismiss={() => setDismissed((p) => ({ ...p, prof: true }))}
          />
        )}
        {tab === "clean" && wpsInfo?.shouldAlert && !dismissed.wps && (
          <ActionBanner
            cls="bn-warn" icon={<ArrowRightLeft size={16} />} actionLabel="前往搬迁"
            title={`发现 WPS 云同步与自动备份正在占用 C 盘 ${fmtBytes(wpsInfo.totalCBytes)} 空间！`}
            sub="WPS 默认将云文档缓存与历史备份存在 C 盘隐藏目录，支持一键无损搬迁至其他盘。"
            onAction={() => setTab("advisor")} onDismiss={() => setDismissed((p) => ({ ...p, wps: true }))}
          />
        )}
        {tab === "clean" && wastedDedupBytes > 0 && dedupReport && !dismissed.dedup && (
          <ActionBanner
            cls="bn-info" icon={<Files size={16} />} actionLabel="查看重复文件"
            title={`查重报告待审阅：发现 ${dedupReport.groups.length} 组完全相同的重复文件，预计可省 ${fmtBytes(wastedDedupBytes)}！`}
            sub="后台仅生成报告不自动删文件；优先保留正式目录与最早原文件，微信重复文件已智能预选。"
            onAction={() => setTab("dedup")} onDismiss={() => setDismissed((p) => ({ ...p, dedup: true }))}
          />
        )}
        {schedStatus?.pathDrifted && (
          <div className="banner bn-warn">
            <div className="row"><Wrench size={17} /><span><b>检测到单文件路径变动：</b>定时清理或闲时查重绑定的旧路径已失效，请一键同步。</span></div>
            <button className="btn btn-o btn-s" onClick={async () => { const st = await api.repairSchedulePath(); setSchedStatus(st); setDraftSched(st.config); }}>一键修复路径</button>
          </div>
        )}
        {err && <div className="banner bn-warn"><div className="row"><AlertTriangle size={16} /><span>{err}</span></div><button className="btn btn-o btn-s" onClick={() => setErr(null)}>关闭</button></div>}

        {tab === "clean" && (
          <>
            {summary && summary.runningAlerts.length > 0 && (
              <div className="banner bn-info">
                <div className="col">
                  <b>检测到以下办公软件正在运行（已开启进程保护锁）：</b>
                  {summary.runningAlerts.map((a) => <div key={a.processName} className="sub">• <b>{a.appLabel}</b>：{a.advice}</div>)}
                  <label className="row sub" style={{ cursor: "pointer" }}>
                    <input type="checkbox" className="chk" checked={ignoreBusy} onChange={(e) => setIgnoreBusy(e.target.checked)} />
                    <span>仍清理上述软件未被锁定的历史旧缓存</span>
                  </label>
                </div>
              </div>
            )}
            {lastReport && (
              <div className="banner bn-ok">
                <div className="row"><CheckCircle2 size={19} /><span><b>清理完成（耗时 {lastReport.durationMs} ms）！共释放 {fmtBytes(lastReport.freedBytes)}</b>（处理 {lastReport.deletedCount} 项{lastReport.skippedRunningRules.length > 0 && `；自动避让：${lastReport.skippedRunningRules.join("、")}`}）</span></div>
              </div>
            )}
            {grouped.map(([cat, items]) => {
              const meta = CATEGORIES[cat];
              const catSum = items.reduce((s, r) => s + r.totalBytes, 0);
              return (
                <section className="cat" key={cat}>
                  <div className="cat-hd row-sb">
                    <div><b>{meta.title}</b><div className="xs">{meta.sub}</div></div>
                    <b style={{ color: catSum > 0 ? "var(--pri)" : "var(--tx3)" }}>{summary ? fmtBytes(catSum) : "待扫描"}</b>
                  </div>
                  {items.map(({ rule, totalBytes, fileCount, sampleFiles, activeProcesses }) => {
                    const rk = RISKS[rule.risk], isExp = expanded.has(rule.id);
                    return (
                      <div className="rule" key={rule.id}>
                        <div className="rule-top">
                          <div className="row" style={{ alignItems: "flex-start", flex: 1, flexWrap: "nowrap" }}>
                            <input type="checkbox" className="chk" style={{ marginTop: 3 }} checked={selected.has(rule.id)} onChange={() => toggleSet(setSelected, rule.id)} />
                            <div>
                              <div className="row">
                                <b>{rule.name}</b><span className={`badge ${rk.cls}`} title={rk.hint}>{rk.label}</span>
                                {rule.volatileCache && <span className="badge b-gray">纯缓存极速直删</span>}
                                {activeProcesses.length > 0 && <span className="badge b-warn">运行保护 ({activeProcesses.join(", ")})</span>}
                              </div>
                              <div className="sub">{rule.description}</div><div className="tip">🛡️ {rule.safetyNote}</div>
                            </div>
                          </div>
                          <div style={{ textAlign: "right", flexShrink: 0 }}>
                            <div style={{ fontWeight: 700, fontSize: 15 }}>{summary ? fmtBytes(totalBytes) : "--"}</div>
                            <div className="xs">{summary ? `${fileCount} 项` : "未扫描"}</div>
                            {sampleFiles.length > 0 && (
                              <button className="btn btn-o btn-s" style={{ marginTop: 5 }} onClick={() => toggleSet(setExpanded, rule.id)}>
                                <span>{isExp ? "收起" : "预览"}</span>{isExp ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
                              </button>
                            )}
                          </div>
                        </div>
                        {isExp && sampleFiles.length > 0 && (
                          <div className="samples">
                            {sampleFiles.map((f) => (
                              <div className="sample-row" key={f.path}>
                                <span className="mono">{f.path}</span>
                                <div className="row" style={{ flexShrink: 0 }}>
                                  <b>{fmtBytes(f.sizeBytes)}</b>
                                  {rule.targetKind !== "recycle_bin" && <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(f.path)}>定位</button>}
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </section>
              );
            })}
            <div className="foot-bar row-sb">
              <label className="row" style={{ cursor: "pointer" }}>
                <input type="checkbox" className="chk" checked={useTrash} onChange={(e) => setUseTrash(e.target.checked)} />
                <span><b>备份与临时文件移入回收站</b><span className="xs">（网页/GPU纯缓存自动直删不污染回收站）</span></span>
              </label>
              <div className="row">
                <span>已选释放：<b style={{ fontSize: 16, color: "var(--ok)" }}>{fmtBytes(selectedBytes)}</b></span>
                <button className="btn btn-ok" disabled={!summary || !selected.size || !selectedBytes || busy !== ""} onClick={() => void runAct("clean", "清理出错", async () => {
                  const res = await api.cleanSelected({ ruleIds: Array.from(selected), useRecycleBin: useTrash, ignoreRunningProcesses: ignoreBusy });
                  setLastReport(res.report); setDisk(res.disk);
                  if (res.updatedSummary) setSummary(res.updatedSummary);
                  setHistory(await api.getCleanHistory());
                })}>
                  <Trash2 size={15} /><span>{busy === "clean" ? "极速清理中..." : "立即安全清理"}</span>
                </button>
              </div>
            </div>
          </>
        )}

        {tab === "schedule" && draftSched && (
          <section className="card col">
            <div className="row-sb">
              <div>
                <b style={{ fontSize: 15.5 }}>Windows 定期无感自动清理设置</b>
                <div className="sub">对接系统任务计划程序，<b>0 常驻内存 + NT 内核空闲级磁盘 I/O</b>；运行 CAD/WPS/Office 时自动避让，错过时间开机自动补执行。</div>
              </div>
              <span className={`badge ${schedStatus?.taskExistsInOs ? "b-safe" : "b-gray"}`}>{schedStatus?.taskExistsInOs ? "计划任务已激活" : "未开启"}</span>
            </div>
            {schedMsg && <div className="banner bn-ok">{schedMsg}</div>}
            <div className="item-box col">
              <label className="row" style={{ fontWeight: 700, cursor: "pointer" }}>
                <input type="checkbox" className="chk" checked={draftSched.enabled} onChange={(e) => setDraftSched({ ...draftSched, enabled: e.target.checked })} />
                <span>启用定期自动清理 C 盘办公垃圾</span>
              </label>
              <div className="grid">
                <div className="field">
                  <label>执行周期</label>
                  <select className="inp" value={draftSched.frequency} onChange={(e) => {
                    const frequency = e.target.value as ScheduleConfig["frequency"];
                    const dayOfPeriod = frequency === "weekly" && (draftSched.dayOfPeriod < 1 || draftSched.dayOfPeriod > 7) ? 5 : draftSched.dayOfPeriod;
                    setDraftSched({ ...draftSched, frequency, dayOfPeriod });
                  }}>
                    <option value="daily">每天自动清理</option><option value="weekly">每周固定一天（推荐）</option><option value="monthly">每月固定日期</option>
                  </select>
                </div>
                {draftSched.frequency === "weekly" && (
                  <div className="field">
                    <label>每周执行日</label>
                    <select className="inp" value={draftSched.dayOfPeriod} onChange={(e) => setDraftSched({ ...draftSched, dayOfPeriod: Number(e.target.value) })}>
                      {WEEKDAYS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                    </select>
                  </div>
                )}
                {draftSched.frequency === "monthly" && (
                  <div className="field">
                    <label>每月几号 (1~28)</label>
                    <input type="number" className="inp" min={1} max={28} value={draftSched.dayOfPeriod} onChange={(e) => setDraftSched({ ...draftSched, dayOfPeriod: Math.min(28, Math.max(1, Number(e.target.value) || 1)) })} />
                  </div>
                )}
                <div className="field"><label>执行时间（建议午休 12:30）</label><input type="time" className="inp" value={draftSched.timeOfDay} onChange={(e) => setDraftSched({ ...draftSched, timeOfDay: e.target.value })} /></div>
              </div>
              <div className="row" style={{ gap: 20, marginTop: 4 }}>
                <label className="row sub" style={{ cursor: "pointer" }}><input type="checkbox" className="chk" checked={draftSched.useRecycleBin} onChange={(e) => setDraftSched({ ...draftSched, useRecycleBin: e.target.checked })} /><span>非纯缓存临时文件移入回收站</span></label>
                <label className="row sub" style={{ cursor: "pointer" }}><input type="checkbox" className="chk" checked={draftSched.runOnlyWhenIdle} onChange={(e) => setDraftSched({ ...draftSched, runOnlyWhenIdle: e.target.checked })} /><span>仅当电脑空闲时触发</span></label>
              </div>
            </div>
            <div>
              <b>自动清理规则范围（仅开放「安全推荐」级别）：</b>
              <div className="grid-rules">
                {catalog.filter((r) => r.risk === "safe").map((r) => {
                  const on = draftSched.selectedRuleIds.includes(r.id);
                  return (
                    <label key={r.id} className="item-box row" style={{ background: "#fff", cursor: "pointer" }}>
                      <input type="checkbox" className="chk" checked={on} onChange={() => setDraftSched({
                        ...draftSched, selectedRuleIds: on ? draftSched.selectedRuleIds.filter((x) => x !== r.id) : [...draftSched.selectedRuleIds, r.id],
                      })} />
                      <span className="sub" style={{ color: "var(--tx)" }}>{r.name}</span>
                    </label>
                  );
                })}
              </div>
            </div>
            <div className="row-sb" style={{ marginTop: 6 }}>
              <span className="xs">绑定程序：<span className="mono">{schedStatus?.currentExePath || "-"}</span></span>
              <button className="btn btn-p" disabled={busy === "sched"} onClick={() => void runAct("sched", "保存失败", async () => {
                setSchedMsg(null);
                const st = await api.saveSchedule(draftSched);
                setSchedStatus(st); setDraftSched(st.config);
                setSchedMsg(st.config.enabled ? "已同步至 Windows 任务计划程序！" : "已关闭并移除定时任务。");
              })}>
                <CalendarClock size={15} /><span>{busy === "sched" ? "正在同步..." : "保存并同步计划任务"}</span>
              </button>
            </div>
          </section>
        )}

        {tab === "advisor" && (
          <>
            <section className="card col">
              <div className="row-sb">
                <div>
                  <div className="row">
                    <HardDrive size={17} color="#2563eb" />
                    <b style={{ fontSize: 15.5 }}>系统个人资料夹 · 一键整体迁移（文档 / 桌面 / 下载 / 图片 / 收藏夹）</b>
                    {profInfo && <span className={`badge ${profInfo.anyOnC ? "b-warn" : "b-safe"}`}>{profInfo.anyOnC ? `C盘待迁共 ${fmtBytes(profInfo.totalCBytes)}（含安全余量需 ${fmtBytes(profInfo.requiredBytes)}）` : "✓ 全部已在非 C 盘"}</span>}
                    {profInfo?.currentUser && <span className="badge b-gray">当前账号：{profInfo.currentUser}（多用户独立隔离 · 免管理员权限）</span>}
                  </div>
                  <div className="sub">统一存放到所选盘符的 <b>「{selectedProfDriveObj?.targetRoot ?? `资料备份\\${profInfo?.currentUser || "当前用户"}`}\文档、桌面、下载、图片、收藏夹」</b>，同一台电脑多用户互不冲突，微信聊天记录与 CAD 历史记录 100% 不断链。</div>
                </div>
                <button className="btn btn-o btn-s" onClick={() => void refreshProfileDirs()} disabled={busy === "prof"}>重新检测状态</button>
              </div>
              {profMsg && <div className="banner bn-ok"><CheckCircle2 size={17} /><span>{profMsg}</span></div>}
              {profInfo?.anyOnC && (
                <div className="banner bn-warn" style={{ flexDirection: "column", alignItems: "stretch", gap: 6 }}>
                  <div><b>⚠️ 迁移前安全提醒：</b>执行迁移前，请务必<b>先保存手头工作并关闭正在运行的软件（如 CAD、WPS、Office、微信/企微/QQ、浏览器）及所有打开的文件夹窗口</b>，防止因文件占用造成程序异常或资料丢失！</div>
                  {profInfo.activeApps.length > 0 && <div style={{ color: "#b91c1c", fontWeight: 700 }}>🚫 检测到以下关联软件仍在运行：{profInfo.activeApps.join("、")} —— 请先全部退出后点击右上角「重新检测状态」！</div>}
                  {profInfo.onedriveFolders.length > 0 && <div style={{ color: "#b91c1c", fontWeight: 700 }}>🚫 检测到「{profInfo.onedriveFolders.join("、")}」正被 OneDrive 接管备份 —— 请先在 OneDrive「设置 → 同步和备份 → 管理备份」关闭后再迁移！</div>}
                  {profInfo.selfInSource && <div style={{ color: "#b91c1c", fontWeight: 700 }}>🚫 当前运行的 OfficeClean 单文件程序正放在「桌面」或「下载」目录内 —— 请先移至其他盘后再迁移！</div>}
                </div>
              )}
              {profInfo && (
                <div className="grid-rules">
                  {profInfo.folders.map((f) => (
                    <div className="item-box row-sb" style={{ background: f.onCDrive ? "#fff" : "#f0fdf4" }} key={f.id}>
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <div className="row">
                          <b>{f.name}</b>
                          <span className={`badge ${f.onCDrive ? "b-warn" : "b-safe"}`}>{f.onCDrive ? `在 C 盘 · ${fmtBytes(f.sizeBytes)} (${f.fileCount} 项)` : "✓ 已在非 C 盘"}</span>
                          {f.onedriveManaged && <span className="badge b-deep">OneDrive接管中</span>}
                        </div>
                        <div className="mono" style={{ marginTop: 2 }}>当前：{f.currentPath}</div>
                        {f.onCDrive && selectedProfDriveObj && <div className="tip">目标：{selectedProfDriveObj.targetRoot}\{f.name}</div>}
                      </div>
                      <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(f.currentPath)}><FolderOpen size={13} /></button>
                    </div>
                  ))}
                </div>
              )}
              {profInfo?.anyOnC && (
                <div className="item-box row-sb" style={{ marginTop: 4 }}>
                  <div className="row" style={{ gap: 12 }}>
                    <span style={{ fontWeight: 600 }}>选择目标盘符：</span>
                    {profInfo.drives.length === 0 ? (
                      <span className="badge b-deep">未检测到除 C 盘外的本地固定 NTFS 分区，无法跨盘迁移</span>
                    ) : (
                      <select className="inp" value={profDrive} onChange={(e) => setProfDrive(e.target.value)}>
                        {profInfo.drives.map((d) => (
                          <option key={d.mountPoint} value={d.mountPoint} disabled={!d.canFit}>
                            {d.mountPoint}（可用 {fmtBytes(d.availableBytes)} / 共 {fmtBytes(d.totalBytes)} · {d.canFit ? `空间与写权限正常 → 存入 ${d.targetRoot}` : !d.writable ? `无写入权限：${d.blockReason || "拒绝访问"}` : `空间不足，需 ${fmtBytes(profInfo.requiredBytes)}`}）
                          </option>
                        ))}
                      </select>
                    )}
                    {!hasFitDriveForProf && profInfo.drives.length > 0 && (
                      <span className="badge b-deep">
                        {profInfo.drives.every((d) => !d.writable)
                          ? "其他分区限制了当前普通账号写入，请由本机管理员放开该盘写入权限！"
                          : "其他本地分区当前可用空间（或账号磁盘配额）均不足以容纳待迁资料！"}
                      </span>
                    )}
                  </div>
                  <div className="row" style={{ gap: 12 }}>
                    <label className="row sub" style={{ cursor: "pointer" }}>
                      <input type="checkbox" className="chk" checked={profConfirmedClose} onChange={(e) => setProfConfirmedClose(e.target.checked)} />
                      <span><b>我已保存工作并关闭正在使用的软件与文件夹窗口</b></span>
                    </label>
                    <button
                      className="btn btn-p"
                      disabled={busy !== "" || !profDrive || !hasFitDriveForProf || !profConfirmedClose || profInfo.activeApps.length > 0 || profInfo.onedriveFolders.length > 0 || profInfo.selfInSource}
                      onClick={() => void runAct("prof", "个人资料夹迁移中止", async () => {
                        setProfMsg(null);
                        try {
                          const res = await api.relocateUserFolders(profDrive);
                          setProfInfo(res.overview); setProfConfirmedClose(false);
                          setProfMsg(`整体迁移完成（耗时 ${(res.durationMs / 1000).toFixed(1)}s）！已将「${res.migratedFolders.join("、")}」共 ${res.movedFiles} 个文件统一迁入 ${res.targetBackupRoot}，释放 C 盘 ${fmtBytes(res.freedCBytes)}！`);
                        } finally {
                          await Promise.all([refreshProfileDirs(), syncDiskAndHist()]);
                        }
                      })}
                    >
                      <ArrowRightLeft size={15} className={busy === "prof" ? "spin" : ""} />
                      <span>{busy === "prof" ? "正在8核整体迁移校验中..." : `一键整体迁入 ${selectedProfDriveObj?.targetRoot || "资料备份"}`}</span>
                    </button>
                  </div>
                </div>
              )}
            </section>

            <section className="card col">
              <div className="row-sb">
                <div>
                  <div className="row">
                    <ArrowRightLeft size={17} color="#2563eb" />
                    <b style={{ fontSize: 15.5 }}>WPS 云文档同步与本地备份 · 专项无损搬迁</b>
                    {wpsInfo && <span className={`badge ${wpsInfo.totalCBytes > 0 ? "b-warn" : "b-safe"}`}>C盘当前占用 {fmtBytes(wpsInfo.totalCBytes)}</span>}
                  </div>
                  <div className="sub">8核并行拷贝 + 100% 字节校验 + 断电自愈保护 + 免提权 NTFS 目录联接。</div>
                </div>
                <div className="row">
                  {wpsInfo && wpsInfo.targetDrives.length > 0 && (
                    <select className="inp" value={targetDrive} onChange={(e) => setTargetDrive(e.target.value)}>
                      {wpsInfo.targetDrives.map((d) => <option key={d.mountPoint} value={d.mountPoint}>迁往 {d.mountPoint}（可用 {fmtBytes(d.availableBytes)}）</option>)}
                    </select>
                  )}
                  <button className="btn btn-o btn-s" onClick={() => void refreshWps()} disabled={migratingId !== null}>重新检测</button>
                </div>
              </div>
              {wpsMsg && <div className="banner bn-ok"><CheckCircle2 size={17} /><span>{wpsMsg}</span></div>}
              {wpsInfo && wpsInfo.editorRunning.length > 0 && <div className="banner bn-warn"><span>⚠️ <b>检测到 WPS 窗口或升级程序正在运行（{wpsInfo.editorRunning.join(", ")}）</b>：请先保存并关闭文档窗口再执行搬迁。</span></div>}
              {!wpsInfo || !wpsInfo.folders.length ? <div className="xs">未在本机 C 盘检测到 WPS 同步或本地备份目录。</div> : wpsInfo.folders.map((f) => {
                const isMoving = migratingId === f.id;
                return (
                  <div className="item-box row-sb" style={{ background: f.alreadyMigrated && !f.targetBroken ? "#f0fdf4" : "#fff" }} key={f.id}>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div className="row">
                        <b>{f.title}</b>
                        <span className={`badge ${f.kind === "cloud_sync" ? "b-deep" : "b-warn"}`}>{f.kind === "cloud_sync" ? "云同步目录" : "自动备份库"}</span>
                        {f.alreadyMigrated ? (
                          f.targetBroken ? <span className="badge b-deep">⚠️ 映射目标盘已丢失 ({f.migratedTarget})</span> : <span className="badge b-safe">✓ 已无损映射至 {f.migratedTarget}</span>
                        ) : (
                          <>
                            <span className="badge b-gray">{fmtBytes(f.cDriveBytes)}（{f.fileCount} 个文件）</span>
                            {f.hasCloudStubs && <span className="badge b-warn">含云端脱机占位文件（请按指引在WPS内迁移）</span>}
                          </>
                        )}
                      </div>
                      <div className="mono">{f.path}</div><div className="tip">💡 {f.manualGuide}</div>
                    </div>
                    <div className="row" style={{ flexShrink: 0 }}>
                      <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(f.migratedTarget && !f.targetBroken ? f.migratedTarget : f.path)}><FolderOpen size={13} /><span>打开目录</span></button>
                      {f.alreadyMigrated && f.targetBroken && (
                        <button className="btn btn-p btn-s" onClick={async () => { try { setWpsInfo(await api.repairWpsJunction(f.id)); setWpsMsg("已修复失效的悬空目录映射。"); } catch (e) { setErr(String(e)); } }}>修复失效映射</button>
                      )}
                      {!f.alreadyMigrated && !f.hasCloudStubs && wpsInfo.targetDrives.length > 0 && (
                        <button className="btn btn-p btn-s" disabled={migratingId !== null || wpsInfo.editorRunning.length > 0 || f.cDriveBytes === 0} onClick={async () => {
                          setErr(null); setWpsMsg(null); setMigratingId(f.id);
                          try {
                            const res = await api.relocateWpsDir(f.id, targetDrive);
                            setWpsInfo(res.overview);
                            setWpsMsg(`无损搬迁完成（耗时 ${(res.durationMs / 1000).toFixed(1)}s）！已迁移 ${res.movedFiles} 个文件至 ${res.newTargetPath}，腾出 C 盘 ${fmtBytes(res.freedCBytes)}！`);
                            await syncDiskAndHist();
                          } catch (e) { setErr(`WPS 搬迁中止：${String(e)}`); } finally { setMigratingId(null); }
                        }}>
                          <ArrowRightLeft size={13} className={isMoving ? "spin" : ""} />
                          <span>{isMoving ? "8核校验搬迁中..." : `一键搬迁至 ${targetDrive || "其他盘"}`}</span>
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </section>

            <section className="card col">
              <div className="row-sb">
                <div><b style={{ fontSize: 15.5 }}>其他办公与系统空间瘦身提示</b><div className="sub">CAD 自动保存路径与台式机系统休眠镜像占用检查。</div></div>
                <button className="btn btn-o btn-s" onClick={() => api.getStorageAdvisors().then(setAdvisors)}>刷新</button>
              </div>
              {advisors.map((a) => (
                <div className="item-box row-sb" key={a.path}>
                  <div style={{ flex: 1 }}>
                    <div className="row"><b>{a.appName}</b><span className="badge b-gray">{a.exists ? fmtBytes(a.sizeBytes) : "未检测到"}</span></div>
                    <div className="mono">{a.path}</div><div className="tip">💡 {a.advice}</div>
                  </div>
                  {a.exists && <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(a.path)}><FolderOpen size={13} /><span>打开</span></button>}
                </div>
              ))}
            </section>

            <section className="card col">
              <div className="row-sb">
                <div><b style={{ fontSize: 15.5 }}>C 盘个人目录大文件 Top 40 定位（只读不删）</b><div className="sub">自动剪枝海量小缓存目录与云盘脱机占位符，精准定位真实占盘大文件。</div></div>
                <div className="row">
                  <select className="inp" value={minMb} onChange={(e) => setMinMb(Number(e.target.value))}>{[50, 100, 300, 500].map((m) => <option key={m} value={m}>大于 {m} MB</option>)}</select>
                  <button className="btn btn-p" disabled={busy === "large"} onClick={() => void runAct("large", "大文件扫描出错", async () => { setLargeFiles(await api.scanLargeFiles(minMb, 40)); })}>
                    <Search size={14} /><span>{busy === "large" ? "扫描中..." : "扫描大文件"}</span>
                  </button>
                </div>
              </div>
              {largeFiles.map((f) => (
                <div className="item-box row-sb" style={{ background: "#fff" }} key={f.path}>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div className="row"><b>{f.name}</b><span className="badge b-gray">{f.tag}</span><span className="xs">{fmtDate(f.modifiedTs)}</span></div>
                    <div className="mono">{f.path}</div><div className="sub">{f.advice}</div>
                  </div>
                  <div className="row" style={{ flexShrink: 0 }}><b>{fmtBytes(f.sizeBytes)}</b><button className="btn btn-o btn-s" onClick={() => api.openInExplorer(f.path)}><FolderOpen size={13} /><span>定位</span></button></div>
                </div>
              ))}
            </section>
          </>
        )}

        {tab === "dedup" && (
          <>
            <section className="card col">
              <div className="row-sb">
                <div>
                  <div className="row">
                    <Files size={17} color="#2563eb" />
                    <b style={{ fontSize: 15.5 }}>自定义闲时重复文件查重（三级漏斗 + 双时间戳认原件 + 微信重复件自动预选）</b>
                    <span className={`badge ${dedupInfo?.taskExistsInOs ? "b-safe" : "b-gray"}`}>{dedupInfo?.taskExistsInOs ? "闲时探针已激活" : "仅手动查重"}</span>
                  </div>
                  <div className="sub">按「字节大小 → 首尾 4KB 预哈希 + 硬链接排重 → 增量缓存 + 全量 BLAKE3」筛查；<b>自动豁免全局白名单目录</b>，动一下鼠标 &lt;10ms 无感暂停续存。</div>
                </div>
              </div>
              {dedupMsg && <div className="banner bn-ok"><CheckCircle2 size={17} /><span>{dedupMsg}</span></div>}
              {draftDedup && (
                <div className="item-box col">
                  <div className="row-sb">
                    <label className="row" style={{ fontWeight: 700, cursor: "pointer" }}>
                      <input type="checkbox" className="chk" checked={draftDedup.enabled} onChange={(e) => setDraftDedup({ ...draftDedup, enabled: e.target.checked })} />
                      <span>启用闲时后台无感自动查重（0 常驻内存，仅生成报告绝不自动删文件）</span>
                    </label>
                    <label className="row sub" style={{ cursor: "pointer" }}>
                      <input type="checkbox" className="chk" checked={Boolean(draftDedup.skipCadDrawings)} onChange={(e) => setDraftDedup({ ...draftDedup, skipCadDrawings: e.target.checked })} />
                      <span>直接跳过 CAD/BIM 图纸 (.dwg/.dxf/.rvt)</span>
                    </label>
                  </div>
                  <div className="grid">
                    <div className="field">
                      <label>允许查重时间窗口</label>
                      <select className="inp" value={draftDedup.windowAllDay ? "all" : "custom"} onChange={(e) => setDraftDedup({ ...draftDedup, windowAllDay: e.target.value === "all" })}>
                        <option value="custom">自定义闲时时间段（支持跨午夜）</option>
                        <option value="all">全天任意时段（仅看键鼠空闲分钟数）</option>
                      </select>
                    </div>
                    {!draftDedup.windowAllDay && (
                      <div className="field">
                        <label>允许起止时间（如午休 12:00~13:30 或夜间 22:00~07:00）</label>
                        <div className="row" style={{ flexWrap: "nowrap" }}>
                          <input type="time" className="inp" style={{ flex: 1 }} value={draftDedup.windowStart} onChange={(e) => setDraftDedup({ ...draftDedup, windowStart: e.target.value })} />
                          <span>~</span>
                          <input type="time" className="inp" style={{ flex: 1 }} value={draftDedup.windowEnd} onChange={(e) => setDraftDedup({ ...draftDedup, windowEnd: e.target.value })} />
                        </div>
                      </div>
                    )}
                    <div className="field">
                      <label>键鼠无操作满 N 分钟才算闲时 (CPU &lt; 25%)</label>
                      <input type="number" className="inp" min={3} max={240} value={draftDedup.idleMinutes} onChange={(e) => setDraftDedup({ ...draftDedup, idleMinutes: Math.min(240, Math.max(3, Number(e.target.value) || 20)) })} />
                    </div>
                    <div className="field">
                      <label>最小查重文件体积（过滤零碎小文件）</label>
                      <select className="inp" value={draftDedup.minSizeKb} onChange={(e) => setDraftDedup({ ...draftDedup, minSizeKb: Number(e.target.value) })}>
                        <option value={100}>大于 100 KB</option><option value={1024}>大于 1 MB（推荐）</option>
                        <option value={5120}>大于 5 MB</option><option value={20480}>大于 20 MB</option>
                        <option value={102400}>大于 100 MB（仅查大视频/大压缩包）</option>
                      </select>
                    </div>
                  </div>
                  <div className="col" style={{ marginTop: 6 }}>
                    <label style={{ fontSize: 12.5, fontWeight: 600, color: "var(--tx2)" }}>指定查重文件夹（自动剪枝父子嵌套目录与目录软链接）：</label>
                    {dedupInfo && dedupInfo.presets.length > 0 && (
                      <div className="row">
                        <span className="xs">快捷添加重灾区：</span>
                        {dedupInfo.presets.map((p) => (
                          <button key={p.path} className="btn btn-o btn-s" onClick={() => addDedupDirs([p.path])}><Plus size={12} /><span>{p.label}</span></button>
                        ))}
                      </div>
                    )}
                    <div className="row">
                      <button className="btn btn-p btn-s" style={{ padding: "7px 12px" }} onClick={async () => {
                        try { addDedupDirs(await api.pickFoldersDialog()); } catch (e) { setErr(`打开文件夹选择器失败：${String(e)}`); }
                      }}><FolderOpen size={14} /><span>浏览选择文件夹…</span></button>
                      <input
                        className="inp"
                        style={{ flex: 1 }}
                        placeholder="或直接粘贴路径，如 D:\资料备份 或 \\192.168.76.252\共享目录\项目文件夹"
                        value={dedupDirInput}
                        onChange={(e) => setDedupDirInput(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" && dedupDirInput.trim()) {
                            addDedupDirs([dedupDirInput]);
                            setDedupDirInput("");
                          }
                        }}
                      />
                      <button className="btn btn-o" onClick={() => { addDedupDirs([dedupDirInput]); setDedupDirInput(""); }}>手动添加</button>
                    </div>
                    {!draftDedup.scanDirs.length ? <div className="xs">尚未添加查重目录，请点击「浏览选择文件夹…」、上方快捷预设按钮，或粘贴局域网 NAS 共享文件夹路径（自动调用系统 Windows 凭据验证权限）。</div> : draftDedup.scanDirs.map((dir) => {
                      const chk = dedupDirChecks[dir.trim().toLowerCase()];
                      return (
                        <div className="item-box row-sb" style={{ background: chk && !chk.reachable ? "#fffbeb" : "#fff", padding: "7px 11px" }} key={dir}>
                          <div style={{ flex: 1, minWidth: 0 }}>
                            <div className="row">
                              <span className="mono">{dir}</span>
                              {chk && (
                                <span className={`badge ${chk.reachable ? "b-safe" : "b-warn"}`}>
                                  {chk.statusLabel}
                                </span>
                              )}
                            </div>
                            {chk && !chk.reachable && (
                              <div className="xs" style={{ color: "#b45309", marginTop: 2 }}>{chk.detail}</div>
                            )}
                          </div>
                          <div className="row" style={{ flexShrink: 0 }}>
                            <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(dir)}><FolderOpen size={12} /></button>
                            <button className="btn btn-o btn-s" onClick={() => setDraftDedup({ ...draftDedup, scanDirs: draftDedup.scanDirs.filter((x) => x !== dir) })}>移除</button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                  {err && tab === "dedup" && (
                    <div className="banner bn-warn">
                      <div className="row"><AlertTriangle size={16} /><span>{err}</span></div>
                      <button className="btn btn-o btn-s" onClick={() => setErr(null)}>关闭</button>
                    </div>
                  )}
                  {busy === "dedup" && (
                    <div className="banner bn-info" style={{ alignItems: "center" }}>
                      <div style={{ flex: 1, minWidth: 0 }}>
                        <div className="row">
                          <RefreshCw size={15} className="spin" />
                          <b>{dedupProgress?.stageLabel || "正在连接目录并启动三级漏斗查重引擎…"}</b>
                          {dedupProgress && (
                            <span className="badge b-safe">
                              已扫达标文件 {dedupProgress.scannedFiles} 个
                              {dedupProgress.matchedCandidates > 0 ? ` · 进度 ${dedupProgress.processedCandidates}/${dedupProgress.matchedCandidates}` : ""}
                              {dedupProgress.skippedDeniedDirs > 0 ? ` · 自动跳过无权限子目录 ${dedupProgress.skippedDeniedDirs} 个` : ""}
                              {` · ${(dedupProgress.elapsedMs / 1000).toFixed(1)}s`}
                            </span>
                          )}
                        </div>
                        {dedupProgress?.currentPath && (
                          <div className="mono" style={{ marginTop: 3, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
                            当前位置：{dedupProgress.currentPath}
                          </div>
                        )}
                      </div>
                      <button className="btn btn-o btn-s" onClick={() => { void api.cancelDedupScan(); }}>
                        停止本次扫描
                      </button>
                    </div>
                  )}
                  <div className="row-sb" style={{ marginTop: 6 }}>
                    <span className="xs">原件留存策略：正式项目/NAS目录 &gt; 桌面 &gt; 微信/企微 &gt; 下载临时区；同级按最早时间留存原件，NAS 查重自动联动系统 Windows 凭据并豁免无权限子目录与 #snapshot 快照。</span>
                    <div className="row">
                      <button className="btn btn-o" disabled={busy !== ""} onClick={() => void runAct("dedupSave", "保存查重设置失败", async () => {
                        setDedupMsg(null);
                        const st = await api.saveDedupSettings(draftDedup);
                        setDedupInfo(st); setDraftDedup(st.config); setSchedStatus(await api.getScheduleInfo());
                        setDedupMsg(st.config.enabled && st.config.scanDirs.length > 0 ? "已保存并激活 Windows 闲时无感查重探针！" : "已保存查重配置（后台自动查重已关闭）。");
                      })}><CalendarClock size={15} /><span>{busy === "dedupSave" ? "保存中..." : "保存闲时规则"}</span></button>
                      <button className="btn btn-p" disabled={busy !== "" || !draftDedup.scanDirs.length} onClick={() => void runAct("dedup", "查重扫描中止", async () => {
                        setDedupMsg(null); setDedupTypes(new Set()); setDedupLimit(80);
                        const rep = await api.runDedupNow(draftDedup);
                        setDedupReport(rep); setDedupSelected(buildSmartDedupSet(rep, cfg?.excludedPaths));
                        const st = await api.getDedupState(); if (st) { setDedupInfo(st); setDraftDedup(st.config); }
                        const deniedNote = (rep.skippedDeniedDirs ?? 0) > 0 ? `（已按当前账号权限自动跳过 ${rep.skippedDeniedDirs} 个无权访问的子目录）` : "";
                        setDedupMsg(`扫描完成（耗时 ${rep.durationMs} ms，共扫描 ${rep.scannedFiles} 个达标文件，增量缓存命中 ${rep.cacheHits} 项）${deniedNote}：共发现 ${rep.groups.length} 组重复文件，可省 ${fmtBytes(rep.totalWastedBytes)}。`);
                      })}><Search size={15} className={busy === "dedup" ? "spin" : ""} /><span>{busy === "dedup" ? "正在扫描查重..." : "立即扫描查重"}</span></button>
                    </div>
                  </div>
                </div>
              )}
            </section>

            <section className="card col">
              <div className="row-sb">
                <div>
                  <div className="row">
                    <b style={{ fontSize: 15.5 }}>重复文件审阅与安全清理清单</b>
                    {dedupReport && (
                      <>
                        <span className="badge b-gray">{dedupReport.triggerMode === "idle_auto" ? "闲时后台自动生成" : "手动扫描生成"} · {dedupReport.scannedAt}</span>
                        <span className="badge b-safe">耗时 {dedupReport.durationMs} ms · 已扫 {dedupReport.scannedFiles} 项 · 缓存命中 {dedupReport.cacheHits} 项</span>
                        {(dedupReport.skippedDeniedDirs ?? 0) > 0 && (
                          <span className="badge b-info">已跳过无权限子目录 {dedupReport.skippedDeniedDirs} 个</span>
                        )}
                      </>
                    )}
                  </div>
                  <div className="sub">组内按<b>时间先后从早到晚</b>展示（精确到秒）；自动锁死保留<b>正式目录或最早第 1 份原文件</b>，微信/下载重复件默认勾选，跨目录同名 CAD 图纸默认黄牌保护防外部参照断链。</div>
                </div>
                {dedupReport && dedupReport.groups.length > 0 && (
                  <div className="row">
                    {dedupTypes.size === 0 ? (
                      <button className="btn btn-o btn-s" onClick={() => setDedupSelected(buildSmartDedupSet(dedupReport, cfg?.excludedPaths))}>智能勾选全部副本（含微信重复件）</button>
                    ) : (
                      <>
                        <button className="btn btn-p btn-s" onClick={() => {
                          const n = new Set<string>();
                          for (const g of filteredDedupGroups) {
                            const picks = g.files.filter((f) => f.suggestedRemove && !f.isKeeper && !isUnderExclusions(f.path, cfg?.excludedPaths));
                            (picks.length >= g.files.length ? picks.slice(1) : picks).forEach((f) => n.add(f.path));
                          }
                          setDedupSelected(n);
                        }}>仅勾选所选类型副本</button>
                        <button className="btn btn-o btn-s" onClick={() => {
                          const n = new Set(dedupSelected);
                          for (const g of filteredDedupGroups) {
                            for (const f of g.files) n.delete(f.path);
                            const picks = g.files.filter((f) => f.suggestedRemove && !f.isKeeper && !isUnderExclusions(f.path, cfg?.excludedPaths));
                            (picks.length >= g.files.length ? picks.slice(1) : picks).forEach((f) => n.add(f.path));
                          }
                          setDedupSelected(n);
                        }}>追加勾选所选类型</button>
                        <button className="btn btn-o btn-s" onClick={() => {
                          const n = new Set(dedupSelected);
                          for (const g of filteredDedupGroups) for (const f of g.files) n.delete(f.path);
                          setDedupSelected(n);
                        }}>取消所选类型</button>
                      </>
                    )}
                    <button className="btn btn-o btn-s" onClick={() => setDedupSelected(new Set())}>清空勾选</button>
                  </div>
                )}
              </div>

              {dedupReport && dedupReport.groups.length > 0 && (
                <div className="item-box col" style={{ gap: 8 }}>
                  <div className="row-sb">
                    <div className="row">
                      <b style={{ fontSize: 13 }}>按文件类型勾选筛选（可勾选一类或多类只看指定文件，如 Office / 图片 / 视频）：</b>
                      <span className="badge b-gray">
                        当前展示 {filteredDedupGroups.length} / {dedupReport.groups.length} 组
                      </span>
                    </div>
                    {dedupTypes.size > 0 && (
                      <button className="btn btn-o btn-s" onClick={() => { setDedupTypes(new Set()); setDedupLimit(80); }}>
                        显示全部类型 ({dedupReport.groups.length})
                      </button>
                    )}
                  </div>
                  <div className="type-grid">
                    {DEDUP_FILE_TYPES.map((spec) => {
                      const st = dedupTypeStats[spec.key] ?? { groups: 0, bytes: 0 };
                      const on = dedupTypes.has(spec.key);
                      return (
                        <label
                          key={spec.key}
                          className={`type-chip ${on ? "on" : ""} ${st.groups === 0 ? "zero" : ""}`}
                          title={spec.extsHint}
                        >
                          <input
                            type="checkbox"
                            className="chk"
                            style={{ marginTop: 2 }}
                            checked={on}
                            onChange={() => toggleDedupType(spec.key)}
                          />
                          <div style={{ minWidth: 0, flex: 1 }}>
                            <div className="row-sb" style={{ gap: 6 }}>
                              <b style={{ fontSize: 13 }}>{spec.label}</b>
                              <span className={`badge ${st.groups > 0 ? (on ? "b-safe" : "b-warn") : "b-gray"}`}>
                                {st.groups > 0 ? `${st.groups}组 · ${fmtBytes(st.bytes)}` : "0组"}
                              </span>
                            </div>
                            <div className="xs" style={{ marginTop: 2, lineHeight: 1.35 }}>
                              {spec.exts.length > 0 ? `.${spec.exts.slice(0, 7).join(" / .")}${spec.exts.length > 7 ? " 等" : ""}` : "其他扩展名文件"}
                            </div>
                          </div>
                        </label>
                      );
                    })}
                  </div>
                  {dedupTypes.size > 0 && (
                    <div className="xs" style={{ color: "#1d4ed8" }}>
                      📌 已勾选类型涵盖格式：
                      {DEDUP_FILE_TYPES.filter((s) => dedupTypes.has(s.key)).map((s) => `【${s.label}】${s.extsHint}`).join("；")}
                    </div>
                  )}
                </div>
              )}

              {dedupReport?.warnings && dedupReport.warnings.length > 0 && (
                <div className="banner bn-warn" style={{ flexDirection: "column", alignItems: "flex-start", gap: 4 }}>
                  <b>⚠️ 部分配置的目录未能读取（其余有效目录已完成查重）：</b>
                  {dedupReport.warnings.map((w, idx) => <div key={idx} className="xs">• {w}</div>)}
                </div>
              )}
              {dedupReport?.interruptedByUser && <div className="banner bn-info"><span>💡 上次闲时扫描期间检测到您操作键鼠，已在 10ms 内自动无感暂停并保存增量哈希断点，下次空闲将继续完成。</span></div>}
              {!dedupReport ? <div className="xs">暂无查重报告。配置好上方查重目录后，可等待电脑空闲自动生成，或点击「立即扫描查重」。</div>
                : !dedupReport.groups.length ? <div className="banner bn-ok"><CheckCircle2 size={17} /><span>所选文件夹非常干净，未发现任何完全相同的重复文件（已扫描 {dedupReport.scannedFiles} 个达标文件）。</span></div>
                : filteredDedupGroups.length === 0 ? (
                  <div className="banner bn-info">
                    <span>当前勾选的文件类型下暂无重复文件组，可勾选其他文件类型或点击右上角「显示全部类型」。</span>
                  </div>
                ) : (
                <>
                  {filteredDedupGroups.slice(0, dedupLimit).map((g, gi) => {
                    const uncheckedCnt = g.files.filter((x) => !dedupSelected.has(x.path)).length;
                    const gType = resolveDedupGroupType(g);
                    const gTypeLabel = DEDUP_FILE_TYPES.find((t) => t.key === gType)?.label ?? "其他格式";
                    return (
                      <div className="cat" key={`${g.hash}-${gi}`}>
                        <div className="cat-hd row-sb" style={{ padding: "9px 14px" }}>
                          <div className="row">
                            <b>第 {gi + 1} 组 · 单文件 {fmtBytes(g.sizeBytes)} × {g.files.length} 份</b>
                            <span className="badge b-gray">{gTypeLabel}</span>
                            <span className="mono">BLAKE3: {g.hash.slice(0, 12)}…</span>
                          </div>
                          <span className="badge b-warn">本组可省 {fmtBytes(g.reclaimableBytes)}</span>
                        </div>
                        {g.files.map((f) => {
                          const checked = dedupSelected.has(f.path);
                          const whitelisted = isUnderExclusions(f.path, cfg?.excludedPaths);
                          const lockSurvivor = whitelisted || (!checked && uncheckedCnt <= 1);
                          const isCautionRole = f.roleTag.includes("防参照断链") || f.roleTag.includes("CAD配置");
                          const showCreatedDiff = f.createdTs > 0 && Math.abs(f.createdTs - f.modifiedTs) >= 2000;
                          const isNasFile = f.path.startsWith("\\\\") || Boolean(dedupReport?.hasNetworkFiles && !/^[a-ce-f]:\\/i.test(f.path));
                          return (
                            <div className="rule row-sb" style={{ padding: "9px 14px", background: lockSurvivor ? "#f0fdf4" : undefined }} key={f.path}>
                              <label className="row" style={{ flex: 1, minWidth: 0, cursor: lockSurvivor ? "not-allowed" : "pointer", flexWrap: "nowrap" }} title={whitelisted ? "该文件位于保护目录白名单内，已强制豁免清理" : lockSurvivor ? "每组强制保留至少 1 份原件；如需改删此文件，请先取消同组其他勾选" : ""}>
                                <input type="checkbox" className="chk" checked={checked} disabled={lockSurvivor} onChange={() => toggleSet(setDedupSelected, f.path)} />
                                <div style={{ minWidth: 0 }}>
                                  <div className="row">
                                    <b>{f.name}</b>
                                    <span className={`badge ${checked ? "b-warn" : "b-safe"}`}>{whitelisted ? "白名单保护中" : checked ? (f.path.startsWith("\\\\") || isNasFile ? "待从 NAS 删除" : "待移入回收站") : lockSurvivor ? "保留原件（保底锁）" : "保留"}</span>
                                    {f.isEarliest && <span className="badge b-safe">最早时间</span>}
                                    {f.roleTag && <span className={`badge ${isCautionRole ? "b-warn" : "b-gray"}`}>{f.roleTag}</span>}
                                    <span className="xs">修改: {fmtDateTime(f.modifiedTs)}{showCreatedDiff ? ` · 创建: ${fmtDateTime(f.createdTs)}` : ""}</span>
                                  </div>
                                  <div className="mono">{f.path}</div>
                                </div>
                              </label>
                              <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(f.path)}><FolderOpen size={13} /><span>定位</span></button>
                            </div>
                          );
                        })}
                      </div>
                    );
                  })}

                  {filteredDedupGroups.length > dedupLimit && (
                    <button className="btn btn-o" style={{ alignSelf: "center" }} onClick={() => setDedupLimit((n) => n + 100)}>
                      加载更多重复组（当前显示 {dedupLimit} / 共 {filteredDedupGroups.length} 组）
                    </button>
                  )}

                  {dedupSelStats.bytes >= 4 * 1024 * 1024 * 1024 && (
                    <div className="banner bn-warn">
                      <span>⚠️ 已选副本总体积超过 4 GB：若超过单个磁盘分区的 Windows 回收站最大配额上限，超出配额的大文件将被系统自动拒绝并安全跳过（不会直接永久硬删）。</span>
                    </div>
                  )}

                  <div className="foot-bar row-sb">
                    <span className="sub">
                      {dedupReport.hasNetworkFiles
                        ? "🛡️ 双重防呆保护：每组必留 ≥1 份原件 · 本机文件移入回收站，NAS 文件按当前凭据账号直接删除（若 NAS 已开 #recycle 则进 NAS 回收站；只读无权限文件自动安全保留）"
                        : "🛡️ 双重防呆保护：每组必留 ≥1 份未改动原件 + 批量移入 Windows 回收站可随时还原"}
                    </span>
                    <div className="row">
                      <span>
                        {dedupTypes.size > 0 && dedupSelStats.count !== filteredSelStats.count
                          ? <>当前类型已选 {filteredSelStats.count} 项（全部共选 {dedupSelStats.count} 项），预计释放：</>
                          : <>已选 {dedupSelStats.count} 项副本，预计释放：</>}
                        <b style={{ fontSize: 16, color: "var(--ok)" }}>{fmtBytes(dedupSelStats.bytes)}</b>
                      </span>
                      <button className="btn btn-ok" disabled={!dedupSelStats.count || busy !== ""} onClick={() => void runAct("dedupDel", "清理重复文件出错", async () => {
                        setDedupMsg(null);
                        const res = await api.deleteDedupFiles(Array.from(dedupSelected));
                        setDedupReport(res.report); setDedupSelected(buildSmartDedupSet(res.report, cfg?.excludedPaths));
                        setDedupInfo((p) => (p ? { ...p, lastReport: res.report } : p));
                        const nasCnt = res.nasDeletedCount ?? 0;
                        const permCnt = res.permissionDeniedCount ?? 0;
                        const otherSkip = Math.max(0, res.skippedModifiedOrProtected - permCnt);
                        const delBreakdown = nasCnt > 0
                          ? (res.deletedCount > nasCnt ? `已清理 ${res.deletedCount} 个副本（本机回收站 ${res.deletedCount - nasCnt} 个 + NAS 直接删除 ${nasCnt} 个）` : `已从局域网 NAS 直接删除 ${nasCnt} 个重复副本`)
                          : `已安全移入系统回收站 ${res.deletedCount} 个副本`;
                        const permNote = permCnt > 0 ? `；检测到 ${permCnt} 个文件当前 NAS 账号仅只读/无删除权限，已自动安全保留并跳过` : "";
                        const otherNote = otherSkip > 0 ? `（另保护跳过 ${otherSkip} 个被占用、近期变动或保底原件）` : "";
                        setDedupMsg(`${delBreakdown}，共释放空间 ${fmtBytes(res.freedBytes)}${permNote}${otherNote}！`);
                        await syncDiskAndHist();
                      })}><Trash2 size={15} /><span>{busy === "dedupDel" ? "正在执行安全清理..." : dedupReport.hasNetworkFiles ? "清理所选副本（NAS按权限直删）" : "将所选副本移入回收站"}</span></button>
                    </div>
                  </div>
                </>
              )}
            </section>
          </>
        )}

        {tab === "boost" && (
          <>
            <section className="card col">
              <div className="row-sb">
                <div style={{ flex: 1, minWidth: 260 }}>
                  <div className="row">
                    <Zap size={18} color="#2563eb" />
                    <b style={{ fontSize: 15.5 }}>开机自启与 Win10 / Win11 性能无损加速（0 常驻 · 任务管理器同步 · 随时一键还原）</b>
                    <span className="badge b-safe">免管理员提权</span>
                  </div>
                  <div className="sub" style={{ marginTop: 3 }}>
                    借鉴 GitHub 主流开源优化方案并针对设计院深度定制：<b>自动白名单保护 CAD / BIM 加密狗授权、企业微信、安全准入及绘图仪驱动</b>；采用系统原生无损开关（绝不暴力删除注册表项或精简系统组件），并在首次优化前自动保存本地快照，随时可一键恢复原状。
                  </div>
                </div>
                <div className="row">
                  <button className="btn btn-o btn-s" disabled={busy !== ""} onClick={() => void runAct("optSync", "读取启动项状态失败", refreshOptimizer)}>
                    <RefreshCw size={13} className={busy === "optSync" ? "spin" : ""} /><span>刷新状态</span>
                  </button>
                  {optInfo?.hasBackup && (
                    <button
                      className="btn btn-o"
                      disabled={busy !== ""}
                      title={optInfo.backupUpdatedAt ? `最近快照记录：${optInfo.backupUpdatedAt}` : "恢复到本软件优化前的原始系统状态"}
                      onClick={() => void runAct("optRestore", "恢复初始状态失败", async () => {
                        setOptMsg(null);
                        setOptInfo(await api.restoreOptimizerBackup());
                        setOptMsg("已按本地备份快照完整恢复至优化前的系统原始状态！");
                      })}
                    >
                      <RotateCcw size={14} className={busy === "optRestore" ? "spin" : ""} />
                      <span>{busy === "optRestore" ? "正在还原..." : "一键恢复优化前原状"}</span>
                    </button>
                  )}
                  <button
                    className="btn btn-p"
                    disabled={busy !== "" || !optInfo || (optInfo.recommendDisableCount === 0 && optInfo.pendingTweaksCount === 0)}
                    onClick={() => void runAct("optAll", "一键提速执行出错", async () => {
                      setOptMsg(null);
                      const res = await api.applyRecommendedOptimizations();
                      setOptInfo(res.overview);
                      setHistory(await api.getCleanHistory());
                      setOptMsg(`一键安全提速完成！已无损禁用 ${res.disabledStartups} 个拖慢开机的冗余自启项，并启用 ${res.appliedTweaks} 项 Win10/11 后台减负优化（设计院核心软件均已白名单保护，原始状态已自动备份）。`);
                    })}
                  >
                    <Zap size={15} className={busy === "optAll" ? "spin" : ""} />
                    <span>
                      {busy === "optAll"
                        ? "正在应用无损优化..."
                        : optInfo && optInfo.recommendDisableCount + optInfo.pendingTweaksCount > 0
                          ? `一键安全提速（可优化 ${optInfo.recommendDisableCount + optInfo.pendingTweaksCount} 项）`
                          : "✓ 推荐加速项已全部就绪"}
                    </span>
                  </button>
                </div>
              </div>
              {optMsg && <div className="banner bn-ok"><CheckCircle2 size={17} /><span>{optMsg}</span></div>}
              {optInfo?.hasBackup && (
                <div className="xs">
                  🛡️ 已建立本地回滚快照{optInfo.backupUpdatedAt ? `（最近更新：${optInfo.backupUpdatedAt}）` : ""}：所有改动均可通过右上角「一键恢复优化前原状」或下方单项开关随时无损撤回。
                </div>
              )}
            </section>

            <section className="card col">
              <div className="row-sb">
                <div>
                  <div className="row">
                    <b style={{ fontSize: 15.5 }}>开机自启应用管理（与 Windows 任务管理器「启动应用」实时双向同步）</b>
                    {optInfo && <span className="badge b-gray">共检测到 {optInfo.startupItems.length} 项</span>}
                  </div>
                  <div className="sub">采用系统 `StartupApproved` 原生状态位切换，<b>不删除软件原有自启配置</b>；禁用后仅开机不自动后台拉起，平时双击桌面图标使用 100% 不受影响。</div>
                </div>
                {optInfo && optInfo.startupItems.length > 0 && (
                  <div className="row">
                    {([
                      ["all", `全部 (${optInfo.startupItems.length})`],
                      ["recommend_disable", `建议禁用 (${optInfo.startupItems.filter((x) => x.advice === "recommend_disable").length})`],
                      ["optional", `按需自选 (${optInfo.startupItems.filter((x) => x.advice === "optional").length})`],
                      ["protected", `设计院保护 (${optInfo.startupItems.filter((x) => x.advice === "protected").length})`],
                    ] as const).map(([k, lbl]) => (
                      <button key={k} className={`btn btn-s ${startupFilter === k ? "btn-p" : "btn-o"}`} onClick={() => setStartupFilter(k)}>
                        {lbl}
                      </button>
                    ))}
                  </div>
                )}
              </div>

              {!optInfo || optInfo.startupItems.length === 0 ? (
                <div className="banner bn-ok"><CheckCircle2 size={17} /><span>当前账号下未检测到额外的第三方开机自启项，开机启动链非常干净。</span></div>
              ) : (
                optInfo.startupItems
                  .filter((item) => startupFilter === "all" || item.advice === startupFilter)
                  .map((item) => {
                    const advMeta =
                      item.advice === "recommend_disable"
                        ? { cls: "b-warn", text: "建议禁用提速" }
                        : item.advice === "protected"
                          ? { cls: "b-safe", text: "🛡️ 设计院白名单保护" }
                          : { cls: "b-gray", text: "按需自选" };
                    return (
                      <div
                        className="item-box row-sb"
                        style={{ background: !item.enabled ? "#f8fafc" : item.advice === "protected" ? "#f0fdf4" : "#fff" }}
                        key={item.id}
                      >
                        <div style={{ flex: 1, minWidth: 0 }}>
                          <div className="row">
                            <b>{item.name}</b>
                            <span className={`badge ${item.enabled ? "b-warn" : "b-safe"}`}>
                              {item.enabled ? "当前：随开机自启" : "✓ 已禁用自启"}
                            </span>
                            <span className={`badge ${advMeta.cls}`}>{advMeta.text}</span>
                            <span className="badge b-gray">{item.sourceLabel}</span>
                            {item.requiresAdmin && !optInfo.isElevated && (
                              <span className="badge b-deep">系统全局项（需管理员权限修改）</span>
                            )}
                          </div>
                          <div className="sub" style={{ marginTop: 2 }}>{item.reason}</div>
                          <div className="mono" style={{ marginTop: 2 }}>{item.command}</div>
                        </div>
                        <div className="row" style={{ flexShrink: 0 }}>
                          <button
                            className={`btn btn-s ${item.enabled ? "btn-p" : "btn-o"}`}
                            disabled={busy !== "" || !item.canToggle}
                            title={!item.canToggle ? "系统全局 (HKLM) 启动项需右键以管理员身份运行方可切换" : ""}
                            onClick={() => void runAct(`st_${item.id}`, "切换启动项状态失败", async () => {
                              setOptMsg(null);
                              const next = await api.setStartupEnabled(item.id, !item.enabled);
                              setOptInfo(next);
                              setOptMsg(`已${item.enabled ? "禁用" : "恢复"}「${item.name}」的开机自启（Windows 任务管理器已同步更新）。`);
                            })}
                          >
                            {item.enabled ? "禁用开机自启" : "恢复开机自启"}
                          </button>
                        </div>
                      </div>
                    );
                  })
              )}
            </section>

            <section className="card col">
              <div>
                <div className="row">
                  <b style={{ fontSize: 15.5 }}>Win10 / Win11 办公流畅度与后台减负规则（纯当前用户级 · 免提权 · 零系统破坏）</b>
                </div>
                <div className="sub">精选自 `hellzerg/optimizer`、`WinUtil` 与 `SophiApp` 成熟办公规则集，仅调控微软官方公开的用户态开关，严禁触碰打印服务、网络共享、系统更新与任何驱动。</div>
              </div>
              {optInfo?.tweaks.map((tw) => (
                <div className="item-box row-sb" style={{ background: tw.optimized ? "#f0fdf4" : "#fff" }} key={tw.id}>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div className="row">
                      <b>{tw.title}</b>
                      <span className={`badge ${tw.optimized ? "b-safe" : "b-warn"}`}>{tw.optimized ? "✓ 已优化生效" : "未开启优化"}</span>
                      <span className="badge b-gray">{tw.category}</span>
                      {tw.recommended && <span className="badge b-safe">推荐开启</span>}
                    </div>
                    <div className="sub" style={{ marginTop: 2 }}>{tw.description}</div>
                    <div className="tip">🛡️ {tw.safetyNote}</div>
                  </div>
                  <div className="row" style={{ flexShrink: 0 }}>
                    <button
                      className={`btn btn-s ${tw.optimized ? "btn-o" : "btn-p"}`}
                      disabled={busy !== ""}
                      onClick={() => void runAct(`tw_${tw.id}`, "修改系统优化项失败", async () => {
                        setOptMsg(null);
                        const next = await api.setSystemTweak(tw.id, !tw.optimized);
                        setOptInfo(next);
                        setOptMsg(`${!tw.optimized ? "已开启优化" : "已恢复默认"}：「${tw.title}」（部分任务栏/视觉项在注销重登或重启资源管理器后完全生效）。`);
                      })}
                    >
                      {tw.optimized ? "恢复系统默认" : "开启此项优化"}
                    </button>
                  </div>
                </div>
              ))}
            </section>

            <section className="card col">
              <div className="row-sb">
                <div style={{ flex: 1, minWidth: 260 }}>
                  <div className="row">
                    <ShieldCheck size={17} color="#2563eb" />
                    <b style={{ fontSize: 15.5 }}>Windows 自动更新「防半夜强行重启丢图锁」&「显卡驱动保护锁」</b>
                    <span className="badge b-info">微软官方企业组策略 · 不破坏系统补丁服务</span>
                  </div>
                  <div className="sub" style={{ marginTop: 3 }}>
                    <b>解决痛点：</b>设计师下班未关机（挂着 CAD 大图、Revit 或夜间渲染计算）时，防止 Windows Update 半夜自动重启电脑导致未保存进度全丢，并阻止系统擅自覆盖稳定的 NVIDIA/AMD 专业显卡驱动引起 CAD 视口花屏崩溃。
                  </div>
                </div>
                {wuInfo && (
                  <div className="row">
                    {wuInfo.isPaused ? (
                      <button
                        className="btn btn-o btn-s"
                        disabled={busy !== ""}
                        onClick={() => void runAct("wuResume", "恢复系统更新失败", async () => {
                          setWuInfo(await api.setWinUpdateGuard(null, null, 0));
                          setOptMsg("已解除更新冻结期，恢复正常系统安全补丁接收！");
                        })}
                      >
                        <span>已暂停更新至 {wuInfo.pausedUntil}（点击恢复更新）</span>
                      </button>
                    ) : (
                      <>
                        <button
                          className="btn btn-o btn-s"
                          disabled={busy !== ""}
                          onClick={() => void runAct("wuP35", "暂停系统更新失败", async () => {
                            const next = await api.setWinUpdateGuard(true, true, 35);
                            setWuInfo(next);
                            setOptMsg(`已开启封图冲刺保护：暂停 Windows 更新至 ${next.pausedUntil}，并同步激活防半夜重启与显卡驱动保护锁！`);
                          })}
                        >
                          <span>⏸️ 封图冲刺期：暂停更新 35 天</span>
                        </button>
                        <button
                          className="btn btn-p btn-s"
                          disabled={busy !== "" || (wuInfo.noAutoReboot && wuInfo.lockGpuDrivers)}
                          onClick={() => void runAct("wuGuardAll", "开启护图锁失败", async () => {
                            setWuInfo(await api.setWinUpdateGuard(true, true, null));
                            setOptMsg("已激活 Windows 更新防半夜自动重启锁 + 禁止擅自覆盖显卡驱动策略！");
                          })}
                        >
                          <span>{wuInfo.noAutoReboot && wuInfo.lockGpuDrivers ? "✓ 双重护图锁已全开" : "⚡ 一键开启防重启 + 锁显卡驱动"}</span>
                        </button>
                      </>
                    )}
                  </div>
                )}
              </div>

              {wuInfo && (
                <div className="aid-grid">
                  <div className="item-box row-sb" style={{ background: wuInfo.noAutoReboot ? "#f0fdf4" : "#fff" }}>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div className="row">
                        <b>严禁在员工已登录打开软件时自动重启电脑</b>
                        <span className={`badge ${wuInfo.noAutoReboot ? "b-safe" : "b-warn"}`}>{wuInfo.noAutoReboot ? "🛡️ 护图生效中" : "系统默认（可能半夜重启）"}</span>
                      </div>
                      <div className="xs" style={{ marginTop: 3 }}>正常后台下载安全补丁，但只要当前桌面处于登录工作状态，Windows 绝对不准自动倒计时强行重启。</div>
                    </div>
                    <button
                      className={`btn btn-s ${wuInfo.noAutoReboot ? "btn-o" : "btn-p"}`}
                      disabled={busy !== ""}
                      onClick={() => void runAct("wuReboot", "切换防重启策略失败", async () => {
                        setWuInfo(await api.setWinUpdateGuard(!wuInfo.noAutoReboot, null, null));
                      })}
                    >
                      {wuInfo.noAutoReboot ? "恢复默认" : "开启防重启"}
                    </button>
                  </div>

                  <div className="item-box row-sb" style={{ background: wuInfo.lockGpuDrivers ? "#f0fdf4" : "#fff" }}>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div className="row">
                        <b>禁止 Windows Update 擅自覆盖升级显卡与硬件驱动</b>
                        <span className={`badge ${wuInfo.lockGpuDrivers ? "b-safe" : "b-warn"}`}>{wuInfo.lockGpuDrivers ? "🛡️ 驱动已锁定保护" : "系统默认（自动推驱动）"}</span>
                      </div>
                      <div className="xs" style={{ marginTop: 3 }}>防止系统更新在后台偷偷降级或替换当前稳定的独显/绘图仪驱动导致 CAD 硬件加速异常。</div>
                    </div>
                    <button
                      className={`btn btn-s ${wuInfo.lockGpuDrivers ? "btn-o" : "btn-p"}`}
                      disabled={busy !== ""}
                      onClick={() => void runAct("wuDrv", "切换驱动锁定失败", async () => {
                        setWuInfo(await api.setWinUpdateGuard(null, !wuInfo.lockGpuDrivers, null));
                      })}
                    >
                      {wuInfo.lockGpuDrivers ? "恢复默认" : "锁定保护驱动"}
                    </button>
                  </div>
                </div>
              )}
            </section>

            <section className="card col">
              <div className="row-sb">
                <div style={{ flex: 1, minWidth: 260 }}>
                  <div className="row">
                    <b style={{ fontSize: 15.5 }}>🖥️ 老款工程 / 天正 / 造价计算软件「2K / 4K 高分屏发虚模糊」一键清晰化</b>
                    <span className="badge b-safe">免管理员 · 纯当前用户兼容性层</span>
                  </div>
                  <div className="sub" style={{ marginTop: 3 }}>
                    <b>解决痛点：</b>显示器开 125%～200% 缩放后，部分老版本工程造价、结构计算、老版 CAD 插件界面字体糊成一片或按钮错位？选入该软件的 <code>.exe</code> 主程序一键开启系统 GDI 矢量锐化即可变清晰。
                  </div>
                </div>
                <div className="row">
                  <select
                    className="inp"
                    style={{ width: 250 }}
                    value={dpiModePick}
                    onChange={(e) => setDpiModePick(e.target.value as "gdi_enhanced" | "app_aware")}
                  >
                    <option value="gdi_enhanced">模式1：系统(增强) GDI 矢量锐化（最适合发虚老软件）</option>
                    <option value="app_aware">模式2：应用程序原生高 DPI 直出（适合三维主程序）</option>
                  </select>
                  <button
                    className="btn btn-p btn-s"
                    disabled={busy !== ""}
                    onClick={async () => {
                      try {
                        const fp = await api.pickFileDialog();
                        if (fp) {
                          await runAct("dpiAdd", "设置高分屏清晰渲染失败", async () => {
                            setDpiFixes(await api.setExeDpiFix(fp, dpiModePick));
                            setOptMsg(`已为「${fp}」写入高 DPI 清晰缩放策略，重新打开该软件即可生效！`);
                          });
                        }
                      } catch (e) { setErr(String(e)); }
                    }}
                  >
                    <Plus size={13} /><span>选入发虚软件 .exe 一键修复…</span>
                  </button>
                </div>
              </div>

              {dpiFixes.length === 0 ? (
                <div className="xs">当前尚未配置自定义高分屏缩放修复项；如遇字体发虚的老款工程软件，点击右上角选入其主程序 `.exe` 即可一键锐化。</div>
              ) : (
                dpiFixes.map((df) => (
                  <div className="item-box row-sb" style={{ background: "#f0fdf4" }} key={df.exePath}>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div className="row">
                        <b>{df.exeName}</b>
                        <span className="badge b-safe">✓ {df.modeLabel}</span>
                        {!df.existsOnDisk && <span className="badge b-warn">原路径已移动</span>}
                      </div>
                      <div className="mono">{df.exePath}</div>
                    </div>
                    <button
                      className="btn btn-o btn-s"
                      disabled={busy !== ""}
                      onClick={() => void runAct(`dpiRm_${df.exeName}`, "恢复默认缩放失败", async () => {
                        setDpiFixes(await api.setExeDpiFix(df.exePath, "restore"));
                        setOptMsg(`已恢复「${df.exeName}」的系统默认缩放设置。`);
                      })}
                    >
                      恢复默认缩放
                    </button>
                  </div>
                ))
              )}
            </section>
          </>
        )}

        {tab === "toolkit" && (
          <>
            <div className="sub-tabs">
              {([
                ["lock", "🔓 文件/U盘占用解锁"],
                ["rogue", "🛡️ 流氓拦截与净网盾"],
                ["usb_assoc", "💾 U盘病毒救图与关联"],
                ["chat_remnant", "💬 微信/企微与旧版专清"],
                ["folders", "📊 C盘大目录空间透视"],
                ["menu_aid", "🛠️ 打印/共享盘急救与右键"],
              ] as const).map(([k, lbl]) => (
                <button
                  key={k}
                  className={toolSub === k ? "on" : ""}
                  onClick={() => {
                    setToolSub(k);
                    setToolMsg(null);
                    if (k === "menu_aid") {
                      if (!cmInfo) void runAct("cmLoad", "读取右键菜单失败", async () => { setCmInfo(await api.getContextMenus()); });
                      if (!lanShareInfo) void api.getLanPrintShareStatus().then(setLanShareInfo).catch(() => {});
                    }
                    if (k === "rogue") {
                      if (!rogueInfo) void runAct("rogueLoad", "读取流氓免疫状态失败", async () => { setRogueInfo(await api.getRogueShield()); });
                      if (!hostsInfo) void api.getHostsShieldStatus().then(setHostsInfo).catch(() => {});
                    }
                    if (k === "usb_assoc") {
                      void api.listUsbDrives().then((ds) => { setUsbDrives(ds); setUsbTarget((p) => p || ds[0]?.mountPoint || ""); }).catch(() => {});
                      if (!assocList) void runAct("assocLoad", "诊断文件关联失败", async () => { setAssocList(await api.diagnoseFileAssociations()); });
                    }
                  }}
                >
                  {lbl}
                </button>
              ))}
            </div>

            {toolMsg && <div className="banner bn-ok"><CheckCircle2 size={17} /><span>{toolMsg}</span></div>}

            {toolSub === "lock" && (
              <section className="card col">
                <div>
                  <div className="row">
                    <Lock size={17} color="#2563eb" />
                    <b style={{ fontSize: 15.5 }}>文件 / 文件夹被占用无法删除或重命名、U 盘弹不出 · 一键定位解锁</b>
                    <span className="badge b-safe">原生 Restart Manager 内核 · 免提权</span>
                  </div>
                  <div className="sub">自动穿透检测锁住文件句柄或占住工作目录的幕后进程；<b>智能区分“安全后台预览进程”与“正在编辑的 CAD/Word/WPS 主程序”</b>，防止强杀丢稿。</div>
                </div>

                <div className="row">
                  <button className="btn btn-o" disabled={busy !== ""} onClick={async () => {
                    try {
                      const fp = await api.pickFileDialog();
                      if (fp) {
                        setLockPath(fp);
                        await runAct("lockScan", "占用检测失败", async () => { setLockReport(await api.inspectFileLocks(fp)); });
                      }
                    } catch (e) { setErr(String(e)); }
                  }}><Files size={14} /><span>选择被锁文件…</span></button>
                  <button className="btn btn-o" disabled={busy !== ""} onClick={async () => {
                    try {
                      const dirs = await api.pickFoldersDialog();
                      if (dirs[0]) {
                        setLockPath(dirs[0]);
                        await runAct("lockScan", "占用检测失败", async () => { setLockReport(await api.inspectFileLocks(dirs[0])); });
                      }
                    } catch (e) { setErr(String(e)); }
                  }}><FolderOpen size={14} /><span>选择被锁文件夹 / U盘…</span></button>
                  <input
                    className="inp"
                    style={{ flex: 1 }}
                    placeholder="或粘贴被提示“已在另一程序中打开”的文件、文件夹或 U 盘盘符（如 E:\）"
                    value={lockPath}
                    onChange={(e) => setLockPath(e.target.value)}
                  />
                  <button
                    className="btn btn-p"
                    disabled={busy !== "" || !lockPath.trim()}
                    onClick={() => void runAct("lockScan", "占用检测失败", async () => {
                      setToolMsg(null);
                      setLockReport(await api.inspectFileLocks(lockPath));
                    })}
                  >
                    <Search size={14} className={busy === "lockScan" ? "spin" : ""} />
                    <span>{busy === "lockScan" ? "正在定位句柄..." : "检测谁在占用"}</span>
                  </button>
                </div>

                {lockReport && !lockReport.exists && (
                  <div className="banner bn-warn"><span>指定的路径不存在，请核对路径或已成功删除/移走：{lockReport.targetPath}</span></div>
                )}

                {lockReport && lockReport.exists && (
                  <>
                    {lockReport.lockHintFiles.length > 0 && (
                      <div className="banner bn-info" style={{ flexDirection: "column", alignItems: "flex-start", gap: 4 }}>
                        <b>📌 检测到该目录下存在办公/制图软件打开状态临时锁文件：</b>
                        {lockReport.lockHintFiles.map((lf) => <div key={lf} className="mono">• {lf}</div>)}
                      </div>
                    )}

                    {lockReport.processes.length === 0 ? (
                      <div className="banner bn-ok">
                        <CheckCircle2 size={17} />
                        <span>未检测到任何活跃进程锁住「{lockReport.targetPath}」，现在您可以正常重命名、删除或安全弹出！</span>
                      </div>
                    ) : (
                      <>
                        <div className="row-sb">
                          <b>共揪出 {lockReport.processes.length} 个占用进程：</b>
                          {lockReport.processes.some((p) => p.kind === "safe_bg" && p.canKill) && (
                            <button
                              className="btn btn-p btn-s"
                              disabled={busy !== ""}
                              onClick={() => void runAct("unlockBg", "释放后台句柄失败", async () => {
                                const bgPids = lockReport.processes.filter((p) => p.kind === "safe_bg" && p.canKill).map((p) => p.pid);
                                const rep = await api.unlockFileProcesses(lockReport.targetPath, bgPids);
                                setLockReport(rep);
                                setToolMsg(`已一键释放 ${bgPids.length} 个后台预览/云同步占用进程！`);
                              })}
                            >
                              ⚡ 一键释放全部安全后台句柄
                            </button>
                          )}
                        </div>
                        {lockReport.processes.map((proc) => {
                          const badge =
                            proc.kind === "safe_bg" ? { cls: "b-safe", txt: "后台句柄 · 安全释放" }
                            : proc.kind === "active_editor" ? { cls: "b-deep", txt: "⚠️ 正在编辑主程序 · 请先保存" }
                            : proc.kind === "explorer" ? { cls: "b-warn", txt: "桌面资源管理器外壳" }
                            : proc.kind === "system" ? { cls: "b-gray", txt: "系统核心保护" }
                            : { cls: "b-warn", txt: "应用进程占用" };
                          return (
                            <div className="item-box row-sb" style={{ background: proc.kind === "active_editor" ? "#fffbeb" : "#fff" }} key={proc.pid}>
                              <div style={{ flex: 1, minWidth: 0 }}>
                                <div className="row">
                                  <b>{proc.name}</b>
                                  <span className="badge b-gray">PID: {proc.pid}</span>
                                  <span className={`badge ${badge.cls}`}>{badge.txt}</span>
                                </div>
                                <div className="sub" style={{ marginTop: 2 }}>{proc.reason}</div>
                                {proc.exePath && <div className="mono">{proc.exePath}</div>}
                              </div>
                              <div className="row" style={{ flexShrink: 0 }}>
                                <button
                                  className={`btn btn-s ${proc.kind === "active_editor" ? "btn-o" : "btn-p"}`}
                                  disabled={busy !== "" || !proc.canKill}
                                  onClick={() => void runAct(`kill_${proc.pid}`, "释放占用失败", async () => {
                                    const rep = await api.unlockFileProcesses(lockReport.targetPath, [proc.pid]);
                                    setLockReport(rep);
                                    setToolMsg(`已释放进程「${proc.name} (PID ${proc.pid})」的文件占用！`);
                                  })}
                                >
                                  {proc.kind === "explorer" ? "平滑刷新外壳释放" : proc.kind === "active_editor" ? "强制结束(已保存)" : "结束占用"}
                                </button>
                              </div>
                            </div>
                          );
                        })}
                      </>
                    )}
                  </>
                )}
              </section>
            )}

            {toolSub === "rogue" && (
              <>
                <div className="banner bn-info" style={{ alignItems: "flex-start" }}>
                  <div>
                    <b>💡 解决什么问题：</b>
                    <span>日常找字体、下插件或搜小工具时，极易误点网页上的伪装<b>「高速下载器」</b>或被安装包后台静默捆绑装上一堆流氓全家桶与弹窗软件。本模块结合 GitHub 高星开源方案（<code>Malware-Patch</code> 数字证书黑名单 + Windows 内核 <code>IFEO</code> 启动阻断 + 官方 <code>PUA</code> 引擎），<b>无需常驻后台，关掉本软件后 Windows 系统内核照样 24 小时在流氓程序启动的第一毫秒直接掐断</b>！</span>
                  </div>
                </div>

                <section className="card col">
                  <div>
                    <div className="row">
                      <ShieldCheck size={17} color="#2563eb" />
                      <b style={{ fontSize: 15.5 }}>陌生 .exe 安装包「双击前流氓捆绑静态预判器」</b>
                      <span className="badge b-safe">100% 只读静态透视 · 绝不运行目标程序</span>
                    </div>
                    <div className="sub" style={{ marginTop: 4 }}>
                      <b>问题说明：</b>从网上下载了陌生的软件安装包不敢直接双击？先选入此处做 1 秒静态安检：自动核验<b>开发商数字签名真伪、是否属于网页伪装“高速下载器”、内部是否嵌套多个静默推广子包</b>，当场给出绿/黄/红三级预判建议。
                    </div>
                  </div>

                  <div className="row">
                    <button
                      className="btn btn-p"
                      disabled={busy !== ""}
                      onClick={async () => {
                        try {
                          const fp = await api.pickFileDialog();
                          if (fp) {
                            setInspectPath(fp);
                            await runAct("insCheck", "预检安装包失败", async () => {
                              setInspectReport(await api.inspectInstallerFile(fp));
                            });
                          }
                        } catch (e) { setErr(String(e)); }
                      }}
                    >
                      <Search size={14} className={busy === "insCheck" ? "spin" : ""} />
                      <span>选择刚下载的 .exe 安装包预检…</span>
                    </button>
                    <input
                      className="inp"
                      style={{ flex: 1 }}
                      placeholder="或粘贴待检测的 .exe 安装包路径"
                      value={inspectPath}
                      onChange={(e) => setInspectPath(e.target.value)}
                    />
                    <button
                      className="btn btn-o"
                      disabled={busy !== "" || !inspectPath.trim()}
                      onClick={() => void runAct("insCheck", "预检安装包失败", async () => {
                        setInspectReport(await api.inspectInstallerFile(inspectPath));
                      })}
                    >
                      <span>开始静态预判</span>
                    </button>
                  </div>

                  {inspectReport && (
                    <div
                      className="item-box col"
                      style={{
                        background: inspectReport.riskLevel === "danger" ? "#fef2f2" : inspectReport.riskLevel === "caution" ? "#fffbeb" : "#f0fdf4",
                        borderColor: inspectReport.riskLevel === "danger" ? "#fecaca" : inspectReport.riskLevel === "caution" ? "#fde68a" : "#bbf7d0",
                      }}
                    >
                      <div className="row-sb">
                        <div>
                          <div className="row">
                            <b style={{ fontSize: 15 }}>{inspectReport.verdictTitle}</b>
                            <span className="badge b-gray">{inspectReport.fileName}（{fmtBytes(inspectReport.sizeBytes)}）</span>
                          </div>
                          <div className="sub" style={{ marginTop: 3 }}>{inspectReport.summaryAdvice}</div>
                        </div>
                        <div className="row" style={{ flexShrink: 0 }}>
                          {inspectReport.canCustomBlock && (
                            <button
                              className="btn btn-p btn-s"
                              disabled={busy !== ""}
                              onClick={() => void runAct("insBlock", "永久拉黑失败", async () => {
                                const next = await api.blockCustomRogueExe(inspectReport.filePath);
                                setRogueInfo(next);
                                setInspectReport(await api.inspectInstallerFile(inspectReport.filePath));
                                setToolMsg(`已将「${inspectReport.fileName}」及其厂商证书加入系统内核拦截黑名单，该程序在本机已永久无法启动！`);
                              })}
                            >
                              <span>🚫 提取签名与文件名永久拉黑</span>
                            </button>
                          )}
                          {inspectReport.riskLevel === "danger" && (
                            <button
                              className="btn btn-o btn-s"
                              disabled={busy !== ""}
                              onClick={() => void runAct("insTrash", "移入回收站失败", async () => {
                                const res = await api.trashDangerousInstaller(inspectReport.filePath);
                                setInspectReport(null);
                                setInspectPath("");
                                setToolMsg(res.message);
                              })}
                            >
                              <Trash2 size={13} /><span>直接移入回收站</span>
                            </button>
                          )}
                        </div>
                      </div>
                      <div className="xs" style={{ marginTop: 4 }}>
                        数字签名开发商：<b>{inspectReport.publisher}</b>
                        {inspectReport.certThumbprint && <span> · 证书指纹：<code>{inspectReport.certThumbprint.slice(0, 16)}…</code></span>}
                        <span> · SHA-256：<code>{inspectReport.sha256.slice(0, 16)}…</code></span>
                      </div>
                      <div className="col" style={{ gap: 3, marginTop: 4 }}>
                        {inspectReport.findings.map((fd, idx) => (
                          <div className="xs" style={{ color: "#0f172a" }} key={idx}>• {fd}</div>
                        ))}
                      </div>
                    </div>
                  )}
                </section>

                <section className="card col">
                  <div className="row-sb">
                    <div style={{ flex: 1, minWidth: 260 }}>
                      <div className="row">
                        <b style={{ fontSize: 15.5 }}>Windows 内核级零后台「安装前流氓阻断盾 & WPS 办公无损去广告」</b>
                        {rogueInfo && (
                          <span className={`badge ${rogueInfo.mustBlockActive === rogueInfo.mustBlockTotal ? "b-safe" : "b-warn"}`}>
                            院内默认防线：{rogueInfo.mustBlockActive} / {rogueInfo.mustBlockTotal} 已激活
                          </span>
                        )}
                        {rogueInfo?.wpsAdblockActive && (
                          <span className="badge b-safe">✨ WPS 弹窗与热点已静音</span>
                        )}
                      </div>
                      <div className="sub" style={{ marginTop: 4 }}>
                        <b>三层安装前内核封死（零常驻进程）：</b>融合【厂商数字证书 <code>Disallowed</code> 黑名单 + <code>SRP</code> 安装前通配拦截 + 全链路 <code>IFEO</code>】，在双击或后台静默捆绑拉起瞬间直接阻断 <b>360卫士/管家、360压缩、鲁大师、金山毒霸、腾讯电脑管家、2345全家桶、快压及伪装高速下载器</b>，并永久净化 <b>WPS 弹窗广告（升级不反弹）</b>；底层硬锁 100% 保护 <b>WPS 办公、360浏览器（审图/网银）、微信、企业微信、CAD</b>。
                      </div>
                    </div>
                    <div className="row">
                      <button
                        className="btn btn-o btn-s"
                        disabled={busy !== ""}
                        onClick={async () => {
                          try {
                            const fp = await api.pickFileDialog();
                            if (fp) {
                              await runAct("customBlk", "添加自定义拦截失败", async () => {
                                setRogueInfo(await api.blockCustomRogueExe(fp));
                                setToolMsg("已成功提取该程序的数字签名证书与进程名写入系统永久拦截黑名单！");
                              });
                            }
                          } catch (e) { setErr(String(e)); }
                        }}
                      >
                        <Plus size={13} /><span>选入流氓 .exe 永久拉黑…</span>
                      </button>
                      <button
                        className="btn btn-o btn-s"
                        disabled={busy !== ""}
                        onClick={() => void runAct("rogueReset", "解除免疫失败", async () => {
                          setRogueInfo(await api.restoreAllRogueShield());
                          setToolMsg("已完整解除本软件设置的全部流氓阻断策略、证书黑名单及 WPS 去广告配置，恢复系统初始状态。");
                        })}
                      >
                        <RotateCcw size={13} /><span>全部解除还原</span>
                      </button>
                      <button
                        className="btn btn-p btn-s"
                        disabled={busy !== "" || (rogueInfo !== null && rogueInfo.mustBlockActive === rogueInfo.mustBlockTotal)}
                        onClick={() => void runAct("rogueAll", "开启全量流氓阻断失败", async () => {
                          setRogueInfo(await api.applyRecommendedRogueShield());
                          setToolMsg("已一键激活院内全部流氓软件安装前内核阻断防线与 WPS 无损去广告（零后台消耗，关闭本软件或 WPS 升级后依然永久生效）！");
                        })}
                      >
                        <Zap size={13} />
                        <span>{rogueInfo && rogueInfo.mustBlockActive === rogueInfo.mustBlockTotal ? "✓ 院内必拦防线与 WPS 净网已全开" : "⚡ 一键开启全量阻断与 WPS 去广告"}</span>
                      </button>
                    </div>
                  </div>

                  {rogueInfo && (
                    <div className="item-box row-sb" style={{ background: "#eff6ff", borderColor: "#bfdbfe" }}>
                      <div style={{ flex: 1, minWidth: 240 }}>
                        <div className="row">
                          <b style={{ color: "#1e3a8a" }}>🌐 开源流氓信源免维护自动热同步（每 {rogueInfo.feed.syncIntervalDays} 天自动追新）</b>
                          <span className="badge b-info">规则库 v{rogueInfo.feed.feedVersion}</span>
                          <span className="badge b-gray">
                            {rogueInfo.feed.sourceKind === "cloud_synced" ? "云端已热更" : "内置安全快照"} · {rogueInfo.feed.certTotal} 张流氓证书（已封禁 {rogueInfo.feed.certBlockedActive} 张）
                          </span>
                        </div>
                        <div className="xs" style={{ color: "#1e40af", marginTop: 3 }}>
                          云端每 3 天自动采集 GitHub <code>Malware-Patch</code> 最新流氓证书与捆绑特征，经「粤建二院白名单清洗阀」剔除办公软件后下发；客户端每 3 天自动静默增量同步（{rogueInfo.feed.lastSyncMsg}）。
                        </div>
                      </div>
                      <button
                        className="btn btn-o btn-s"
                        style={{ background: "#fff", flexShrink: 0 }}
                        disabled={busy !== ""}
                        onClick={() => void runAct("feedSync", "同步最新流氓特征信源失败", async () => {
                          const next = await api.syncRogueFeed(true);
                          setRogueInfo(next);
                          setToolMsg(next.feed.lastSyncMsg);
                        })}
                      >
                        <RefreshCw size={13} className={busy === "feedSync" ? "spin" : ""} />
                        <span>立即同步最新信源</span>
                      </button>
                    </div>
                  )}

                  {hostsInfo && (
                    <div className="item-box row-sb" style={{ background: hostsInfo.active ? "#f0fdf4" : "#f8fafc", borderColor: hostsInfo.active ? "#bbf7d0" : "#e2e8f0" }}>
                      <div style={{ flex: 1, minWidth: 240 }}>
                        <div className="row">
                          <b>🌐 系统级 Hosts 商业广告与遥测域名净网盾（随 3 天云端信源自动追新）</b>
                          <span className={`badge ${hostsInfo.active ? "b-safe" : "b-gray"}`}>
                            {hostsInfo.active ? `🛡️ 已拦截 ${hostsInfo.blockedDomainCount} 个纯广告/遥测域名` : `待开启（信源含 ${hostsInfo.availableDomainCount} 个广告域名）`}
                          </span>
                          {hostsInfo.customIntranetLines > 0 && (
                            <span className="badge b-info">🔒 已完整保留本机原有 {hostsInfo.customIntranetLines} 条院内内网映射</span>
                          )}
                        </div>
                        <div className="xs" style={{ marginTop: 3 }}>
                          借鉴 GitHub <code>StevenBlack/hosts</code> 方案：仅在独立沙箱标记区块内屏蔽搜狗输入法弹窗源、WPS 首页轮播广告图源、流氓推广信标与系统遥测域名；<b>100% 不触碰院内 OA / 审图 / CAD 授权既有 Hosts 配置，且不影响扫码登录与云同步</b>。
                        </div>
                      </div>
                      <button
                        className={`btn btn-s ${hostsInfo.active ? "btn-o" : "btn-p"}`}
                        style={{ flexShrink: 0 }}
                        disabled={busy !== ""}
                        onClick={() => void runAct("hostsToggle", "切换 Hosts 净网盾失败", async () => {
                          const next = await api.setHostsAdShield(!hostsInfo.active);
                          setHostsInfo(next);
                          setToolMsg(next.active ? `已开启系统级 Hosts 广告域名净网盾（共拦截 ${next.blockedDomainCount} 个商业广告源并刷新 DNS 缓存）！` : "已无损移除 Hosts 净网区块，院内既有内网域名映射原封不动！");
                        })}
                      >
                        {hostsInfo.active ? "关闭并移除区块" : "一键开启域名净网盾"}
                      </button>
                    </div>
                  )}

                  {!rogueInfo ? (
                    <div className="xs">正在读取本机三层内核拦截表（Disallowed 证书库 / SRP 通配 / IFEO）与云端信源状态…</div>
                  ) : (
                    <>
                      <div className="xs" style={{ fontWeight: 700, color: "#1e40af", marginTop: 4 }}>
                        粤建二院默认直接阻断清单 & WPS 办公去广告（双击安装前直接由系统禁止，同时可单项独立开关）：
                      </div>
                      {rogueInfo.rules.map((r) => (
                        <div
                          className="item-box row-sb"
                          style={{
                            background: r.blocked ? "#f0fdf4" : r.id === "wps_office_adblock" ? "#fefce8" : "#fff",
                            borderColor: r.blocked ? "#bbf7d0" : r.id === "wps_office_adblock" ? "#fde68a" : undefined,
                          }}
                          key={r.id}
                        >
                          <div style={{ flex: 1, minWidth: 0 }}>
                            <div className="row">
                              <b>{r.title}</b>
                              <span className={`badge ${r.blocked ? "b-safe" : "b-warn"}`}>
                                {r.blocked ? (r.id === "wps_office_adblock" ? "✨ 已静音弹窗（升级不反弹）" : "🛡️ 安装前内核阻断生效中") : "未开启阻断"}
                              </span>
                              {r.installedLocally && (
                                <span className="badge b-gray">本机曾安装（开启后同步停用现有程序）</span>
                              )}
                            </div>
                            <div className="sub" style={{ marginTop: 2 }}>{r.description}</div>
                            <div className="mono">防线覆盖：{r.targetsHint}</div>
                          </div>
                          <button
                            className={`btn btn-s ${r.blocked ? "btn-o" : "btn-p"}`}
                            disabled={busy !== ""}
                            onClick={() => void runAct(`rg_${r.id}`, "切换阻断规则失败", async () => {
                              setRogueInfo(await api.setRogueRule(r.id, !r.blocked));
                            })}
                          >
                            {r.blocked ? "解除此项" : r.id === "wps_office_adblock" ? "开启广告静音" : "开启安装前阻断"}
                          </button>
                        </div>
                      ))}

                      {rogueInfo.customBlocks.length > 0 && (
                        <>
                          <div className="xs" style={{ fontWeight: 700, color: "#0f172a", marginTop: 8 }}>自定义永久拉黑名单（数字证书 Disallowed + 内核进程双重封禁）：</div>
                          {rogueInfo.customBlocks.map((cb) => (
                            <div className="item-box row-sb" style={{ background: "#f8fafc" }} key={cb.id}>
                              <div>
                                <div className="row">
                                  <b>{cb.exeName}</b>
                                  <span className="badge b-deep">已永久封禁</span>
                                  <span className="xs">开发商：{cb.publisher}</span>
                                  <span className="xs">添加于 {cb.addedAt}</span>
                                </div>
                                {cb.certThumbprint && <div className="mono">已拉黑证书指纹：{cb.certThumbprint}</div>}
                              </div>
                              <button
                                className="btn btn-o btn-s"
                                disabled={busy !== ""}
                                onClick={() => void runAct(`rmcb_${cb.id}`, "移除自定义拉黑失败", async () => {
                                  setRogueInfo(await api.removeCustomRogueBlock(cb.id));
                                  setToolMsg(`已解除对「${cb.exeName}」的自定义拦截。`);
                                })}
                              >
                                解除拉黑
                              </button>
                            </div>
                          ))}
                        </>
                      )}
                    </>
                  )}
                </section>
              </>
            )}

            {toolSub === "usb_assoc" && (
              <>
                <section className="card col">
                  <div className="row-sb">
                    <div style={{ flex: 1, minWidth: 260 }}>
                      <div className="row">
                        <HardDrive size={17} color="#2563eb" />
                        <b style={{ fontSize: 15.5 }}>💾 U 盘「图文晒图店快捷方式病毒急救」& 被隐藏图纸原位找回 + 防毒免疫</b>
                        <span className="badge b-safe">底层锁死禁扫 C 盘 · 100% 零误删真图纸</span>
                      </div>
                      <div className="sub" style={{ marginTop: 4 }}>
                        <b>解决痛点：</b>拿 U 盘去图文店晒图或去工地拷资料回来后，发现 <b>U 盘里所有图纸文件夹全变成了打不开的 <code>.lnk</code> 快捷方式（或看起来全空了但容量仍占满）</b>？这是典型的快捷方式蠕虫把真文件夹改成了系统级隐藏（甚至塞进无名空格文件夹）。本工具 1 秒原位剥离隐藏属性救回全部真图纸，精准清除指向脚本的病毒快捷方式并接种 <code>autorun.inf</code> 防毒盾。
                      </div>
                    </div>
                    <button
                      className="btn btn-o btn-s"
                      disabled={busy !== ""}
                      onClick={() => void runAct("usbScan", "刷新 U 盘列表失败", async () => {
                        const ds = await api.listUsbDrives();
                        setUsbDrives(ds);
                        setUsbTarget((p) => (p && ds.some((d) => d.mountPoint === p) ? p : ds[0]?.mountPoint || ""));
                      })}
                    >
                      <RefreshCw size={13} className={busy === "usbScan" ? "spin" : ""} /><span>刷新已插 U 盘</span>
                    </button>
                  </div>

                  {usbDrives.length === 0 ? (
                    <div className="banner bn-info">
                      <span>当前未检测到插入的移动 U 盘。插入 U 盘后点击右上角「刷新已插 U 盘」即可一键救回隐藏图纸并接种防毒免疫盾。</span>
                    </div>
                  ) : (
                    <div className="row" style={{ flexWrap: "wrap", gap: 10 }}>
                      <select
                        className="inp"
                        style={{ minWidth: 260 }}
                        value={usbTarget}
                        onChange={(e) => setUsbTarget(e.target.value)}
                      >
                        {usbDrives.map((d) => (
                          <option value={d.mountPoint} key={d.mountPoint}>
                            {d.label} · 可用 {fmtBytes(d.availableBytes)} / 共 {fmtBytes(d.totalBytes)} {d.immunized ? "（🛡️已免疫）" : ""}
                          </option>
                        ))}
                      </select>
                      <label className="row" style={{ cursor: "pointer" }}>
                        <input
                          type="checkbox"
                          className="chk"
                          checked={usbImmunize}
                          onChange={(e) => setUsbImmunize(e.target.checked)}
                        />
                        <span className="xs">同步在 U 盘根目录接种 <code>autorun.inf</code> 防二次感染免疫盾</span>
                      </label>
                      <button
                        className="btn btn-p"
                        disabled={busy !== "" || !usbTarget}
                        onClick={() => void runAct("usbRescue", "U 盘救图执行失败", async () => {
                          const rep = await api.rescueUsbDrive(usbTarget, usbImmunize);
                          setUsbReport(rep);
                          setToolMsg(rep.summaryMsg);
                          setUsbDrives(await api.listUsbDrives());
                        })}
                      >
                        <Zap size={14} /><span>{busy === "usbRescue" ? "正在救回隐藏图纸..." : "⚡ 一键查杀病毒快捷方式并找回隐藏图纸"}</span>
                      </button>
                    </div>
                  )}

                  {usbReport && (
                    <div className="item-box col" style={{ background: "#f0fdf4", borderColor: "#bbf7d0" }}>
                      <b>{usbReport.summaryMsg}</b>
                      <div className="xs" style={{ marginTop: 3 }}>
                        盘符：<code>{usbReport.drive}</code> · 找回隐藏文件夹：<b>{usbReport.unhiddenFolders}</b> 个 · 找回隐藏文件：<b>{usbReport.unhiddenFiles}</b> 个 · 清除恶意快捷方式：<b>{usbReport.quarantinedMaliciousLnks}</b> 个 · 清除蠕虫自启脚本：<b>{usbReport.quarantinedWormScripts}</b> 个
                      </div>
                      {usbReport.recoveredSamples.length > 0 && (
                        <div className="mono" style={{ marginTop: 4 }}>
                          已救回目录/图纸样本：{usbReport.recoveredSamples.join(" 、 ")}
                        </div>
                      )}
                    </div>
                  )}
                </section>

                <section className="card col">
                  <div className="row-sb">
                    <div style={{ flex: 1, minWidth: 260 }}>
                      <div className="row">
                        <Files size={17} color="#2563eb" />
                        <b style={{ fontSize: 15.5 }}>📐 图纸与办公默认打开方式（.dwg / .pdf / .zip / .rar / .docx）断裂与劫持修复向导</b>
                      </div>
                      <div className="sub" style={{ marginTop: 4 }}>
                        <b>解决痛点：</b>装过多版本 CAD 或屏蔽/卸载了 <b>360压缩、快压、看图王</b> 后，双击 <code>.dwg</code> 图纸或 <code>.zip / .rar</code> 压缩包变成白图标打不开、报错“被管理员阻止”？自动检测 9 类核心工程文件关联健康度，一键改绑至本机已装的正规 <b>AutoCAD / WPS / Office / 7-Zip / WinRAR</b>。
                      </div>
                    </div>
                    <div className="row">
                      <button
                        className="btn btn-o btn-s"
                        disabled={busy !== ""}
                        onClick={() => void api.openDefaultAppsPanel("")}
                      >
                        <span>打开 Windows 默认应用设置</span>
                      </button>
                      <button
                        className="btn btn-p btn-s"
                        disabled={busy !== ""}
                        onClick={() => void runAct("assocLoad", "诊断文件关联失败", async () => {
                          setAssocList(await api.diagnoseFileAssociations());
                        })}
                      >
                        <RefreshCw size={13} className={busy === "assocLoad" ? "spin" : ""} /><span>重新诊断关联</span>
                      </button>
                    </div>
                  </div>

                  {!assocList ? (
                    <div className="xs">正在扫描本机 .dwg / .pdf / .docx / .xlsx / .zip / .rar 默认关联与已安装办公软件…</div>
                  ) : (
                    assocList.map((fa) => {
                      const isBad = fa.health === "broken" || fa.health === "hijacked";
                      const badge =
                        fa.health === "healthy" ? { cls: "b-safe", txt: "✓ 关联正常" }
                        : fa.health === "hijacked" ? { cls: "b-deep", txt: "⚠️ 绑在已封禁/推广程序" }
                        : fa.health === "broken" ? { cls: "b-deep", txt: "🔴 关联路径失效" }
                        : { cls: "b-warn", txt: "未绑定默认程序" };
                      return (
                        <div
                          className="item-box row-sb"
                          style={{ background: isBad ? "#fef2f2" : "#fff", borderColor: isBad ? "#fecaca" : undefined }}
                          key={fa.ext}
                        >
                          <div style={{ flex: 1, minWidth: 220 }}>
                            <div className="row">
                              <b style={{ fontSize: 15 }}>{fa.ext}</b>
                              <span className="badge b-gray">{fa.category}</span>
                              <span className={`badge ${badge.cls}`}>{badge.txt}</span>
                              <span className="xs">当前打开程序：<b>{fa.currentAppName}</b></span>
                            </div>
                            <div className="xs" style={{ marginTop: 3, color: isBad ? "#991b1b" : "#475569" }}>{fa.problemDetail}</div>
                            {fa.currentExePath && <div className="mono">{fa.currentExePath}</div>}
                          </div>
                          <div className="row" style={{ flexShrink: 0, flexWrap: "wrap", justifyContent: "flex-end" }}>
                            {fa.candidates.slice(0, 2).map((cand) => (
                              <button
                                key={cand.exePath}
                                className={`btn btn-s ${isBad ? "btn-p" : "btn-o"}`}
                                disabled={busy !== ""}
                                onClick={() => void runAct(`fix_${fa.ext}`, "修复文件关联失败", async () => {
                                  const next = await api.repairFileAssociation(fa.ext, cand.exePath);
                                  setAssocList(next);
                                  setToolMsg(`已将「${fa.ext}」默认关联指向「${cand.name}」并刷新桌面图标缓存！（若 Win11 对 .pdf 弹出确认框，勾选始终使用即可）`);
                                })}
                              >
                                <span>改绑为 {cand.name}</span>
                              </button>
                            ))}
                            <button
                              className="btn btn-o btn-s"
                              disabled={busy !== ""}
                              onClick={() => void api.openDefaultAppsPanel(fa.ext)}
                            >
                              <span>系统选择…</span>
                            </button>
                          </div>
                        </div>
                      );
                    })
                  )}
                </section>
              </>
            )}

            {toolSub === "chat_remnant" && (
              <>
                <section className="card col">
                  <div className="row-sb">
                    <div style={{ flex: 1, minWidth: 260 }}>
                      <div className="row">
                        <b style={{ fontSize: 15.5 }}>微信 / 企业微信存储空间专项透视与分类安全瘦身</b>
                        <span className="badge b-safe">🔒 硬件级锁死 Msg/*.db 聊天记录库</span>
                      </div>
                      <div className="sub">自动跨盘追踪自定义存储目录与资料备份目录；拆解出<b>朋友圈临时缓存、BLAKE3 逐字节核验的 `(1)/(2)` 同目录重复接收件、超期群聊自动缓存视频</b>，全数移入回收站可还原。</div>
                    </div>
                    <div className="row">
                      <select className="inp" value={chatAgeDays} onChange={(e) => setChatAgeDays(Number(e.target.value))}>
                        <option value={30}>群视频：超过 30 天（1个月）</option>
                        <option value={90}>群视频：超过 90 天（3个月·推荐）</option>
                        <option value={180}>群视频：超过 180 天（半年）</option>
                        <option value={0}>群视频：全部缓存视频</option>
                      </select>
                      <button
                        className="btn btn-p"
                        disabled={busy !== ""}
                        onClick={() => void runAct("chatScan", "扫描微信/企微目录失败", async () => {
                          setToolMsg(null);
                          const res = await api.scanChatStorage(chatAgeDays);
                          setChatInfo(res);
                          setChatSel(new Set(res.buckets.filter((b) => b.cleanable && b.defaultChecked && b.sizeBytes > 0).map((b) => b.id)));
                        })}
                      >
                        <Search size={14} className={busy === "chatScan" ? "spin" : ""} />
                        <span>{busy === "chatScan" ? "正在深度透视..." : "透视微信/企微空间"}</span>
                      </button>
                    </div>
                  </div>

                  {chatInfo && (
                    <>
                      {chatInfo.detectedRoots.length === 0 ? (
                        <div className="xs">未在本机检测到微信或企业微信本地数据目录。</div>
                      ) : (
                        <>
                          <div className="banner bn-info">
                            <span>
                              已定位目录：{chatInfo.detectedRoots.join(" ； ")} · 可安全瘦身 <b>{fmtBytes(chatInfo.cleanableBytes)}</b>（已底层锁定保护聊天数据库与唯一原件 <b>{fmtBytes(chatInfo.protectedBytes)}</b>）
                            </span>
                          </div>
                          {chatInfo.buckets.map((b) => {
                            const checked = chatSel.has(b.id);
                            const isExp = chatExp.has(b.id);
                            return (
                              <div className="item-box col" style={{ background: !b.cleanable ? "#f0fdf4" : "#fff" }} key={b.id}>
                                <div className="row-sb">
                                  <div className="row" style={{ flex: 1, minWidth: 0, flexWrap: "nowrap", alignItems: "flex-start" }}>
                                    {b.cleanable && (
                                      <input
                                        type="checkbox"
                                        className="chk"
                                        style={{ marginTop: 3 }}
                                        checked={checked}
                                        disabled={b.sizeBytes === 0}
                                        onChange={() => toggleSet(setChatSel, b.id)}
                                      />
                                    )}
                                    <div style={{ minWidth: 0 }}>
                                      <div className="row">
                                        <span className="badge b-gray">{b.appName}</span>
                                        <b>{b.categoryTitle}</b>
                                        <span className={`badge ${!b.cleanable ? "b-safe" : b.sizeBytes > 0 ? "b-warn" : "b-gray"}`}>
                                          {fmtBytes(b.sizeBytes)}（{b.fileCount} 项）
                                        </span>
                                      </div>
                                      <div className="tip">🛡️ {b.safetyNote}</div>
                                    </div>
                                  </div>
                                  <div className="row" style={{ flexShrink: 0 }}>
                                    {b.sampleFiles.length > 0 && (
                                      <button className="btn btn-o btn-s" onClick={() => toggleSet(setChatExp, b.id)}>
                                        <span>{isExp ? "收起样本" : "预览样本"}</span>
                                      </button>
                                    )}
                                    <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(b.pathHint)}><FolderOpen size={13} /><span>打开目录</span></button>
                                  </div>
                                </div>
                                {isExp && b.sampleFiles.length > 0 && (
                                  <div className="samples">
                                    {b.sampleFiles.map((sf) => (
                                      <div className="sample-row" key={sf}>
                                        <span className="mono">{sf}</span>
                                        <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(sf)}>定位</button>
                                      </div>
                                    ))}
                                  </div>
                                )}
                              </div>
                            );
                          })}
                          <div className="row-sb">
                            <span className="xs">💡 如需跨文件夹排查散落在不同群聊与项目目录的同名文档，可前往左侧「闲时文件查重」。</span>
                            <button
                              className="btn btn-ok"
                              disabled={busy !== "" || chatSel.size === 0}
                              onClick={() => void runAct("chatClean", "清理微信/企微冗余失败", async () => {
                                const res = await api.cleanChatStorage(Array.from(chatSel), chatAgeDays);
                                setToolMsg(`${res.message}，共释放 ${fmtBytes(res.freedBytes)}！`);
                                const refreshed = await api.scanChatStorage(chatAgeDays);
                                setChatInfo(refreshed);
                                setChatSel(new Set());
                                await syncDiskAndHist();
                              })}
                            >
                              <Trash2 size={14} /><span>{busy === "chatClean" ? "正在移入回收站..." : "将已选微信/企微冗余项移入回收站"}</span>
                            </button>
                          </div>
                        </>
                      )}
                    </>
                  )}
                </section>

                <section className="card col">
                  <div className="row-sb">
                    <div>
                      <div className="row">
                        <b style={{ fontSize: 15.5 }}>办公软件静默升级残留“历史旧版本尸骸”专清</b>
                        <span className="badge b-safe">双重保护最新激活版本 + 运行中目录</span>
                      </div>
                      <div className="sub">自动排查 WPS、飞书、企业微信、Chrome/Edge、VS Code 及 NVIDIA 显卡驱动升级后遗留在 C 盘的废弃老版本号目录（常可腾出 1~5 GB）。</div>
                    </div>
                    <button
                      className="btn btn-p"
                      disabled={busy !== ""}
                      onClick={() => void runAct("remScan", "扫描旧版本残留失败", async () => {
                        const list = await api.scanAppRemnants();
                        setRemnants(list);
                        setRemnantSel(new Set(list.filter((x) => x.canClean).map((x) => x.path)));
                      })}
                    >
                      <Search size={14} className={busy === "remScan" ? "spin" : ""} />
                      <span>{busy === "remScan" ? "扫描中..." : "扫描旧版本残留"}</span>
                    </button>
                  </div>

                  {remnants && (
                    remnants.length === 0 ? (
                      <div className="banner bn-ok"><CheckCircle2 size={17} /><span>非常干净！未检测到堆积的历史旧版本软件残留目录。</span></div>
                    ) : (
                      <>
                        {remnants.map((r) => (
                          <div className="item-box row-sb" style={{ background: "#fff" }} key={r.id}>
                            <label className="row" style={{ flex: 1, minWidth: 0, cursor: r.canClean ? "pointer" : "not-allowed", flexWrap: "nowrap" }}>
                              <input
                                type="checkbox"
                                className="chk"
                                checked={remnantSel.has(r.path)}
                                disabled={!r.canClean}
                                onChange={() => toggleSet(setRemnantSel, r.path)}
                              />
                              <div style={{ minWidth: 0 }}>
                                <div className="row">
                                  <b>{r.appName}</b>
                                  <span className="badge b-warn">废弃旧版: {r.oldVersion}</span>
                                  <span className="badge b-safe">✓ 已保留当前新版: {r.keptVersion}</span>
                                  <span className="xs">更新于 {fmtDate(r.modifiedTs)}</span>
                                  {r.requiresAdmin && <span className="badge b-deep">系统目录（需管理员）</span>}
                                </div>
                                <div className="mono">{r.path}</div>
                              </div>
                            </label>
                            <div className="row" style={{ flexShrink: 0 }}>
                              <b>{fmtBytes(r.sizeBytes)}</b>
                              <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(r.path)}><FolderOpen size={13} /><span>定位</span></button>
                            </div>
                          </div>
                        ))}
                        <div className="row-sb">
                          <span className="xs">🛡️ 所有清理的旧版目录均移入 Windows 回收站，安全可逆。</span>
                          <button
                            className="btn btn-ok"
                            disabled={busy !== "" || remnantSel.size === 0}
                            onClick={() => void runAct("remClean", "清理旧版残留失败", async () => {
                              const res = await api.cleanAppRemnants(Array.from(remnantSel));
                              setToolMsg(`${res.message}，共腾出 ${fmtBytes(res.freedBytes)}！`);
                              const next = await api.scanAppRemnants();
                              setRemnants(next);
                              setRemnantSel(new Set());
                              await syncDiskAndHist();
                            })}
                          >
                            <Trash2 size={14} /><span>将已选旧版残骸移入回收站</span>
                          </button>
                        </div>
                      </>
                    )
                  )}
                </section>
              </>
            )}

            {toolSub === "folders" && (
              <section className="card col">
                <div className="row-sb">
                  <div>
                    <div className="row">
                      <HardDrive size={17} color="#2563eb" />
                      <b style={{ fontSize: 15.5 }}>C 盘个人与应用目录体积排行榜 Top 20（穿透揪出“海量小文件”空间黑洞）</b>
                    </div>
                    <div className="sub">弥补“单个大文件扫描”发现不了 10 万个小碎文件吃掉几十 GB 的盲区；自动跳过已无损搬迁至其他盘的目录软链接（只读透视不误删）。</div>
                  </div>
                  <button
                    className="btn btn-p"
                    disabled={busy !== ""}
                    onClick={() => void runAct("heavyDir", "大目录透视失败", async () => {
                      setHeavyFolders(await api.scanHeavyFolders(20));
                    })}
                  >
                    <Search size={14} className={busy === "heavyDir" ? "spin" : ""} />
                    <span>{busy === "heavyDir" ? "8核并行统计中..." : "极速透视 C 盘大目录"}</span>
                  </button>
                </div>

                {!heavyFolders ? (
                  <div className="xs">点击右上角「极速透视 C 盘大目录」，3 秒列出当前吃掉 C 盘空间最多的前 20 个文件夹。</div>
                ) : heavyFolders.length === 0 ? (
                  <div className="banner bn-ok"><CheckCircle2 size={17} /><span>当前用户目录下未发现超过 20 MB 的大体积 C 盘文件夹。</span></div>
                ) : (
                  heavyFolders.map((hf, idx) => {
                    const maxBytes = heavyFolders[0]?.sizeBytes || 1;
                    const pct = Math.max(4, Math.round((hf.sizeBytes / maxBytes) * 100));
                    return (
                      <div className="item-box col" style={{ background: "#fff", gap: 5 }} key={hf.path}>
                        <div className="row-sb">
                          <div className="row">
                            <span className="badge b-warn">#{idx + 1}</span>
                            <b>{hf.name}</b>
                            <span className="badge b-gray">{hf.tag}</span>
                            <span className="xs">{hf.fileCount.toLocaleString()} 个文件</span>
                          </div>
                          <div className="row">
                            <b style={{ fontSize: 15, color: "#0f172a" }}>{fmtBytes(hf.sizeBytes)}</b>
                            <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(hf.path)}><FolderOpen size={13} /><span>打开定位</span></button>
                          </div>
                        </div>
                        <div className="bar" style={{ height: 7, margin: "2px 0" }}>
                          <div className={idx < 3 ? "f-warn" : "f-ok"} style={{ width: `${pct}%` }} />
                        </div>
                        <div className="mono">{hf.path}</div>
                        <div className="tip">💡 {hf.advice}</div>
                      </div>
                    );
                  })
                )}
              </section>
            )}

            {toolSub === "menu_aid" && (
              <>
                <section className="card col">
                  <div className="row-sb">
                    <div style={{ flex: 1, minWidth: 260 }}>
                      <div className="row">
                        <Wrench size={17} color="#2563eb" />
                        <b style={{ fontSize: 15.5 }}>🖨️ 局域网共享打图机报错（0x0000011b / 709 / bc4）& Win11 内网图纸共享盘一键打通</b>
                        {lanShareInfo && (
                          <span className={`badge ${lanShareInfo.printRpcFixed && lanShareInfo.smbNasUnlocked ? "b-safe" : "b-warn"}`}>
                            {lanShareInfo.printRpcFixed && lanShareInfo.smbNasUnlocked ? "✓ 局域网打印与图纸盘已全通" : "可一键打通兼容"}
                          </span>
                        )}
                      </div>
                      <div className="sub" style={{ marginTop: 4 }}>
                        <b>解决痛点：</b>① 系统更新后连部门<b>共享打印机/绘图仪报错 <code>0x0000011b / 0x00000709 / 0x00000bc4</code></b> 死活连不上；② <b>Win11（含 24H2）报错“组织的安全策略阻止未经身份验证的来宾访问”</b>导致打不开院内老 NAS 图纸服务器或部门共享文件夹。一键写入微软官方 RPC/SMB 兼容策略并自动重启打印服务即刻打通（随时支持一键恢复系统默认）。
                      </div>
                      {lanShareInfo && <div className="xs" style={{ color: "#1e40af", marginTop: 4 }}>当前状态：{lanShareInfo.statusSummary}</div>}
                    </div>
                    <div className="row" style={{ flexShrink: 0 }}>
                      {lanShareInfo && (lanShareInfo.printRpcFixed || lanShareInfo.smbNasUnlocked) && (
                        <button
                          className="btn btn-o btn-s"
                          disabled={busy !== ""}
                          onClick={() => void runAct("lanReset", "恢复默认共享策略失败", async () => {
                            setLanShareInfo(await api.setLanPrintShareFix(false));
                            setToolMsg("已恢复 Windows 默认的打印 RPC 与 SMB 签名安全限制策略。");
                          })}
                        >
                          <RotateCcw size={13} /><span>恢复系统默认</span>
                        </button>
                      )}
                      <button
                        className="btn btn-p btn-s"
                        disabled={busy !== "" || Boolean(lanShareInfo?.printRpcFixed && lanShareInfo?.smbNasUnlocked)}
                        onClick={() => void runAct("lanFix", "打通共享打印与图纸盘失败", async () => {
                          setLanShareInfo(await api.setLanPrintShareFix(true));
                          setToolMsg("已一键打通局域网共享打图机 (11b/709/bc4) 与 Win11 内网图纸共享盘访问策略，并已平滑重启打印后台服务！");
                        })}
                      >
                        <Zap size={13} />
                        <span>{lanShareInfo?.printRpcFixed && lanShareInfo?.smbNasUnlocked ? "✓ 已打通共享打印与图纸盘" : "⚡ 一键打通共享打图机与内网共享盘"}</span>
                      </button>
                    </div>
                  </div>
                </section>

                <section className="card col">
                  <div>
                    <b style={{ fontSize: 15.5 }}>日常办公四大高频小故障 · 一键自愈急救箱</b>
                    <div className="sub">把平时需要重启电脑或找网管处理的常见桌面、缩略图、打印卡死与网页解析故障，浓缩为一键安全自愈操作。</div>
                  </div>
                  <div className="aid-grid">
                    {([
                      [
                        "rebuild_icon_cache",
                        "桌面图标变白纸 / DWG与图片缩略图不显示",
                        "自动清理损坏的 IconCache 与 ThumbCache 缩略图数据库并平滑刷新桌面（桌面会闪烁约 1~2 秒，不影响已打开的办公软件）。",
                        "一键重建图标与缩略图",
                        "免管理员",
                      ],
                      [
                        "restart_explorer",
                        "任务栏卡死无响应 / 让右键瘦身立即生效",
                        "无需重启电脑，平滑重启 Windows 资源管理器外壳（已打开的 CAD、WPS、Office 文档窗口不受影响）。",
                        "平滑重启桌面外壳",
                        "免管理员",
                      ],
                      [
                        "reset_print_spooler",
                        "打印机 / 绘图仪晒图队列卡死“正在删除”",
                        "自动停止打印后台服务 (Spooler)，清空卡死的残余打印假死队列文件并重新拉起打印服务。",
                        "一键清堵重置打印队列",
                        "按需授权",
                      ],
                      [
                        "flush_dns",
                        "聊天正常但网页 / OA协同系统突然打不开",
                        "一键无损刷新本机污染或过期的 DNS 域名解析缓存（绝不改动本机固定 IP、网关及任何网卡配置）。",
                        "无损刷新 DNS 缓存",
                        "免管理员",
                      ],
                    ] as const).map(([aid, title, desc, btnLbl, tag]) => (
                      <div className="item-box col" style={{ background: "#fff", justifyContent: "space-between" }} key={aid}>
                        <div>
                          <div className="row-sb">
                            <b>{title}</b>
                            <span className={`badge ${tag === "免管理员" ? "b-safe" : "b-warn"}`}>{tag}</span>
                          </div>
                          <div className="sub" style={{ marginTop: 4 }}>{desc}</div>
                        </div>
                        <div style={{ marginTop: 8 }}>
                          <button
                            className="btn btn-o btn-s"
                            disabled={busy !== ""}
                            onClick={() => void runAct(`aid_${aid}`, "执行急救操作失败", async () => {
                              setToolMsg(null);
                              const res = await api.runFirstAid(aid);
                              if (res.success) setToolMsg(res.message);
                              else setErr(res.message);
                            })}
                          >
                            <Wrench size={13} /><span>{busy === `aid_${aid}` ? "正在修复..." : btnLbl}</span>
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </section>

                <section className="card col">
                  <div className="row-sb">
                    <div style={{ flex: 1, minWidth: 260 }}>
                      <div className="row">
                        <b style={{ fontSize: 15.5 }}>鼠标右键菜单转圈卡顿（2~3 秒才弹出）无损瘦身</b>
                        <span className="badge b-safe">免提权 · 系统原生 Shell Blocked 协议</span>
                      </div>
                      <div className="sub">自动过滤保护 Windows 系统核心菜单与 7-Zip/WinRAR/CAD 常用扩展，揪出拖慢右键弹出速度的网盘同步钩子、显卡慢速面板与推广菜单；<b>不删原注册表项，随时一键还原</b>。</div>
                    </div>
                    <div className="row">
                      <button className="btn btn-o btn-s" disabled={busy !== ""} onClick={() => void runAct("cmLoad", "刷新右键列表失败", async () => { setCmInfo(await api.getContextMenus()); })}>
                        <RefreshCw size={13} className={busy === "cmLoad" ? "spin" : ""} /><span>刷新</span>
                      </button>
                      {cmInfo?.hasBackup && (
                        <button className="btn btn-o btn-s" disabled={busy !== ""} onClick={() => void runAct("cmRestore", "还原右键菜单失败", async () => {
                          setCmInfo(await api.restoreContextMenus());
                          setToolMsg("已按本地备份快照完整恢复所有右键菜单扩展（点击上方『平滑重启桌面外壳』即可立即显现）！");
                        })}>
                          <RotateCcw size={13} /><span>一键恢复原状</span>
                        </button>
                      )}
                      <button
                        className="btn btn-p btn-s"
                        disabled={busy !== "" || !cmInfo || cmInfo.recommendCount === 0}
                        onClick={() => void runAct("cmOpt", "一键瘦身右键菜单失败", async () => {
                          const next = await api.applyRecommendedContextMenus();
                          setCmInfo(next);
                          setToolMsg("已一键停用拖慢右键速度的臃肿扩展（可点击上方急救箱『平滑重启桌面外壳』立即体验秒弹效果）！");
                        })}
                      >
                        <Zap size={13} />
                        <span>{cmInfo && cmInfo.recommendCount > 0 ? `一键停用臃肿右键项 (${cmInfo.recommendCount})` : "✓ 推荐瘦身项已就绪"}</span>
                      </button>
                    </div>
                  </div>

                  {!cmInfo ? (
                    <div className="xs">正在读取本机第三方右键 Shell 扩展组件…</div>
                  ) : cmInfo.items.length === 0 ? (
                    <div className="banner bn-ok"><CheckCircle2 size={17} /><span>未检测到拖慢系统的第三方臃肿右键 Shell 扩展，您的右键菜单非常精简。</span></div>
                  ) : (
                    cmInfo.items.map((it) => {
                      const adv =
                        it.advice === "recommend_disable" ? { cls: "b-warn", txt: "建议停用提速" }
                        : it.advice === "keep" ? { cls: "b-safe", txt: "常用工具建议保留" }
                        : { cls: "b-gray", txt: "按需自选" };
                      return (
                        <div className="item-box row-sb" style={{ background: !it.enabled ? "#f8fafc" : "#fff" }} key={it.clsid}>
                          <div style={{ flex: 1, minWidth: 0 }}>
                            <div className="row">
                              <b>{it.name}</b>
                              <span className={`badge ${it.enabled ? "b-warn" : "b-safe"}`}>{it.enabled ? "当前：启用中" : "✓ 已停用加载"}</span>
                              <span className={`badge ${adv.cls}`}>{adv.txt}</span>
                              <span className="badge b-gray">{it.scopeLabel}</span>
                            </div>
                            <div className="sub" style={{ marginTop: 2 }}>{it.reason}</div>
                            <div className="mono">{it.dllPath} ({it.clsid})</div>
                          </div>
                          <button
                            className={`btn btn-s ${it.enabled ? "btn-p" : "btn-o"}`}
                            disabled={busy !== ""}
                            onClick={() => void runAct(`cm_${it.clsid}`, "切换右键菜单状态失败", async () => {
                              const next = await api.setContextMenuState(it.clsid, !it.enabled);
                              setCmInfo(next);
                              setToolMsg(`已${it.enabled ? "停用" : "恢复"}「${it.name}」右键扩展（平滑重启桌面外壳后即刻生效）。`);
                            })}
                          >
                            {it.enabled ? "停用此右键项" : "恢复此右键项"}
                          </button>
                        </div>
                      );
                    })
                  )}
                </section>
              </>
            )}
          </>
        )}

        {tab === "deepcare" && (
          <>
            <div className="sub-tabs">
              {([
                ["giant", "🐘 休眠与系统组件瘦身"],
                ["compact", "📦 软件压缩与卸载清残"],
                ["font", "🔤 启动卡字体与乱码修复"],
                ["health", "🩺 长期开机回血与挂机保活"],
              ] as const).map(([k, lbl]) => (
                <button
                  key={k}
                  className={deepSub === k ? "on" : ""}
                  onClick={() => {
                    setDeepSub(k);
                    setDeepMsg(null);
                    void runAct("deepSwitch", "读取模块状态失败", () => loadDeepSub(k));
                  }}
                >
                  {lbl}
                </button>
              ))}
            </div>

            {deepMsg && <div className="banner bn-ok"><CheckCircle2 size={17} /><span>{deepMsg}</span></div>}

            {deepSub === "giant" && (
              <>
                <div className="banner bn-info" style={{ alignItems: "flex-start" }}>
                  <div>
                    <b>💡 解决什么问题：</b>
                    <span>很多办公电脑清完常规垃圾、搬走桌面和微信后，C 盘依然莫名少了十几到三十多 GB。元凶往往是系统开机即预占的<b>隐藏休眠文件 (hiberfil.sys)</b>、积压的 <b>Windows 更新下载包</b>以及系统历次升级后被取代的 <b>WinSxS 旧版系统组件备份</b>。本页可为您一站式无损收回这些系统级巨兽空间。</span>
                  </div>
                </div>

                <section className="card col">
                  <div className="row-sb">
                    <div style={{ flex: 1, minWidth: 260 }}>
                      <div className="row">
                        <HardDrive size={17} color="#2563eb" />
                        <b style={{ fontSize: 15.5 }}>系统休眠预留文件 (C:\hiberfil.sys) 智能分级瘦身</b>
                        {giantsInfo && (
                          <span className={`badge ${giantsInfo.hasBattery ? "b-warn" : "b-safe"}`}>
                            硬件识别：{giantsInfo.deviceKindLabel}
                          </span>
                        )}
                      </div>
                      <div className="sub" style={{ marginTop: 4 }}>
                        <b>问题说明：</b>不管电脑是否长期开机不关，Windows 默认都会在 C 盘硬占约物理内存 40%～75% 的空间存放休眠文件（32G 内存约占 13～24 GB）。对于插电长期开机的台式机，该文件平时完全闲置无用；精简或关闭后<b>无需重启即刻释放空间，对正在画图的 CAD/WPS、锁屏、睡眠 0 影响</b>。
                      </div>
                    </div>
                    <button
                      className="btn btn-o btn-s"
                      disabled={busy !== ""}
                      onClick={() => void runAct("giantLoad", "刷新状态失败", async () => { setGiantsInfo(await api.getSystemGiants()); })}
                    >
                      <RefreshCw size={13} className={busy === "giantLoad" ? "spin" : ""} /><span>刷新检测</span>
                    </button>
                  </div>

                  {!giantsInfo ? (
                    <div className="xs">正在检测本机电源架构与系统盘预留文件体积…</div>
                  ) : (
                    <>
                      {giantsInfo.hasBattery && (
                        <div className="banner bn-warn">
                          <AlertTriangle size={17} />
                          <span>检测到当前设备为<b>带电池的笔记本电脑</b>：建议保留休眠或仅选【稳妥精简模式】，防止外出未插电耗尽电量时丢失未保存的图纸文档。</span>
                        </div>
                      )}

                      <div className="item-box col" style={{ background: "#fff" }}>
                        <div className="row-sb">
                          <div className="row">
                            <b>当前休眠文件占用：{fmtBytes(giantsInfo.hiberfilBytes)}</b>
                            <span className={`badge ${giantsInfo.hiberMode === "off" ? "b-safe" : giantsInfo.hiberMode === "reduced" ? "b-gray" : "b-warn"}`}>
                              {giantsInfo.hiberModeLabel}
                            </span>
                            <span className="xs">本机物理内存：{fmtBytes(giantsInfo.totalRamBytes)}</span>
                          </div>
                        </div>

                        <div className="row" style={{ marginTop: 6 }}>
                          <button
                            className="btn btn-o"
                            disabled={busy !== "" || giantsInfo.hiberMode === "reduced"}
                            onClick={() => void runAct("hiberRed", "设置精简休眠失败", async () => {
                              const res = await api.setHibernationMode("reduced");
                              setDeepMsg(res.message);
                              setGiantsInfo(await api.getSystemGiants());
                              await syncDiskAndHist();
                            })}
                          >
                            <span>稳妥精简模式（保留快速启动{giantsInfo.estSaveReducedBytes > 0 ? ` · 约省 ${fmtBytes(giantsInfo.estSaveReducedBytes)}` : ""}）</span>
                          </button>

                          <button
                            className={giantsInfo.hasBattery ? "btn btn-o" : "btn btn-p"}
                            disabled={busy !== "" || giantsInfo.hiberMode === "off"}
                            onClick={() => void runAct("hiberOff", "关闭系统休眠失败", async () => {
                              const res = await api.setHibernationMode("off");
                              setDeepMsg(res.message);
                              setGiantsInfo(await api.getSystemGiants());
                              await syncDiskAndHist();
                            })}
                          >
                            <Zap size={14} />
                            <span>
                              {giantsInfo.hasBattery ? "彻底关闭休眠（笔记本谨慎）" : "台式机彻底关闭休眠（推荐"}
                              {!giantsInfo.hasBattery && (giantsInfo.estSaveOffBytes > 0 ? ` · 立省 ${fmtBytes(giantsInfo.estSaveOffBytes)}）` : "）")}
                            </span>
                          </button>

                          {giantsInfo.hiberMode !== "full" && (
                            <button
                              className="btn btn-o btn-s"
                              disabled={busy !== ""}
                              onClick={() => void runAct("hiberFull", "恢复默认休眠失败", async () => {
                                const res = await api.setHibernationMode("full");
                                setDeepMsg(res.message);
                                setGiantsInfo(await api.getSystemGiants());
                                await syncDiskAndHist();
                              })}
                            >
                              <RotateCcw size={13} /><span>恢复系统默认休眠</span>
                            </button>
                          )}
                        </div>
                      </div>

                      <div className="item-box row-sb" style={{ background: "#f0fdf4", borderColor: "#bbf7d0" }}>
                        <div>
                          <div className="row">
                            <b>系统虚拟内存交换文件 (C:\pagefile.sys)</b>
                            <span className="badge b-safe">🔒 已底层锁定保护 · 当前 {fmtBytes(giantsInfo.pagefileBytes)}</span>
                          </div>
                          <div className="xs" style={{ color: "#166534", marginTop: 2 }}>
                            🛡️ 安全说明：虚拟内存不同于休眠文件，它是长期开机同时打开多张大型 CAD / BIM 图纸防内存溢出闪退的安全垫，本软件底层硬编码严禁关闭或删除。
                          </div>
                        </div>
                      </div>
                    </>
                  )}
                </section>

                <section className="card col">
                  <div className="row-sb">
                    <div style={{ flex: 1, minWidth: 260 }}>
                      <div className="row">
                        <b style={{ fontSize: 15.5 }}>Windows 系统自动更新积压补丁安装包清理</b>
                        <span className="badge b-safe">不影响已安装的系统安全补丁</span>
                      </div>
                      <div className="sub" style={{ marginTop: 4 }}>
                        <b>问题说明：</b>解决 Windows 后台自动下载系统更新或补丁升级完成后，遗留在 <code>SoftwareDistribution\Download</code> 与传递优化目录中的数 GB 旧安装包长期不释放占满 C 盘的问题。
                      </div>
                    </div>
                    <button
                      className="btn btn-p"
                      disabled={busy !== "" || !giantsInfo || (giantsInfo.winUpdateCacheBytes === 0 && giantsInfo.winUpdateFileCount === 0)}
                      onClick={() => void runAct("wuClean", "清理更新残留失败", async () => {
                        const res = await api.cleanWindowsUpdateCache();
                        setDeepMsg(`${res.message}，释放 ${fmtBytes(res.freedBytes)}！`);
                        setGiantsInfo(await api.getSystemGiants());
                        await syncDiskAndHist();
                      })}
                    >
                      <Trash2 size={14} />
                      <span>{busy === "wuClean" ? "正在安全清理..." : "一键清理更新积压缓存"}</span>
                    </button>
                  </div>

                  {giantsInfo && (
                    <div className="item-box row-sb" style={{ background: "#fff" }}>
                      <div>
                        <div className="row">
                          <b>检测到已下载的更新缓存残留：{fmtBytes(giantsInfo.winUpdateCacheBytes)}</b>
                          <span className="badge b-gray">{giantsInfo.winUpdateFileCount} 个缓存文件</span>
                        </div>
                        {giantsInfo.winUpdatePaths.length > 0 && (
                          <div className="mono" style={{ marginTop: 3 }}>{giantsInfo.winUpdatePaths.join(" ； ")}</div>
                        )}
                      </div>
                    </div>
                  )}
                </section>

                <section className="card col">
                  <div className="row-sb">
                    <div style={{ flex: 1, minWidth: 260 }}>
                      <div className="row">
                        <b style={{ fontSize: 15.5 }}>Windows 组件存储库 (C:\Windows\WinSxS) 陈旧冗余组件官方收拢</b>
                        <span className="badge b-safe">Dism++ 同款 · 微软官方内置安全引擎</span>
                      </div>
                      <div className="sub" style={{ marginTop: 4 }}>
                        <b>问题说明：</b>Windows 每次安装月度安全更新后，都会把已被淘汰的旧版本系统文件继续留在 <code>WinSxS</code> 目录中，长期使用的电脑常膨胀到 10～20 GB。点击右侧按钮将调用微软官方 <code>DISM /StartComponentCleanup</code> 安全合并收拢旧版组件（耗时约 1～3 分钟，不影响任何现有系统功能，通常可再省出 2～8 GB）。
                      </div>
                    </div>
                    <button
                      className="btn btn-o"
                      disabled={busy !== ""}
                      onClick={() => void runAct("winsxsClean", "收拢 WinSxS 组件库失败", async () => {
                        const res = await api.cleanWinsxsStore();
                        setDeepMsg(res.freedBytes > 0 ? `${res.message}，本次实测腾出 C 盘空间 ${fmtBytes(res.freedBytes)}！` : res.message);
                        await syncDiskAndHist();
                      })}
                    >
                      <Wrench size={14} className={busy === "winsxsClean" ? "spin" : ""} />
                      <span>{busy === "winsxsClean" ? "官方引擎后台收拢中(约1~3分钟)..." : "一键收拢 WinSxS 陈旧组件"}</span>
                    </button>
                  </div>
                </section>
              </>
            )}

            {deepSub === "compact" && (
              <>
                <div className="banner bn-info" style={{ alignItems: "flex-start" }}>
                  <div>
                    <b>💡 解决什么问题：</b>
                    <span>设计院电脑 C 盘装有 AutoCAD、Revit、Adobe、Office 等几十 GB 的专业大软件——<b>既不能删，也不能强行搬到 D 盘（硬搬会破坏注册表和插件导致打不开）</b>；同时以前卸载掉的老软件常在 <code>AppData</code> 留下几个 G 的孤儿目录。本页通过<b>系统内核透明无损压缩</b>与<b>卸载孤儿深挖</b>，在不删除、不搬动在用软件的前提下再为 C 盘榨出 5～20 GB 空间。</span>
                  </div>
                </div>

                <section className="card col">
                  <div className="row-sb">
                    <div style={{ flex: 1, minWidth: 260 }}>
                      <div className="row">
                        <b style={{ fontSize: 15.5 }}>C 盘大型专业软件「系统原生 WOF 透明无损压缩 (XPRESS8K)」</b>
                        <span className="badge b-safe">CompactGUI 同款 · 不改路径 · 随时一键解压还原</span>
                      </div>
                      <div className="sub" style={{ marginTop: 4 }}>
                        <b>工作原理与安全性：</b>调用 Windows 10/11 内核自带的二进制透明压缩算法对静态软件目录原地瘦身（通常可压缩 25%～45%）。<b>软件路径与文件一字不改、双击照常使用无感知</b>，在固态硬盘 + 多核 CPU 上因磁盘读取量变小打开速度不降反升！
                      </div>
                    </div>
                    <div className="row">
                      <button
                        className="btn btn-o btn-s"
                        disabled={busy !== ""}
                        onClick={async () => {
                          try {
                            const dirs = await api.pickFoldersDialog();
                            if (dirs[0]) {
                              await runAct("cmpPick", "检查所选软件目录失败", async () => {
                                const item = await api.inspectCompactDir(dirs[0]);
                                setCompactApps((prev) => {
                                  const rest = (prev ?? []).filter((x) => x.path.toLowerCase() !== item.path.toLowerCase());
                                  return [item, ...rest];
                                });
                              });
                            }
                          } catch (e) { setErr(String(e)); }
                        }}
                      >
                        <Plus size={13} /><span>自选其他 C 盘软件目录…</span>
                      </button>
                      <button
                        className="btn btn-p btn-s"
                        disabled={busy !== ""}
                        onClick={() => void runAct("cmpScan", "扫描 C 盘软件目录失败", async () => {
                          setCompactApps(await api.scanCompactableApps());
                        })}
                      >
                        <RefreshCw size={13} className={busy === "cmpScan" ? "spin" : ""} />
                        <span>{busy === "cmpScan" ? "正在透视体积..." : "重新扫描 C 盘大软件"}</span>
                      </button>
                    </div>
                  </div>

                  {!compactApps ? (
                    <div className="xs">正在自动扫描 C:\Program Files 等目录下的大型软件体积与可压缩空间…</div>
                  ) : compactApps.length === 0 ? (
                    <div className="xs">未在默认安装目录检出超过 100 MB 的第三方大型软件，您可点击右上角「自选其他 C 盘软件目录…」指定。</div>
                  ) : (
                    compactApps.map((app) => (
                      <div className="item-box col" style={{ background: "#fff" }} key={app.path}>
                        <div className="row-sb">
                          <div style={{ flex: 1, minWidth: 240 }}>
                            <div className="row">
                              <b>{app.name}</b>
                              <span className="badge b-gray">{app.tag}</span>
                              {app.isCompressed ? (
                                <span className="badge b-safe">✓ 已透明压缩 · 已省 {fmtBytes(app.savedBytes)} ({app.ratioPercent}%)</span>
                              ) : app.estFurtherSaveBytes > 0 ? (
                                <span className="badge b-warn">未压缩 · 预计可省约 {fmtBytes(app.estFurtherSaveBytes)}</span>
                              ) : (
                                <span className="badge b-gray">内部多为已压缩资源</span>
                              )}
                              {app.activeRunning && <span className="badge b-deep">⚠️ 软件运行中（建议先关闭再压缩）</span>}
                            </div>
                            <div className="xs" style={{ marginTop: 3 }}>
                              软件原始逻辑大小：<b>{fmtBytes(app.logicalBytes)}</b> · 当前实际占 C 盘物理空间：<b>{fmtBytes(app.physicalBytes)}</b>
                            </div>
                            <div className="mono">{app.path}</div>
                          </div>
                          <div className="row" style={{ flexShrink: 0 }}>
                            <button
                              className="btn btn-p btn-s"
                              disabled={busy !== ""}
                              onClick={() => void runAct(`cmp_${app.path}`, "执行透明压缩失败", async () => {
                                const { item, result } = await api.compactAppDirectory(app.path, true);
                                setCompactApps((prev) => (prev ?? []).map((x) => (x.path === app.path ? item : x)));
                                setDeepMsg(`「${item.name}」透明无损压缩完成！当前实际少占 C 盘 ${fmtBytes(item.savedBytes)}（节省 ${item.ratioPercent}%，本次新释放 ${fmtBytes(result.freedBytes)}）。`);
                                await syncDiskAndHist();
                              })}
                            >
                              <Zap size={13} />
                              <span>{busy === `cmp_${app.path}` ? "正在透明压缩..." : app.isCompressed ? "增量补压新文件" : "一键透明无损压缩"}</span>
                            </button>
                            {app.savedBytes > 1024 * 1024 && (
                              <button
                                className="btn btn-o btn-s"
                                disabled={busy !== ""}
                                onClick={() => void runAct(`uncmp_${app.path}`, "解压还原失败", async () => {
                                  const { item, result } = await api.compactAppDirectory(app.path, false);
                                  setCompactApps((prev) => (prev ?? []).map((x) => (x.path === app.path ? item : x)));
                                  setDeepMsg(result.message);
                                  await syncDiskAndHist();
                                })}
                              >
                                <RotateCcw size={13} /><span>还原未压缩</span>
                              </button>
                            )}
                          </div>
                        </div>
                      </div>
                    ))
                  )}
                </section>

                <section className="card col">
                  <div className="row-sb">
                    <div style={{ flex: 1, minWidth: 260 }}>
                      <div className="row">
                        <b style={{ fontSize: 15.5 }}>已卸载老软件遗留「AppData 孤儿大目录」六层防误删深挖</b>
                        <span className="badge b-safe">BCUninstaller 同款 · 自动豁免在用与绿色软件</span>
                      </div>
                      <div className="sub" style={{ marginTop: 4 }}>
                        <b>问题说明：</b>电脑用久后，以前装过又卸载掉的老插件、旧试用软件常在 <code>AppData</code> 留下几百 MB 到数 GB 的孤儿数据目录。底层自动交叉比对<b>已安装软件表、程序目录、桌面/开始菜单快捷方式、运行进程及目录内最近读写时间</b>，仅列出主程序早已卸载且长期闲置的大目录供确认移入回收站。
                      </div>
                    </div>
                    <div className="row">
                      <select className="inp" value={orphanDays} onChange={(e) => setOrphanDays(Number(e.target.value))}>
                        <option value={60}>闲置超 60 天未变动</option>
                        <option value={90}>闲置超 90 天未变动（推荐）</option>
                        <option value={180}>闲置超 180 天未变动（极稳妥）</option>
                      </select>
                      <button
                        className="btn btn-p"
                        disabled={busy !== ""}
                        onClick={() => void runAct("orpScan", "扫描卸载孤儿目录失败", async () => {
                          const list = await api.scanOrphanedAppdata(orphanDays);
                          setOrphans(list);
                          setOrphanSel(new Set());
                        })}
                      >
                        <Search size={14} className={busy === "orpScan" ? "spin" : ""} />
                        <span>{busy === "orpScan" ? "六层交叉核验中..." : "深挖卸载残留孤儿目录"}</span>
                      </button>
                    </div>
                  </div>

                  {orphans && (
                    orphans.length === 0 ? (
                      <div className="banner bn-ok"><CheckCircle2 size={17} /><span>非常干净！未发现超过 {orphanDays} 天未活动且大于 10 MB 的已卸载软件孤儿目录。</span></div>
                    ) : (
                      <>
                        {orphans.map((op) => (
                          <div className="item-box row-sb" style={{ background: "#fff" }} key={op.path}>
                            <label className="row" style={{ flex: 1, minWidth: 0, cursor: "pointer", flexWrap: "nowrap" }}>
                              <input
                                type="checkbox"
                                className="chk"
                                checked={orphanSel.has(op.path)}
                                onChange={() => toggleSet(setOrphanSel, op.path)}
                              />
                              <div style={{ minWidth: 0 }}>
                                <div className="row">
                                  <b>{op.name}</b>
                                  <span className="badge b-warn">{fmtBytes(op.sizeBytes)}（{op.fileCount} 个文件）</span>
                                  <span className="badge b-gray">{op.scopeLabel}</span>
                                  <span className="xs">最后活跃：{fmtDate(op.lastActiveTs)}（已闲置 {op.inactiveDays} 天）</span>
                                </div>
                                <div className="mono">{op.path}</div>
                              </div>
                            </label>
                            <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(op.path)}><FolderOpen size={13} /><span>打开核实</span></button>
                          </div>
                        ))}
                        <div className="row-sb">
                          <span className="xs">🛡️ 为确保稳妥，默认不自动全选；请确认该软件确实已不再使用后勾选，清理后整目录移入回收站可随时还原。</span>
                          <button
                            className="btn btn-ok"
                            disabled={busy !== "" || orphanSel.size === 0}
                            onClick={() => void runAct("orpClean", "清理孤儿残留目录失败", async () => {
                              const res = await api.cleanOrphanedAppdata(Array.from(orphanSel));
                              setDeepMsg(`${res.message}，释放 C 盘空间 ${fmtBytes(res.freedBytes)}！`);
                              setOrphans(await api.scanOrphanedAppdata(orphanDays));
                              setOrphanSel(new Set());
                              await syncDiskAndHist();
                            })}
                          >
                            <Trash2 size={14} /><span>将已选孤儿残留目录移入回收站</span>
                          </button>
                        </div>
                      </>
                    )
                  )}
                </section>
              </>
            )}

            {deepSub === "font" && (
              <>
                <div className="banner bn-info" style={{ alignItems: "flex-start" }}>
                  <div>
                    <b>💡 解决什么问题：</b>
                    <span>设计院电脑长期打开各地发来的图纸与标书，容易积累上千款字体导致系统字体索引缓存膨胀损坏，表现为 <b>CAD、WPS、Word 打开时卡在「正在加载字体…」几十秒假死</b>；此外用户目录重复安装的 <code>_0 / _1</code> 同名字体副本易引发钢筋符号、公文标题乱码变问号。</span>
                  </div>
                </div>

                <section className="card col">
                  <div className="row-sb">
                    <div style={{ flex: 1, minWidth: 260 }}>
                      <div className="row">
                        <b style={{ fontSize: 15.5 }}>Windows 字体索引缓存 (FontCache / FNTCACHE.DAT) 一键无损重建</b>
                        <span className="badge b-safe">🔒 100% 不删除任何已安装字体</span>
                      </div>
                      <div className="sub" style={{ marginTop: 4 }}>
                        <b>修复原理：</b>平滑重启 Windows 字体缓存服务并清空膨胀损坏的旧索引缓存，让系统自动重新建立干净紧凑的字体目录索引，彻底消除办公与制图软件启动读字体卡顿。
                      </div>
                    </div>
                    <div className="row">
                      <button className="btn btn-o btn-s" disabled={busy !== ""} onClick={() => void runAct("fontLoad", "读取字体状态失败", () => loadDeepSub("font"))}>
                        <RefreshCw size={13} className={busy === "fontLoad" ? "spin" : ""} /><span>刷新</span>
                      </button>
                      <button
                        className="btn btn-p"
                        disabled={busy !== ""}
                        onClick={() => void runAct("fontRebuild", "重建字体缓存失败", async () => {
                          const res = await api.rebuildFontCache();
                          setDeepMsg(res.message);
                          await loadDeepSub("font");
                        })}
                      >
                        <Wrench size={14} /><span>{busy === "fontRebuild" ? "正在重建索引..." : "一键重建字体缓存"}</span>
                      </button>
                    </div>
                  </div>

                  {fontInfo && (
                    <div className="item-box row-sb" style={{ background: "#fff" }}>
                      <div className="row">
                        <span>系统核心字体库：<b>{fontInfo.systemFontCount} 款</b> <span className="badge b-safe">只读锁定保护</span></span>
                        <span>当前用户安装字体：<b>{fontInfo.userFontCount} 款</b></span>
                        <span>当前字体索引缓存体积：<b>{fmtBytes(fontInfo.fontCacheBytes)}</b>（{fontInfo.fontCacheFiles} 个缓存库文件）</span>
                      </div>
                    </div>
                  )}
                </section>

                <section className="card col">
                  <div className="row-sb">
                    <div style={{ flex: 1, minWidth: 260 }}>
                      <div className="row">
                        <b style={{ fontSize: 15.5 }}>用户目录重复安装的冲突副本字体 (_0.ttf / _1.ttf / (1).ttf) 专清</b>
                        <span className="badge b-safe">BLAKE3 逐字节核验 · 仅清冗余副本</span>
                      </div>
                      <div className="sub" style={{ marginTop: 4 }}>
                        <b>问题说明：</b>多次双击安装同一套 CAD 或公文字体包时，Windows 会在用户目录生成带 <code>_0、_1</code> 后缀的重复字体文件，既拖慢软件字体下拉列表加载又易引发渲染冲突。本功能严格保护 <code>C:\Windows\Fonts</code> 系统字体库不动，仅清理内容完全一致的多余副本并移入回收站。
                      </div>
                    </div>
                  </div>

                  {!fontInfo ? (
                    <div className="xs">正在扫描字体目录…</div>
                  ) : fontInfo.duplicateFonts.length === 0 ? (
                    <div className="banner bn-ok"><CheckCircle2 size={17} /><span>未检测到重复安装的冲突字体副本，本机字体库非常整洁！</span></div>
                  ) : (
                    <>
                      {fontInfo.duplicateFonts.map((df) => (
                        <div className="item-box row-sb" style={{ background: "#fff" }} key={df.path}>
                          <label className="row" style={{ flex: 1, minWidth: 0, cursor: "pointer", flexWrap: "nowrap" }}>
                            <input
                              type="checkbox"
                              className="chk"
                              checked={fontSel.has(df.path)}
                              onChange={() => toggleSet(setFontSel, df.path)}
                            />
                            <div style={{ minWidth: 0 }}>
                              <div className="row">
                                <b>{df.fileName}</b>
                                <span className="badge b-warn">冗余重复副本 · {fmtBytes(df.sizeBytes)}</span>
                                <span className="badge b-safe">✓ 已保留原字体: {df.primaryPath.split(/[\\/]/).pop()}</span>
                              </div>
                              <div className="mono">{df.path}</div>
                            </div>
                          </label>
                          <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(df.path)}><FolderOpen size={13} /><span>定位</span></button>
                        </div>
                      ))}
                      <div className="row-sb">
                        <span className="xs">🛡️ 清理后同步移除当前用户注册表中的无效重复字体指向，原字体与系统字体 100% 不受影响。</span>
                        <button
                          className="btn btn-ok"
                          disabled={busy !== "" || fontSel.size === 0}
                          onClick={() => void runAct("fontClean", "清理重复字体失败", async () => {
                            const res = await api.cleanDuplicateFonts(Array.from(fontSel));
                            setDeepMsg(`${res.message}，释放 ${fmtBytes(res.freedBytes)}！`);
                            await loadDeepSub("font");
                            await syncDiskAndHist();
                          })}
                        >
                          <Trash2 size={14} /><span>将已选重复副本字体移入回收站</span>
                        </button>
                      </div>
                    </>
                  )}
                </section>
              </>
            )}

            {deepSub === "health" && (
              <>
                <div className="banner bn-info" style={{ alignItems: "flex-start" }}>
                  <div>
                    <b>💡 解决什么问题：</b>
                    <span>专为<b>常年开机不关、下班常需挂机</b>的设计人员机器打造：① <b>1 秒无损整理释放陈旧占用的物理内存与备用缓存池</b>（不关任何软件）；② 下班挂机渲染或拷几十 GB 大项目时<b>一键防休眠断网</b>（到点自动恢复节能）；③ 提前预警硬盘故障与 C 盘爆盘风险、释放无窗口僵尸进程并翻译软件闪退原因。</span>
                  </div>
                </div>

                <section className="card col">
                  <div className="row-sb">
                    <div style={{ flex: 1, minWidth: 260 }}>
                      <div className="row">
                        <Zap size={17} color="#2563eb" />
                        <b style={{ fontSize: 15.5 }}>长期开机「物理内存 & 系统备用缓存池」无损秒级整理回血</b>
                        <span className="badge b-safe">Mem Reduct 同款 · 100% 不关闭任何打开的软件</span>
                      </div>
                      <div className="sub" style={{ marginTop: 4 }}>
                        <b>问题说明：</b>连续开机一两周不关机时，Windows 会把过去十几天看大图、微信收发文件产生的几十 GB 旧文件缓存死死留在内存里，导致物理内存长期卡在 80% 以上、CAD 缩放平移卡顿。点击右侧按钮将通知内核即时收缩空闲工作集与陈旧备用缓存，瞬间恢复刚开机时的充裕内存。
                      </div>
                    </div>
                    <div className="row">
                      <button
                        className="btn btn-p"
                        disabled={busy !== ""}
                        onClick={() => void runAct("memFast", "内存无损整理失败", async () => {
                          const res = await api.trimSystemMemory(false);
                          setDeepMsg(`${res.message}${res.freedRamBytes > 0 ? `（立竿见影多腾出可用内存 ${fmtBytes(res.freedRamBytes)}）` : ""}`);
                          await loadDeepSub("health");
                        })}
                      >
                        <Zap size={14} /><span>{busy === "memFast" ? "正在收缩工作集..." : "⚡ 免提权极速释放空闲内存"}</span>
                      </button>
                      <button
                        className="btn btn-o"
                        disabled={busy !== ""}
                        onClick={() => void runAct("memDeep", "深度清理备用缓存池失败", async () => {
                          const res = await api.trimSystemMemory(true);
                          setDeepMsg(`${res.message}${res.freedRamBytes > 0 ? `（共回收物理内存 ${fmtBytes(res.freedRamBytes)}）` : ""}`);
                          await loadDeepSub("health");
                        })}
                      >
                        <span>{busy === "memDeep" ? "正在清空备用池..." : "深度清空 Standby 备用缓存池"}</span>
                      </button>
                    </div>
                  </div>
                </section>

                <section className="card col" style={{ background: awakeInfo?.active ? "#f0fdf4" : "#fff", borderColor: awakeInfo?.active ? "#86efac" : undefined }}>
                  <div className="row-sb">
                    <div style={{ flex: 1, minWidth: 260 }}>
                      <div className="row">
                        <b style={{ fontSize: 15.5 }}>下班挂机渲染 / 批量晒图 / 传大文件「临时防休眠断网锁」</b>
                        <span className={`badge ${awakeInfo?.active ? "b-safe" : "b-gray"}`}>
                          {awakeInfo?.active ? `☕ 保活生效中 · ${awakeInfo.modeLabel}（剩余 ${fmtRemain(awakeInfo.remainingSecs)}）` : "PowerToys Awake 同款 · 到点自动解除"}
                        </span>
                      </div>
                      <div className="sub" style={{ marginTop: 4 }}>
                        <b>问题说明：</b>下班前挂机跑效果图渲染、CAD 批量导出 PDF 或往服务器拷贝几十 GB 工程包时，防止电脑 30 分钟无操作自动进入睡眠导致<b>网卡断网、任务半途作废</b>。<b>绝不篡改系统电源设置</b>，倒计时结束自动恢复正常节能状态。
                      </div>
                    </div>
                    {awakeInfo?.active && (
                      <button
                        className="btn btn-o"
                        disabled={busy !== ""}
                        onClick={() => void runAct("awakeOff", "关闭挂机保活失败", async () => {
                          setAwakeInfo(await api.setAwakeGuard(0, false, false));
                          setDeepMsg("已解除临时防休眠断网锁，电脑已恢复系统默认节能与睡眠策略。");
                        })}
                      >
                        <span>立即结束挂机保活</span>
                      </button>
                    )}
                  </div>

                  <div className="row-sb" style={{ marginTop: 4 }}>
                    <div className="row">
                      {([
                        [120, false, "挂机保活 2 小时"],
                        [240, false, "挂机保活 4 小时"],
                        [480, false, "挂机保活 8 小时"],
                        [0, true, "🌙 保活至次日早 08:30（下班挂机推荐）"],
                      ] as const).map(([mins, isMorning, label]) => (
                        <button
                          key={label}
                          className={isMorning ? "btn btn-p btn-s" : "btn btn-o btn-s"}
                          disabled={busy !== ""}
                          onClick={() => void runAct("awakeOn", "开启挂机保活失败", async () => {
                            const st = await api.setAwakeGuard(mins, isMorning, awakeKeepScreen);
                            setAwakeInfo(st);
                            setDeepMsg(`已开启「${st.modeLabel}」！挂机期间请保持本软件处于打开或最小化状态（${st.keepScreenOn ? "已同时保持屏幕常亮" : "显示器仍可正常自动息屏省电，主机与网络保持不断连"}）。`);
                          })}
                        >
                          <span>{label}</span>
                        </button>
                      ))}
                    </div>
                    <label className="row xs" style={{ cursor: "pointer" }}>
                      <input
                        type="checkbox"
                        className="chk"
                        checked={awakeKeepScreen}
                        onChange={(e) => {
                          const next = e.target.checked;
                          setAwakeKeepScreen(next);
                          if (awakeInfo?.active) {
                            const remMins = Math.max(1, Math.ceil(awakeInfo.remainingSecs / 60));
                            void api.setAwakeGuard(remMins, false, next).then(setAwakeInfo);
                          }
                        }}
                      />
                      <span>同时保持显示器常亮不息屏（不勾选则允许屏幕息屏省电、仅保活主机与网络）</span>
                    </label>
                  </div>
                </section>

                <section className="card col">
                  <div className="row-sb">
                    <b style={{ fontSize: 15.5 }}>长期开机稳定性与防崩盘硬件健康看板</b>
                    <button className="btn btn-o btn-s" disabled={busy !== ""} onClick={() => void runAct("healthLoad", "刷新体检失败", () => loadDeepSub("health"))}>
                      <RefreshCw size={13} className={busy === "healthLoad" ? "spin" : ""} /><span>重新体检</span>
                    </button>
                  </div>

                  {!healthInfo ? (
                    <div className="xs">正在读取开机时长、内存水位、磁盘 SMART 健康度与后台窗口状态…</div>
                  ) : (
                    <>
                      <div className="aid-grid">
                        <div className="item-box col" style={{ background: healthInfo.uptimeLevel === "high" ? "#fffbeb" : "#fff" }}>
                          <div className="row-sb">
                            <b>连续不关机时长</b>
                            <span className={`badge ${healthInfo.uptimeLevel === "ok" ? "b-safe" : healthInfo.uptimeLevel === "warn" ? "b-warn" : "b-deep"}`}>
                              {healthInfo.uptimeLabel}
                            </span>
                          </div>
                          <div className="sub">{healthInfo.uptimeAdvice}</div>
                        </div>

                        <div className="item-box col" style={{ background: healthInfo.memLevel === "high" ? "#fef2f2" : "#fff" }}>
                          <div className="row-sb">
                            <b>物理内存实时负载</b>
                            <span className={`badge ${healthInfo.memLevel === "ok" ? "b-safe" : healthInfo.memLevel === "warn" ? "b-warn" : "b-deep"}`}>
                              {healthInfo.memUsedPercent}%（已用 {fmtBytes(healthInfo.usedMemBytes)} / {fmtBytes(healthInfo.totalMemBytes)}）
                            </span>
                          </div>
                          <div className="sub">{healthInfo.memAdvice}</div>
                        </div>

                        <div className="item-box col" style={{ background: healthInfo.cLevel === "high" ? "#fef2f2" : "#fff" }}>
                          <div className="row-sb">
                            <b>C 盘防毁图空间红线</b>
                            <span className={`badge ${healthInfo.cLevel === "ok" ? "b-safe" : healthInfo.cLevel === "warn" ? "b-warn" : "b-deep"}`}>
                              剩余可用 {fmtBytes(healthInfo.cFreeBytes)}
                            </span>
                          </div>
                          <div className="sub">{healthInfo.cAdvice}</div>
                        </div>

                        <div className="item-box col" style={{ background: "#fff" }}>
                          <div className="row-sb">
                            <b>物理硬盘健康状态</b>
                            <span className="badge b-gray">共 {healthInfo.disks.length} 块磁盘</span>
                          </div>
                          {healthInfo.disks.map((dk, idx) => (
                            <div className="row-sb xs" key={`${dk.name}-${idx}`}>
                              <span><b>{dk.name}</b>（{dk.mediaType}{dk.sizeBytes > 0 ? ` · ${fmtBytes(dk.sizeBytes)}` : ""}）</span>
                              <span className={`badge ${dk.healthLevel === "ok" ? "b-safe" : dk.healthLevel === "warn" ? "b-warn" : "b-deep"}`}>
                                {dk.statusLabel}
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                    </>
                  )}
                </section>

                <section className="card col">
                  <div className="row-sb">
                    <div style={{ flex: 1, minWidth: 260 }}>
                      <div className="row">
                        <b style={{ fontSize: 15.5 }}>后台「无窗口僵尸进程」智能识别与免重启内存回血</b>
                        <span className="badge b-safe">🔒 拥有可见/最小化窗口的工作程序 100% 保护豁免</span>
                      </div>
                      <div className="sub" style={{ marginTop: 4 }}>
                        <b>问题说明：</b>电脑长期不关机时，预览过图纸的缩略图宿主（<code>prevhost.exe</code>）或关闭时假死未退透的办公软件常变成无界面的后台僵尸进程，偷偷吃掉大量内存甚至锁死旧文件夹。底层通过桌面窗口枚举实时核验，<b>绝不误关任何打开着的工作窗口</b>。
                      </div>
                    </div>
                  </div>

                  {!healthInfo ? (
                    <div className="xs">正在核验后台进程窗口状态…</div>
                  ) : healthInfo.zombies.length === 0 ? (
                    <div className="banner bn-ok"><CheckCircle2 size={17} /><span>当前未发现滞留后台的无窗口僵尸办公或预览进程，后台运行非常清爽！</span></div>
                  ) : (
                    <>
                      {healthInfo.zombies.map((zb) => (
                        <div className="item-box row-sb" style={{ background: "#fff" }} key={zb.pid}>
                          <label className="row" style={{ flex: 1, minWidth: 0, cursor: "pointer", flexWrap: "nowrap" }}>
                            <input
                              type="checkbox"
                              className="chk"
                              checked={zombieSel.has(zb.pid)}
                              onChange={() => toggleSet(setZombieSel, zb.pid)}
                            />
                            <div style={{ minWidth: 0 }}>
                              <div className="row">
                                <b>{zb.name}</b>
                                <span className="badge b-gray">PID: {zb.pid}</span>
                                <span className={`badge ${zb.defaultChecked ? "b-safe" : "b-warn"}`}>{zb.roleLabel}</span>
                                <span className="badge b-deep">占用内存 {fmtBytes(zb.memoryBytes)}</span>
                                <span className="xs">已滞留 {zb.runningMins} 分钟</span>
                              </div>
                              <div className="sub" style={{ marginTop: 2 }}>{zb.reason}</div>
                            </div>
                          </label>
                        </div>
                      ))}
                      <div className="row-sb">
                        <span className="xs">🛡️ 点击释放前一刻会再次实时复核窗口状态，确保刚刚新打开的软件绝不被误关。</span>
                        <button
                          className="btn btn-p"
                          disabled={busy !== "" || zombieSel.size === 0}
                          onClick={() => void runAct("killZombie", "释放后台僵尸进程失败", async () => {
                            const res = await api.killZombieProcesses(Array.from(zombieSel));
                            setDeepMsg(`${res.message}，共回收内存约 ${fmtBytes(res.freedBytes)}！`);
                            await loadDeepSub("health");
                          })}
                        >
                          <Zap size={14} /><span>一键释放已选僵尸进程回收内存</span>
                        </button>
                      </div>
                    </>
                  )}
                </section>

                <section className="card col">
                  <div className="row-sb">
                    <div>
                      <div className="row">
                        <b style={{ fontSize: 15.5 }}>最近 14 天办公/制图软件闪退与系统崩溃原因白话溯源</b>
                        <span className="badge b-gray">只读诊断 · 辅助定位顽固故障</span>
                      </div>
                      <div className="sub" style={{ marginTop: 4 }}>
                        <b>问题说明：</b>当 CAD、WPS 或系统偶尔闪退时，普通用户看不懂系统底层日志。此处自动读取本机 Windows 错误报告库（WER）与蓝屏记录，将故障模块直接翻译为白话原因（如显卡硬件加速冲突、插件损坏或共享盘掉线阻塞）。
                      </div>
                    </div>
                    <button
                      className="btn btn-o btn-s"
                      onClick={() => {
                        setTab("daily");
                        setDailySub("gpu_card");
                        void runAct("dailyInit", "生成报修名片失败", () => loadDailySub("gpu_card"));
                      }}
                    >
                      <span>📋 查看/复制电脑报修配置名片</span>
                    </button>
                  </div>

                  {!healthInfo ? (
                    <div className="xs">正在解析本机近期故障日志…</div>
                  ) : healthInfo.recentCrashes.length === 0 ? (
                    <div className="banner bn-ok"><CheckCircle2 size={17} /><span>最近 14 天未检测到软件异常闪退或系统蓝屏记录，整机运行非常稳定！</span></div>
                  ) : (
                    healthInfo.recentCrashes.map((cr, idx) => (
                      <div className="item-box col" style={{ background: "#fff" }} key={`${cr.reportPath}-${idx}`}>
                        <div className="row-sb">
                          <div className="row">
                            <b>{cr.appLabel}</b>
                            <span className={`badge ${cr.eventKind === "系统蓝屏" ? "b-deep" : "b-warn"}`}>{cr.eventKind}</span>
                            <span className="badge b-gray">故障模块：{cr.faultModule}</span>
                            <span className="xs">发生时间：{cr.timeStr}</span>
                          </div>
                          <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(cr.reportPath)}><FolderOpen size={13} /><span>查看报告</span></button>
                        </div>
                        <div className="tip">🩺 原因诊断：{cr.diagnosis}</div>
                      </div>
                    ))
                  )}
                </section>
              </>
            )}
          </>
        )}

        {tab === "daily" && (
          <>
            <div className="sub-tabs">
              {([
                ["rescue", "🚑 闪退未保存急救"],
                ["rename", "🏷️ 批量改名与目录表"],
                ["sync", "🔄 下班增量提资备份"],
                ["search", "⚡ 毫秒级极速搜图"],
                ["net", "🌐 网络体检与IP切换"],
                ["gpu_card", "🎮 独显直连与报修卡"],
              ] as const).map(([k, lbl]) => (
                <button
                  key={k}
                  className={dailySub === k ? "on" : ""}
                  onClick={() => {
                    setDailySub(k);
                    setDailyMsg(null);
                    void runAct(`daily_${k}`, "加载工具模块失败", () => loadDailySub(k));
                  }}
                >
                  {lbl}
                </button>
              ))}
            </div>

            {dailyMsg && (
              <div className="banner bn-ok">
                <div className="row"><CheckCircle2 size={17} /><span>{dailyMsg}</span></div>
                <button className="btn btn-o btn-s" onClick={() => setDailyMsg(null)}>关闭</button>
              </div>
            )}
            {err && tab === "daily" && (
              <div className="banner bn-warn">
                <div className="row"><AlertTriangle size={16} /><span>{err}</span></div>
                <button className="btn btn-o btn-s" onClick={() => setErr(null)}>关闭</button>
              </div>
            )}

            {dailySub === "rescue" && (
              <section className="card col">
                <div className="row-sb">
                  <div style={{ flex: 1, minWidth: 260 }}>
                    <div className="row">
                      <Sparkles size={17} color="#2563eb" />
                      <b style={{ fontSize: 15.5 }}>CAD / WPS / Office「闪退与断电未保存急救援助中心」</b>
                      <span className="badge b-safe">100% 只读提取 · 原备份毫发无损</span>
                    </div>
                    <div className="sub" style={{ marginTop: 3 }}>
                      自动深度搜寻本机 CAD 自动保存快照（<code>.sv$ / .ac$ / .bak</code>，校验真实 DWG 图形头）、WPS 本地历史备份仓与 Word/Excel/PPT 自动恢复区（<code>.asd / .xar / .pcb</code>），一键无损另存为正常可打开格式到桌面！
                    </div>
                  </div>
                  <div className="row">
                    <select
                      className="inp"
                      value={rescueDays}
                      onChange={(e) => {
                        const d = Number(e.target.value);
                        setRescueDays(d);
                        void runAct("resScan", "扫描未保存快照失败", async () => {
                          setRescueList(await api.scanUnsavedRescues(d));
                        });
                      }}
                    >
                      <option value={1}>最近 24 小时内</option>
                      <option value={7}>最近 7 天内（推荐）</option>
                      <option value={30}>最近 30 天内</option>
                    </select>
                    <button
                      className="btn btn-p"
                      disabled={busy !== ""}
                      onClick={() => void runAct("resScan", "扫描未保存快照失败", async () => {
                        setDailyMsg(null);
                        setRescueList(await api.scanUnsavedRescues(rescueDays));
                      })}
                    >
                      <Search size={14} className={busy === "resScan" ? "spin" : ""} />
                      <span>{busy === "resScan" ? "正在搜寻隐藏快照..." : "重新搜寻抢救快照"}</span>
                    </button>
                  </div>
                </div>

                <div className="row">
                  {([
                    ["all", `全部快照 (${rescueList?.length ?? 0})`],
                    ["cad", `CAD 图纸 (${rescueList?.filter((x) => x.appKind === "cad").length ?? 0})`],
                    ["wps", `WPS 备份 (${rescueList?.filter((x) => x.appKind === "wps").length ?? 0})`],
                    ["office", `Office 自动恢复 (${rescueList?.filter((x) => x.appKind === "office").length ?? 0})`],
                  ] as const).map(([k, lbl]) => (
                    <button
                      key={k}
                      className={`btn btn-s ${rescueFilter === k ? "btn-p" : "btn-o"}`}
                      onClick={() => setRescueFilter(k)}
                    >
                      {lbl}
                    </button>
                  ))}
                </div>

                {!rescueList ? (
                  <div className="xs">正在深度扫描隐藏自动保存目录…</div>
                ) : rescueList.filter((x) => rescueFilter === "all" || x.appKind === rescueFilter).length === 0 ? (
                  <div className="banner bn-info">
                    <span>在所选时间范围内未发现对应的自动保存或崩溃恢复快照（若刚发生闪退，可尝试切换为「最近 30 天内」后重新搜寻）。</span>
                  </div>
                ) : (
                  rescueList
                    .filter((x) => rescueFilter === "all" || x.appKind === rescueFilter)
                    .map((item) => (
                      <div className="item-box row-sb" style={{ background: "#fff" }} key={item.id}>
                        <div style={{ flex: 1, minWidth: 0 }}>
                          <div className="row">
                            <b>{item.displayName}</b>
                            <span className="badge b-info">{item.appLabel}</span>
                            <span className="badge b-safe">{item.ageLabel} · {fmtBytes(item.sizeBytes)}</span>
                            <span className="xs">保存时间：{fmtDateTime(item.modifiedTs)}</span>
                          </div>
                          <div className="mono" style={{ marginTop: 2 }}>快照源：{item.sourcePath}</div>
                        </div>
                        <div className="row" style={{ flexShrink: 0 }}>
                          <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(item.sourcePath)}>
                            <FolderOpen size={13} /><span>源目录</span>
                          </button>
                          <button
                            className="btn btn-ok btn-s"
                            disabled={busy !== ""}
                            onClick={() => void runAct(`res_${item.id}`, "急救还原失败", async () => {
                              const res = await api.restoreRescueFile(item.sourcePath, item.restoreExt);
                              setDailyMsg(res.message);
                              void api.openInExplorer(res.restoredPath).catch(() => {});
                            })}
                          >
                            <span>⚡ 一键还原为 .{item.restoreExt} 到桌面</span>
                          </button>
                        </div>
                      </div>
                    ))
                )}
              </section>
            )}

            {dailySub === "rename" && (
              <section className="card col">
                <div className="row-sb">
                  <div style={{ flex: 1, minWidth: 260 }}>
                    <div className="row">
                      <Files size={17} color="#2563eb" />
                      <b style={{ fontSize: 15.5 }}>图纸与提资文件「工程级批量重命名 + 一键导出 Excel 交付目录清单」</b>
                      <span className="badge b-safe">两阶段无冲突事务 · 支持一键原位撤销</span>
                    </div>
                    <div className="sub" style={{ marginTop: 3 }}>
                      借鉴微软 <code>PowerRename</code>：支持本机与 <code>192.168.76.252</code> NAS 文件夹；先预览新旧名称对比再执行，绝不误覆盖！同时支持 1 秒导出甲方提资报审所需的 Excel 文件清单台账（<code>.csv</code>）。
                    </div>
                  </div>
                  <div className="row">
                    {renPreview?.canUndo && (
                      <button
                        className="btn btn-o btn-s"
                        disabled={busy !== ""}
                        title={renPreview.lastUndoSummary ?? "将上一次批量重命名原位撤回原文件名"}
                        onClick={() => void runAct("renUndo", "撤销上次重命名失败", async () => {
                          const res = await api.undoLastBatchRename();
                          setDailyMsg(res.message);
                          if (renReq.folderPath.trim()) setRenPreview(await api.previewBatchRename(renReq));
                        })}
                      >
                        <RotateCcw size={13} /><span>一键撤销上次重命名</span>
                      </button>
                    )}
                    <button
                      className="btn btn-o btn-s"
                      disabled={busy !== "" || !renReq.folderPath.trim()}
                      onClick={() => void runAct("csvExp", "导出目录台账失败", async () => {
                        const res = await api.exportFolderManifestCsv(renReq.folderPath, renReq.includeSubdirs);
                        setDailyMsg(res.message);
                        void api.openInExplorer(res.csvPath).catch(() => {});
                      })}
                    >
                      <span>📊 导出该目录 Excel 交付清单 (.csv)</span>
                    </button>
                  </div>
                </div>

                <div className="row">
                  <button className="btn btn-p btn-s" style={{ padding: "7px 12px" }} onClick={async () => {
                    try {
                      const dirs = await api.pickFoldersDialog();
                      if (dirs[0]) {
                        const next = { ...renReq, folderPath: dirs[0] };
                        setRenReq(next);
                        await runAct("renPrev", "预览重命名失败", async () => { setRenPreview(await api.previewBatchRename(next)); });
                      }
                    } catch (e) { setErr(String(e)); }
                  }}><FolderOpen size={14} /><span>选择目标文件夹…</span></button>
                  <input
                    className="inp"
                    style={{ flex: 1 }}
                    placeholder="选择或粘贴本地 / NAS 文件夹路径（如 D:\出图交付 或 \\192.168.76.252\共享目录\施工图）"
                    value={renReq.folderPath}
                    onChange={(e) => setRenReq({ ...renReq, folderPath: e.target.value })}
                  />
                  <label className="row xs" style={{ cursor: "pointer" }}>
                    <input type="checkbox" className="chk" checked={renReq.includeSubdirs} onChange={(e) => setRenReq({ ...renReq, includeSubdirs: e.target.checked })} />
                    <span>包含子文件夹</span>
                  </label>
                </div>

                <div className="grid">
                  <div className="field">
                    <label>仅作用文件类型</label>
                    <select className="inp" value={renReq.extFilter} onChange={(e) => setRenReq({ ...renReq, extFilter: e.target.value })}>
                      <option value="all">全部文件</option>
                      <option value="cad">仅 CAD/BIM 图纸 (.dwg/.dxf/.rvt)</option>
                      <option value="pdf_doc">仅 PDF / 版式文档 (.pdf/.ofd)</option>
                      <option value="office">仅 Office / WPS 文档</option>
                      <option value="image">仅图片素材 (.jpg/.png/.tif)</option>
                    </select>
                  </div>
                  <div className="field">
                    <label>查找文字（例如：初设）</label>
                    <input className="inp" placeholder="留空则不替换文字" value={renReq.findText} onChange={(e) => setRenReq({ ...renReq, findText: e.target.value })} />
                  </div>
                  <div className="field">
                    <label>替换为（例如：施工图，留空即删除查找词）</label>
                    <input className="inp" placeholder="新文字" value={renReq.replaceText} onChange={(e) => setRenReq({ ...renReq, replaceText: e.target.value })} />
                  </div>
                  <div className="field">
                    <label>添加图号/项目前缀（例如：S-）</label>
                    <input className="inp" placeholder="可选前缀" value={renReq.prefix} onChange={(e) => setRenReq({ ...renReq, prefix: e.target.value })} />
                  </div>
                  <div className="field">
                    <label>添加版本/日期后缀（例如：_2026终版）</label>
                    <input className="inp" placeholder="可选后缀" value={renReq.suffix} onChange={(e) => setRenReq({ ...renReq, suffix: e.target.value })} />
                  </div>
                  <div className="field">
                    <label>自动补零顺序编号</label>
                    <div className="row" style={{ flexWrap: "nowrap" }}>
                      <select className="inp" style={{ flex: 1 }} value={renReq.numberMode} onChange={(e) => setRenReq({ ...renReq, numberMode: e.target.value })}>
                        <option value="none">不加编号</option>
                        <option value="prefix">前缀编号 (001_原名)</option>
                        <option value="suffix">后缀编号 (原名_001)</option>
                      </select>
                      {renReq.numberMode !== "none" && (
                        <input
                          type="number"
                          className="inp"
                          style={{ width: 70 }}
                          min={0}
                          title="起始编号"
                          value={renReq.numberStart}
                          onChange={(e) => setRenReq({ ...renReq, numberStart: Math.max(0, Number(e.target.value) || 1) })}
                        />
                      )}
                    </div>
                  </div>
                </div>

                <div className="row-sb" style={{ marginTop: 4 }}>
                  <label className="row sub" style={{ cursor: "pointer" }}>
                    <input type="checkbox" className="chk" checked={renReq.stripCopySuffix} onChange={(e) => setRenReq({ ...renReq, stripCopySuffix: e.target.checked })} />
                    <span>自动清除文件名末尾的「(1) / （2） / - 副本 / _copy」重复尾巴</span>
                  </label>
                  <div className="row">
                    <button
                      className="btn btn-o"
                      disabled={busy !== "" || !renReq.folderPath.trim()}
                      onClick={() => void runAct("renPrev", "生成重命名预览失败", async () => {
                        setDailyMsg(null);
                        setRenPreview(await api.previewBatchRename(renReq));
                      })}
                    >
                      <Search size={14} /><span>生成新旧对比预览</span>
                    </button>
                    <button
                      className="btn btn-ok"
                      disabled={busy !== "" || !renPreview || renPreview.changedCount === 0 || renPreview.conflictCount > 0}
                      onClick={() => void runAct("renExec", "执行批量重命名失败", async () => {
                        const res = await api.executeBatchRename(renReq);
                        setDailyMsg(res.message);
                        setRenPreview(await api.previewBatchRename(renReq));
                      })}
                    >
                      <span>⚡ 确认执行重命名 ({renPreview?.changedCount ?? 0} 项)</span>
                    </button>
                  </div>
                </div>

                {renPreview && (
                  <div className="col" style={{ marginTop: 4 }}>
                    <div className="row">
                      <span className="badge b-gray">共匹配 {renPreview.totalMatched} 个文件</span>
                      <span className="badge b-safe">将改名 {renPreview.changedCount} 项</span>
                      {renPreview.conflictCount > 0 && (
                        <span className="badge b-deep">⚠️ 检测到 {renPreview.conflictCount} 处冲突（已锁定禁止执行）</span>
                      )}
                      {renPreview.lastUndoSummary && (
                        <span className="xs">上次可撤销记录：{renPreview.lastUndoSummary}</span>
                      )}
                    </div>
                    <div className="samples" style={{ marginLeft: 0, maxHeight: 300 }}>
                      {renPreview.rows.length === 0 ? (
                        <div className="xs">该文件夹下未找到符合筛选条件的文件。</div>
                      ) : (
                        renPreview.rows.slice(0, 150).map((r) => (
                          <div className="sample-row" key={r.oldPath} style={{ background: r.conflict ? "#fef2f2" : undefined }}>
                            <span className="mono" style={{ flex: 1 }}>
                              {r.relDir ? `[${r.relDir}] ` : ""}{r.oldName}
                            </span>
                            <span style={{ color: "#64748b", padding: "0 6px" }}>→</span>
                            <span className="mono" style={{ flex: 1, fontWeight: r.changed ? 700 : 400, color: r.conflict ? "#b91c1c" : r.changed ? "#15803d" : "#64748b" }}>
                              {r.newName}
                              {r.conflict ? ` （❌ ${r.conflictReason}）` : !r.changed ? " （未变化）" : ""}
                            </span>
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                )}
              </section>
            )}

            {dailySub === "sync" && (
              <section className="card col">
                <div>
                  <div className="row">
                    <ArrowRightLeft size={17} color="#2563eb" />
                    <b style={{ fontSize: 15.5 }}>本机工作盘 ↔ 局域网 NAS（192.168.76.252）/ 移动硬盘「下班一键增量提资备份」</b>
                    <span className="badge b-safe">单向安全增量 · 绝不误删目标盘 · 防旧图覆盖新图</span>
                  </div>
                  <div className="sub" style={{ marginTop: 3 }}>
                    平时在本机固态盘高速画图，下班或阶段提资时一键同步至 NAS 或移动硬盘：<b>仅传输今日新增或修改过的图纸，自动跳过 <code>.dwl / ~$</code> 临时锁文件；若发现 NAS 上同事改的版本比你本地更新，自动保护跳过绝不覆盖！</b>
                  </div>
                </div>

                {syncPairs.length > 0 && (
                  <div className="col">
                    <span className="xs">已保存的常用备份配对（点击即可载入）：</span>
                    {syncPairs.map((sp) => (
                      <div
                        className="item-box row-sb"
                        style={{ background: syncActiveId === sp.id ? "#eff6ff" : "#fff", cursor: "pointer" }}
                        key={sp.id}
                        onClick={() => {
                          setSyncActiveId(sp.id);
                          setSyncName(sp.name);
                          setSyncSrc(sp.sourceDir);
                          setSyncDst(sp.targetDir);
                          setSyncSkipTemp(sp.skipTempLocks);
                          setSyncPreview(null);
                        }}
                      >
                        <div style={{ flex: 1, minWidth: 0 }}>
                          <div className="row">
                            <b>{sp.name}</b>
                            {sp.lastSyncedAt && <span className="badge b-safe">最近备份：{sp.lastSyncedAt}</span>}
                          </div>
                          <div className="mono" style={{ marginTop: 2 }}>{sp.sourceDir}  →  {sp.targetDir}</div>
                        </div>
                        <button
                          className="btn btn-o btn-s"
                          onClick={(e) => {
                            e.stopPropagation();
                            void runAct(`spRm_${sp.id}`, "移除备份配对失败", async () => {
                              setSyncPairs(await api.removeSyncPair(sp.id));
                              if (syncActiveId === sp.id) setSyncActiveId(null);
                            });
                          }}
                        >
                          移除
                        </button>
                      </div>
                    ))}
                  </div>
                )}

                <div className="item-box col">
                  <div className="row">
                    <input
                      className="inp"
                      style={{ width: 240 }}
                      placeholder="配对备注名（如：市政施工图→二院NAS）"
                      value={syncName}
                      onChange={(e) => setSyncName(e.target.value)}
                    />
                    <label className="row xs" style={{ cursor: "pointer" }}>
                      <input type="checkbox" className="chk" checked={syncSkipTemp} onChange={(e) => setSyncSkipTemp(e.target.checked)} />
                      <span>自动过滤 CAD/Office 打开状态临时锁文件 (.dwl / .ac$ / ~$)</span>
                    </label>
                  </div>
                  <div className="row">
                    <button className="btn btn-o btn-s" onClick={async () => {
                      const d = await api.pickFoldersDialog();
                      if (d[0]) { setSyncSrc(d[0]); setSyncPreview(null); }
                    }}><FolderOpen size={13} /><span>选本机源目录…</span></button>
                    <input className="inp" style={{ flex: 1 }} placeholder="源工作文件夹（例如 D:\正在画的项目\市政道路）" value={syncSrc} onChange={(e) => { setSyncSrc(e.target.value); setSyncPreview(null); }} />
                  </div>
                  <div className="row">
                    <button className="btn btn-o btn-s" onClick={async () => {
                      const d = await api.pickFoldersDialog();
                      if (d[0]) { setSyncDst(d[0]); setSyncPreview(null); }
                    }}><FolderOpen size={13} /><span>选目标备份夹…</span></button>
                    <input className="inp" style={{ flex: 1 }} placeholder="目标备份文件夹（例如 \\192.168.76.252\部门共享\市政道路备份 或 E:\移动硬盘备份）" value={syncDst} onChange={(e) => { setSyncDst(e.target.value); setSyncPreview(null); }} />
                  </div>
                  <div className="row-sb" style={{ marginTop: 4 }}>
                    <button
                      className="btn btn-o btn-s"
                      disabled={busy !== "" || !syncSrc.trim() || !syncDst.trim()}
                      onClick={() => void runAct("syncSave", "保存常用备份配对失败", async () => {
                        const list = await api.saveSyncPair({
                          id: syncActiveId ?? "",
                          name: syncName,
                          sourceDir: syncSrc,
                          targetDir: syncDst,
                          skipTempLocks: syncSkipTemp,
                          lastSyncedAt: null,
                        });
                        setSyncPairs(list);
                        const last = list[list.length - 1];
                        if (!syncActiveId && last) setSyncActiveId(last.id);
                        setDailyMsg("已保存至常用增量备份配对列表，下次下班点一下即可直接增量同步！");
                      })}
                    >
                      <Plus size={13} /><span>保存为常用配对</span>
                    </button>
                    <div className="row">
                      <button
                        className="btn btn-o"
                        disabled={busy !== "" || !syncSrc.trim() || !syncDst.trim()}
                        onClick={() => void runAct("syncPrev", "对比增量差异失败", async () => {
                          setDailyMsg(null);
                          setSyncPreview(await api.previewIncrementalSync(syncSrc, syncDst, syncSkipTemp));
                        })}
                      >
                        <Search size={14} className={busy === "syncPrev" ? "spin" : ""} />
                        <span>{busy === "syncPrev" ? "正在比对差异..." : "预览本次变动文件"}</span>
                      </button>
                      <button
                        className="btn btn-p"
                        disabled={busy !== "" || !syncSrc.trim() || !syncDst.trim()}
                        onClick={() => void runAct("syncRun", "执行增量备份失败", async () => {
                          setDailyMsg(null);
                          const res = await api.executeIncrementalSync(syncActiveId, syncSrc, syncDst, syncSkipTemp);
                          setDailyMsg(res.message);
                          setSyncPairs(await api.getSyncPairs());
                          setSyncPreview(await api.previewIncrementalSync(syncSrc, syncDst, syncSkipTemp));
                        })}
                      >
                        <Zap size={14} />
                        <span>{busy === "syncRun" ? "正在高速增量传输..." : "立即执行增量备份"}</span>
                      </button>
                    </div>
                  </div>
                </div>

                {syncPreview && (
                  <div className="col">
                    <div className="row">
                      <span className="badge b-safe">新增待传：{syncPreview.addCount} 项</span>
                      <span className="badge b-info">修改更新待传：{syncPreview.updateCount} 项</span>
                      <span className="badge b-gray">未改动秒跳过：{syncPreview.unchangedCount} 项</span>
                      {syncPreview.skippedNewerOnTarget > 0 && (
                        <span className="badge b-warn">🛡️ 目标盘版本更新已保护跳过：{syncPreview.skippedNewerOnTarget} 项</span>
                      )}
                      <span className="xs">本次仅需传输：<b>{fmtBytes(syncPreview.transferBytes)}</b></span>
                    </div>
                    {syncPreview.samples.length === 0 ? (
                      <div className="banner bn-ok"><CheckCircle2 size={16} /><span>两边目录已完全同步一致，无需重复传输任何文件！</span></div>
                    ) : (
                      <div className="samples" style={{ marginLeft: 0, maxHeight: 240 }}>
                        {syncPreview.samples.map((it) => (
                          <div className="sample-row" key={it.relPath}>
                            <span className="mono">{it.relPath}</span>
                            <div className="row">
                              <span className={`badge ${it.action === "add" ? "b-safe" : it.action === "update" ? "b-info" : "b-warn"}`}>
                                {it.action === "add" ? "+ 新增备份" : it.action === "update" ? "↑ 更新覆盖" : "🛡️ 目标盘较新(跳过)"}
                              </span>
                              <span className="xs">{fmtBytes(it.sizeBytes)}</span>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </section>
            )}

            {dailySub === "search" && (
              <section className="card col">
                <div>
                  <div className="row">
                    <Search size={17} color="#2563eb" />
                    <b style={{ fontSize: 15.5 }}>本机与局域网 NAS「毫秒级多关键词搜图 / 搜文档器」</b>
                    <span className="badge b-safe">0 后台常驻索引 · Rust 多核实时并发检索</span>
                  </div>
                  <div className="sub" style={{ marginTop: 3 }}>
                    告别 Windows 资源管理器漫长的绿条读盘！支持<b>空格分隔多个关键词组合匹配</b>（如输入 <code>桥梁 总平 dwg</code> 或 <code>审图 意见</code>），可同时检索本机各盘与 <code>192.168.76.252</code> 共享目录。
                  </div>
                </div>

                <div className="row">
                  <input
                    className="inp"
                    style={{ flex: 1, fontWeight: 600 }}
                    placeholder="输入文件名关键词（多个词用空格隔开，例如：市政 施工图 或 合同 pdf）"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        void runAct("fastSearch", "检索失败", async () => {
                          setSearchReport(await api.fastSearchFiles({ roots: searchRoots, query: searchQuery, category: searchCat, maxAgeDays: searchAge, limit: 150 }));
                        });
                      }
                    }}
                  />
                  <select className="inp" value={searchCat} onChange={(e) => setSearchCat(e.target.value)}>
                    <option value="all">全部格式</option>
                    <option value="cad">CAD / BIM 图纸</option>
                    <option value="pdf_doc">PDF / 版式文本</option>
                    <option value="office">Office / WPS 文档</option>
                    <option value="image">图片与素材</option>
                    <option value="archive">压缩包</option>
                  </select>
                  <select className="inp" value={searchAge} onChange={(e) => setSearchAge(Number(e.target.value))}>
                    <option value={0}>不限修改时间</option>
                    <option value={1}>今天（24小时内）</option>
                    <option value={7}>最近 7 天修改</option>
                    <option value={30}>最近 30 天修改</option>
                  </select>
                  <button
                    className="btn btn-p"
                    disabled={busy !== ""}
                    onClick={() => void runAct("fastSearch", "检索失败", async () => {
                      setSearchReport(await api.fastSearchFiles({ roots: searchRoots, query: searchQuery, category: searchCat, maxAgeDays: searchAge, limit: 150 }));
                    })}
                  >
                    <Search size={14} className={busy === "fastSearch" ? "spin" : ""} />
                    <span>{busy === "fastSearch" ? "多核检索中..." : "立即极速搜索"}</span>
                  </button>
                </div>

                <div className="item-box col">
                  <div className="row-sb">
                    <span className="xs">当前搜索范围（可添加本机盘符或 `\\192.168.76.252\共享目录`）：</span>
                    <div className="row">
                      <button className="btn btn-o btn-s" onClick={async () => {
                        const dirs = await api.pickFoldersDialog();
                        if (dirs.length) {
                          setSearchRoots((prev) => {
                            const next = [...prev];
                            for (const d of dirs) if (!next.some((x) => x.toLowerCase() === d.toLowerCase())) next.push(d);
                            return next;
                          });
                        }
                      }}><FolderOpen size={12} /><span>添加目录…</span></button>
                      <input
                        className="inp"
                        style={{ width: 250, padding: "4px 8px", fontSize: 12 }}
                        placeholder="或粘贴 \\192.168.76.252\共享文件夹"
                        value={searchRootInput}
                        onChange={(e) => setSearchRootInput(e.target.value)}
                      />
                      <button className="btn btn-o btn-s" onClick={() => {
                        const v = searchRootInput.trim();
                        if (v && !searchRoots.some((x) => x.toLowerCase() === v.toLowerCase())) setSearchRoots([...searchRoots, v]);
                        setSearchRootInput("");
                      }}>添加</button>
                    </div>
                  </div>
                  <div className="row">
                    {searchRoots.map((r) => (
                      <span className="badge b-gray" key={r} style={{ gap: 6, padding: "3px 9px" }}>
                        <span>{r}</span>
                        <b style={{ cursor: "pointer", color: "#b91c1c" }} onClick={() => setSearchRoots(searchRoots.filter((x) => x !== r))}>×</b>
                      </span>
                    ))}
                  </div>
                </div>

                {searchReport && (
                  <>
                    <div className="row">
                      <span className="badge b-safe">耗时 {searchReport.durationMs} ms · 遍历 {searchReport.scannedFiles} 个文件</span>
                      <span className="badge b-info">命中 {searchReport.hits.length} 项{searchReport.truncated ? "（已按最新时间截取前 150 项）" : ""}</span>
                    </div>
                    {searchReport.hits.length === 0 ? (
                      <div className="banner bn-info"><span>未找到匹配文件，请尝试减少关键词或检查上方搜索目录范围。</span></div>
                    ) : (
                      searchReport.hits.map((h) => (
                        <div className="item-box row-sb" style={{ background: "#fff", padding: "8px 12px" }} key={h.path}>
                          <div style={{ flex: 1, minWidth: 0 }}>
                            <div className="row">
                              <b>{h.name}</b>
                              <span className="badge b-gray">{fmtBytes(h.sizeBytes)}</span>
                              <span className="xs">{fmtDateTime(h.modifiedTs)}</span>
                            </div>
                            <div className="mono">{h.path}</div>
                          </div>
                          <div className="row" style={{ flexShrink: 0 }}>
                            <button className="btn btn-p btn-s" onClick={() => void api.openFileDefault(h.path).catch((e) => setErr(String(e)))}>
                              <span>打开文件</span>
                            </button>
                            <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(h.path)}>
                              <FolderOpen size={13} /><span>定位</span>
                            </button>
                          </div>
                        </div>
                      ))
                    )}
                  </>
                )}
              </section>
            )}

            {dailySub === "net" && (
              <>
                <section className="card col">
                  <div className="row-sb">
                    <div style={{ flex: 1, minWidth: 260 }}>
                      <div className="row">
                        <Activity size={17} color="#2563eb" />
                        <b style={{ fontSize: 15.5 }}>办公内网 / 局域网 NAS / 外网 DNS「1 秒全链路自检（含百兆网线降速排查）」</b>
                      </div>
                      <div className="sub" style={{ marginTop: 3 }}>
                        自动排查「网线松动导致千兆网卡掉成 100Mbps 百兆（传 NAS 图纸慢 10 倍）→ 网关延迟 → 二院 NAS 445 端口与系统凭据 → DNS 解析」四大环节。
                      </div>
                    </div>
                    <div className="row">
                      <input
                        className="inp"
                        style={{ width: 170 }}
                        placeholder="NAS IP (如 192.168.76.252)"
                        value={nasDiagHost}
                        onChange={(e) => setNasDiagHost(e.target.value)}
                      />
                      <button
                        className="btn btn-p"
                        disabled={busy !== ""}
                        onClick={() => void runAct("netDiag", "网络自检失败", async () => {
                          setNetDiag(await api.runNetworkDiagnostics(nasDiagHost));
                        })}
                      >
                        <RefreshCw size={14} className={busy === "netDiag" ? "spin" : ""} />
                        <span>{busy === "netDiag" ? "正在全链路体检..." : "立即全链路自检"}</span>
                      </button>
                    </div>
                  </div>

                  {netDiag && (
                    <>
                      <div className={`banner ${netDiag.overallLevel === "ok" ? "bn-ok" : "bn-warn"}`}>
                        <span><b>{netDiag.overallSummary}</b>（检测时间：{netDiag.checkedAt}）</span>
                      </div>
                      <div className="aid-grid">
                        {netDiag.steps.map((st) => (
                          <div
                            className="item-box col"
                            style={{ background: st.status === "ok" ? "#f0fdf4" : st.status === "warn" ? "#fffbeb" : "#fef2f2" }}
                            key={st.id}
                          >
                            <div className="row-sb">
                              <b>{st.title}</b>
                              <span className={`badge ${st.status === "ok" ? "b-safe" : st.status === "warn" ? "b-warn" : "b-deep"}`}>
                                {st.status === "ok" ? "✓ 正常" : st.status === "warn" ? "⚠️ 注意" : "❌ 阻断"}
                                {st.latencyMs !== null ? ` · ${st.latencyMs}ms` : ""}
                              </span>
                            </div>
                            <div className="sub">{st.summary}</div>
                            <div className="xs">💡 {st.advice}</div>
                          </div>
                        ))}
                      </div>
                    </>
                  )}
                </section>

                <section className="card col">
                  <div className="row-sb">
                    <div>
                      <div className="row">
                        <b style={{ fontSize: 15.5 }}>🏢 院内工位固定 IP ↔ 🚗 外出驻场自动获取 (DHCP) 方案收藏与一键切换</b>
                        <span className="badge b-info">切换时自动请求管理员授权</span>
                      </div>
                      <div className="sub">外出前点击右侧「一键抓取当前工位 IP 保存为方案」，回院后点一下即可秒切回原工位固定 IP 与内网 DNS！</div>
                    </div>
                    {ipSwitch?.adapters.find((a) => a.isUp && a.ipv4) && (
                      <button
                        className="btn btn-o btn-s"
                        disabled={busy !== ""}
                        onClick={() => {
                          const cur = ipSwitch.adapters.find((a) => a.isUp && a.ipv4)!;
                          setIpDraft({
                            id: "",
                            name: cur.dhcpEnabled ? `${cur.name} 自动获取(DHCP)` : `二院工位固定IP (${cur.ipv4})`,
                            adapterName: cur.name,
                            dhcp: cur.dhcpEnabled,
                            ip: cur.ipv4,
                            subnetMask: cur.subnetMask || "255.255.255.0",
                            gateway: cur.gateway,
                            dns1: cur.dnsServers[0] || "",
                            dns2: cur.dnsServers[1] || "",
                          });
                          setDailyMsg(`已将网卡「${cur.name}」当前配置填入下方表单，点击「保存方案」即可永久收藏！`);
                        }}
                      >
                        <span>📸 一键抓取当前网卡 IP 填入表单</span>
                      </button>
                    )}
                  </div>

                  {ipSwitch && ipSwitch.profiles.length > 0 && (
                    <div className="aid-grid">
                      {ipSwitch.profiles.map((pf) => (
                        <div className="item-box row-sb" style={{ background: "#fff" }} key={pf.id}>
                          <div style={{ flex: 1, minWidth: 0 }}>
                            <div className="row">
                              <b>{pf.name}</b>
                              <span className="badge b-gray">网卡：{pf.adapterName}</span>
                              <span className={`badge ${pf.dhcp ? "b-safe" : "b-info"}`}>{pf.dhcp ? "DHCP 自动获取" : `静态 ${pf.ip}`}</span>
                            </div>
                            {!pf.dhcp && (
                              <div className="xs" style={{ marginTop: 2 }}>
                                掩码 {pf.subnetMask} · 网关 {pf.gateway || "无"} · DNS {pf.dns1 || "自动"}{pf.dns2 ? ` / ${pf.dns2}` : ""}
                              </div>
                            )}
                          </div>
                          <div className="row" style={{ flexShrink: 0 }}>
                            <button
                              className="btn btn-p btn-s"
                              disabled={busy !== ""}
                              onClick={() => void runAct(`ipAp_${pf.id}`, "切换网卡 IP 方案失败", async () => {
                                const next = await api.applyIpProfile(pf.id);
                                setIpSwitch(next);
                                setNetDiag(await api.runNetworkDiagnostics(nasDiagHost));
                                setDailyMsg(`已成功将网卡「${pf.adapterName}」切换至方案「${pf.name}」！`);
                              })}
                            >
                              一键切换启用
                            </button>
                            <button
                              className="btn btn-o btn-s"
                              disabled={busy !== ""}
                              onClick={() => void runAct(`ipDel_${pf.id}`, "删除方案失败", async () => {
                                setIpSwitch(await api.deleteIpProfile(pf.id));
                              })}
                            >
                              删除
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  <div className="item-box col">
                    <div className="grid" style={{ marginTop: 0 }}>
                      <div className="field">
                        <label>方案名称</label>
                        <input className="inp" placeholder="如：二院工位固定IP 或 外出自动DHCP" value={ipDraft.name} onChange={(e) => setIpDraft({ ...ipDraft, name: e.target.value })} />
                      </div>
                      <div className="field">
                        <label>目标物理网卡</label>
                        <select className="inp" value={ipDraft.adapterName} onChange={(e) => setIpDraft({ ...ipDraft, adapterName: e.target.value })}>
                          <option value="">请选择网卡…</option>
                          {ipSwitch?.adapters.map((a) => (
                            <option key={a.name} value={a.name}>{a.name} ({a.ipv4 || "未连接"} · {a.description})</option>
                          ))}
                        </select>
                      </div>
                      <div className="field">
                        <label>IP 获取方式</label>
                        <select className="inp" value={ipDraft.dhcp ? "dhcp" : "static"} onChange={(e) => setIpDraft({ ...ipDraft, dhcp: e.target.value === "dhcp" })}>
                          <option value="static">固定静态 IPv4 地址 + DNS</option>
                          <option value="dhcp">全自动获取 IP 与 DNS (DHCP)</option>
                        </select>
                      </div>
                    </div>
                    {!ipDraft.dhcp && (
                      <div className="grid" style={{ marginTop: 6 }}>
                        <div className="field">
                          <label>IPv4 地址</label>
                          <input className="inp" placeholder="如 192.168.76.88" value={ipDraft.ip} onChange={(e) => setIpDraft({ ...ipDraft, ip: e.target.value })} />
                        </div>
                        <div className="field">
                          <label>子网掩码</label>
                          <input className="inp" placeholder="255.255.255.0" value={ipDraft.subnetMask} onChange={(e) => setIpDraft({ ...ipDraft, subnetMask: e.target.value })} />
                        </div>
                        <div className="field">
                          <label>默认网关</label>
                          <input className="inp" placeholder="如 192.168.76.1" value={ipDraft.gateway} onChange={(e) => setIpDraft({ ...ipDraft, gateway: e.target.value })} />
                        </div>
                        <div className="field">
                          <label>首选 DNS</label>
                          <input className="inp" placeholder="如 223.5.5.5" value={ipDraft.dns1} onChange={(e) => setIpDraft({ ...ipDraft, dns1: e.target.value })} />
                        </div>
                        <div className="field">
                          <label>备用 DNS（可选）</label>
                          <input className="inp" placeholder="如 114.114.114.114" value={ipDraft.dns2} onChange={(e) => setIpDraft({ ...ipDraft, dns2: e.target.value })} />
                        </div>
                      </div>
                    )}
                    <div className="row" style={{ justifyContent: "flex-end", marginTop: 4 }}>
                      <button
                        className="btn btn-p btn-s"
                        disabled={busy !== ""}
                        onClick={() => void runAct("ipSave", "保存 IP 方案失败", async () => {
                          setIpSwitch(await api.saveIpProfile(ipDraft));
                          setIpDraft({ ...ipDraft, id: "", name: "" });
                          setDailyMsg("已保存网卡 IP 切换方案！");
                        })}
                      >
                        <Plus size={13} /><span>保存方案</span>
                      </button>
                    </div>
                  </div>
                </section>
              </>
            )}

            {dailySub === "gpu_card" && (
              <>
                <section className="card col">
                  <div className="row-sb">
                    <div style={{ flex: 1, minWidth: 260 }}>
                      <div className="row">
                        <Zap size={17} color="#2563eb" />
                        <b style={{ fontSize: 15.5 }}>🎮 CAD / Revit / 三维渲染软件「高性能独立显卡强制直连绑定」</b>
                        <span className="badge b-safe">免管理员 · 微软官方 DirectX 图形偏好</span>
                      </div>
                      <div className="sub" style={{ marginTop: 3 }}>
                        防止双显卡电脑（核显 + NVIDIA/AMD 独显）把 AutoCAD、中望、天正、SketchUp 误分配给集成核显导致平移缩放巨图掉帧卡顿！
                      </div>
                      {gpuInfo && gpuInfo.detectedGpus.length > 0 && (
                        <div className="tip">🖥️ 本机已识别显卡：{gpuInfo.detectedGpus.join("  |  ")}</div>
                      )}
                    </div>
                    <div className="row">
                      <button
                        className="btn btn-o btn-s"
                        disabled={busy !== ""}
                        onClick={async () => {
                          try {
                            const fp = await api.pickFileDialog();
                            if (fp) {
                              await runAct("gpuAdd", "绑定高性能独显失败", async () => {
                                setGpuInfo(await api.setAppHighPerfGpu(fp, true));
                                setDailyMsg(`已将「${fp}」强制绑定至高性能独立显卡（重启该软件生效）！`);
                              });
                            }
                          } catch (e) { setErr(String(e)); }
                        }}
                      >
                        <Plus size={13} /><span>手动选入软件 .exe 绑定独显…</span>
                      </button>
                      {gpuInfo && gpuInfo.items.some((x) => !x.highPerfBound && x.existsOnDisk) && (
                        <button
                          className="btn btn-p btn-s"
                          disabled={busy !== ""}
                          onClick={() => void runAct("gpuAll", "一键绑定独显失败", async () => {
                            setGpuInfo(await api.applyAllRecommendedGpu());
                            setDailyMsg("已将检测到的全部设计/制图软件一键绑定至高性能独立显卡！");
                          })}
                        >
                          <span>⚡ 一键全部绑定高性能独显</span>
                        </button>
                      )}
                    </div>
                  </div>

                  {!gpuInfo || gpuInfo.items.length === 0 ? (
                    <div className="xs">暂未在默认路径自动发现设计软件，可点击右上角「手动选入软件 .exe 绑定独显…」指定任意主程序。</div>
                  ) : (
                    gpuInfo.items.map((it) => (
                      <div className="item-box row-sb" style={{ background: it.highPerfBound ? "#f0fdf4" : "#fff" }} key={it.exePath}>
                        <div style={{ flex: 1, minWidth: 0 }}>
                          <div className="row">
                            <b>{it.appLabel}</b>
                            <span className="badge b-gray">{it.exeName}</span>
                            <span className={`badge ${it.highPerfBound ? "b-safe" : "b-warn"}`}>
                              {it.highPerfBound ? "🚀 已锁定高性能独显" : "系统默认（可能走核显）"}
                            </span>
                          </div>
                          <div className="mono">{it.exePath}</div>
                        </div>
                        <button
                          className={`btn btn-s ${it.highPerfBound ? "btn-o" : "btn-p"}`}
                          disabled={busy !== ""}
                          onClick={() => void runAct(`gpu_${it.exeName}`, "切换显卡绑定失败", async () => {
                            setGpuInfo(await api.setAppHighPerfGpu(it.exePath, !it.highPerfBound));
                          })}
                        >
                          {it.highPerfBound ? "恢复系统默认" : "绑定高性能独显"}
                        </button>
                      </div>
                    ))
                  )}
                </section>

                <section className="card col">
                  <div className="row-sb">
                    <div>
                      <div className="row">
                        <b style={{ fontSize: 15.5 }}>📋 办公电脑软硬件报修配置名片（一键复制发企业微信给网管）</b>
                        <span className="badge b-safe">免翻系统设置 · 1 秒汇总全套台账</span>
                      </div>
                      <div className="sub">电脑故障报修或资产登记时，一键复制完整的主机名、IP/MAC、系统版本、CPU/内存、双显卡驱动与各盘剩余容量。</div>
                    </div>
                    <div className="row">
                      <button
                        className="btn btn-o btn-s"
                        disabled={busy !== ""}
                        onClick={() => void runAct("cardRef", "刷新配置名片失败", async () => {
                          setAssetCard(await api.getWorkstationAssetCard());
                        })}
                      >
                        <RefreshCw size={13} className={busy === "cardRef" ? "spin" : ""} /><span>刷新配置</span>
                      </button>
                      {assetCard && (
                        <button
                          className="btn btn-p"
                          onClick={() => void copyToClipboard(assetCard.formattedText, "已将本机完整报修配置名片复制到剪贴板，可直接 Ctrl+V 粘贴发给网管！")}
                        >
                          <span>📋 一键复制报修配置名片</span>
                        </button>
                      )}
                    </div>
                  </div>
                  {assetCard && (
                    <pre
                      className="mono"
                      style={{
                        background: "#0f172a",
                        color: "#f8fafc",
                        padding: "13px 16px",
                        borderRadius: 9,
                        whiteSpace: "pre-wrap",
                        lineHeight: 1.65,
                        fontSize: 12.5,
                      }}
                    >
                      {assetCard.formattedText}
                    </pre>
                  )}
                </section>
              </>
            )}
          </>
        )}

        {tab === "history" && (
          <>
            <section className="card row-sb">
              <div>
                <div className="row">
                  <Sparkles size={16} color="#2563eb" />
                  <b style={{ fontSize: 15.5 }}>软件版本与在线自动热升级（当前版本 v{updateInfo?.currentVersion ?? "1.0.0-beta.1"}）</b>
                  <span className="badge b-safe">SHA-256 数字指纹核验 · 免重装保留全部配置</span>
                </div>
                <div className="sub" style={{ marginTop: 3 }}>
                  {updateInfo ? updateInfo.statusMsg : "软件每次启动时将自动静默检查新版本；支持单文件版/绿色版原地无感热替换升级与国内网络加速下载。"}
                </div>
              </div>
              <div className="row">
                <button
                  className="btn btn-o"
                  disabled={busy !== ""}
                  onClick={() => void runAct("chkUpdHist", "检查更新失败", async () => {
                    setDismissed((p) => ({ ...p, update: false }));
                    const u = await api.checkAppUpdate();
                    setUpdateInfo(u);
                    setUpdateMsg(u.statusMsg);
                  })}
                >
                  <RefreshCw size={14} className={busy === "chkUpdHist" ? "spin" : ""} />
                  <span>{busy === "chkUpdHist" ? "正在连接更新源..." : "立即检查新版本"}</span>
                </button>
                {updateInfo?.hasUpdate && (
                  <button
                    className="btn btn-p"
                    disabled={busy !== ""}
                    onClick={() => void runAct("doUpgrade", "在线升级失败", async () => {
                      const res = await api.performOnlineUpdate();
                      setUpdateMsg(res.message);
                    })}
                  >
                    <Zap size={14} /><span>一键升级至 v{updateInfo.latestVersion}</span>
                  </button>
                )}
              </div>
            </section>

            <section className="card col">
              <div>
                <b style={{ fontSize: 15.5 }}>自定义保护目录白名单（垃圾清理与闲时查重双重豁免）</b>
                <div className="sub">加入白名单的目录及其子文件，在一键清理、定期清理与闲时重复文件查重中均会被底层自动跳过。</div>
              </div>
              <div className="row">
                <button className="btn btn-o" onClick={async () => {
                  try {
                    const dirs = await api.pickFoldersDialog();
                    if (cfg && dirs.length) {
                      const next = [...cfg.excludedPaths];
                      for (const raw of dirs) {
                        const d = raw.trim().replace(/[\\/]+$/, "");
                        if (d && !next.some((x) => x.toLowerCase() === d.toLowerCase())) next.push(d);
                      }
                      await updateExclusions(next);
                    }
                  } catch (e) { setErr(String(e)); }
                }}><FolderOpen size={14} /><span>浏览选择保护目录…</span></button>
                <input className="inp" style={{ flex: 1 }} placeholder="或输入路径，例如 D:\涉密归档项目" value={exInput} onChange={(e) => setExInput(e.target.value)} />
                <button className="btn btn-p" onClick={() => {
                  const v = exInput.trim().replace(/[\\/]+$/, "");
                  if (v && cfg && !cfg.excludedPaths.some((x) => x.toLowerCase() === v.toLowerCase())) void updateExclusions([...cfg.excludedPaths, v]);
                  setExInput("");
                }}>添加保护</button>
              </div>
              {cfg?.excludedPaths.map((p) => (
                <div className="item-box row-sb" key={p}><span className="mono">{p}</span><button className="btn btn-o btn-s" onClick={() => void updateExclusions(cfg.excludedPaths.filter((x) => x !== p))}>移除</button></div>
              ))}
            </section>
            <section className="card col">
              <b style={{ fontSize: 15.5 }}>历史清理、资料迁移与查重审计日志</b>
              {!history.length ? <div className="xs">暂无记录。</div> : history.map((h, i) => (
                <div className="item-box col" style={{ background: "#fff" }} key={`${h.finishedAt}-${i}`}>
                  <div className="row-sb">
                    <div className="row">
                      <b>{h.finishedAt}</b>
                      <span className={`badge ${h.triggerMode !== "manual" ? "b-safe" : "b-gray"}`}>{TRIGGER_LABELS[h.triggerMode] ?? "手动清理"}</span>
                      <span className="xs">
                        {h.triggerMode === "sys_optimize"
                          ? "无损注册表提速"
                          : h.triggerMode.endsWith("_relocate")
                            ? "NTFS 校验迁移"
                            : h.useRecycleBin
                              ? "回收站保护"
                              : "直接清理"} · {h.durationMs} ms
                      </span>
                    </div>
                    <b style={{ color: "var(--ok)" }}>
                      {h.triggerMode === "sys_optimize" ? `优化 ${h.deletedCount} 项` : `释放 ${fmtBytes(h.freedBytes)}（${h.deletedCount} 项）`}
                    </b>
                  </div>
                  {h.details.length > 0 && (
                    <div className="xs">
                      {h.details.map((d) => (h.triggerMode === "sys_optimize" ? d.ruleName : `${d.ruleName} (${fmtBytes(d.freedBytes)})`)).join(" · ")}
                    </div>
                  )}
                </div>
              ))}
            </section>
          </>
        )}
      </main>
    </div>
  );
};
