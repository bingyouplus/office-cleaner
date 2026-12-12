import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle, ArrowRightLeft, CalendarClock, CheckCircle2, ChevronDown, ChevronUp,
  Files, FolderOpen, HardDrive, History, Lock, Plus, RefreshCw, RotateCcw, Search, ShieldCheck, Sparkles, Trash2, Wrench, Zap,
} from "lucide-react";
import {
  api, bindAuthGuard, CATEGORIES, DEDUP_FILE_TYPES, fmtBytes, fmtDate, fmtDateTime,
  resolveDedupGroupType, RISKS, TRIGGER_LABELS, WEEKDAYS,
  type AppConfig, type CleanReport, type CleanRule, type DedupConfig,
  type DedupOverview, type DedupReport, type DedupTypeKey, type DiskSpaceInfo, type LargeFileEntry,
  type OfficeStorageAdvisorItem, type OptimizerOverview, type RuleCategory, type RuleScanResult, type ScanSummary,
  type ScheduleConfig, type ScheduleStatus, type StartupAdvice, type UserFoldersOverview, type WpsRelocationOverview,
} from "./core";

type Tab = "clean" | "schedule" | "advisor" | "dedup" | "boost" | "history";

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
  const [optInfo, setOptInfo] = useState<OptimizerOverview | null>(null);
  const [startupFilter, setStartupFilter] = useState<"all" | StartupAdvice>("all");
  const [optMsg, setOptMsg] = useState<string | null>(null);
  const [dismissed, setDismissed] = useState<{ prof?: boolean; wps?: boolean; dedup?: boolean }>({});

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
    const st = await api.getOptimizerState();
    if (st) setOptInfo(st);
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
        await Promise.all([refreshProfileDirs(), refreshWps(), refreshDedup(c.excludedPaths), refreshOptimizer()]);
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
    if (auth === "ok" && tab === "advisor" && !advisors.length) {
      api.getStorageAdvisors().then(setAdvisors).catch((e) => {
        if (String(e).includes("请向粤建二院申请权限")) setAuth("denied");
        else setErr(String(e));
      });
    }
  }, [auth, tab, advisors.length]);

  const toggleSet = (setter: React.Dispatch<React.SetStateAction<Set<string>>>, id: string) =>
    setter((p) => { const n = new Set(p); n.has(id) ? n.delete(id) : n.add(id); return n; });

  const addDedupDirs = (dirs: string[]) => {
    if (!draftDedup || !dirs.length) return;
    const next = [...draftDedup.scanDirs];
    for (const raw of dirs) {
      const v = raw.trim();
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
            ["boost", Zap, "开机与性能优化"],
            ["history", History, "清理日志与白名单"],
          ] as const).map(([k, Icon, label]) => {
            const boostCount = (optInfo?.recommendDisableCount ?? 0) + (optInfo?.pendingTweaksCount ?? 0);
            return (
              <button key={k} className={tab === k ? "on" : ""} onClick={() => { setTab(k); if (k === "boost") void refreshOptimizer(); }}>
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
                {summary && <span className="badge b-safe">并行扫描 {summary.durationMs} ms</span>}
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
                      <input className="inp" style={{ flex: 1 }} placeholder="或直接粘贴文件夹路径，如 D:\资料备份 或 E:\项目图纸归档" value={dedupDirInput} onChange={(e) => setDedupDirInput(e.target.value)} />
                      <button className="btn btn-o" onClick={() => { addDedupDirs([dedupDirInput]); setDedupDirInput(""); }}>手动添加</button>
                    </div>
                    {!draftDedup.scanDirs.length ? <div className="xs">尚未添加查重目录，请点击「浏览选择文件夹…」或上方快捷预设按钮。</div> : draftDedup.scanDirs.map((dir) => (
                      <div className="item-box row-sb" style={{ background: "#fff", padding: "7px 11px" }} key={dir}>
                        <span className="mono">{dir}</span>
                        <div className="row">
                          <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(dir)}><FolderOpen size={12} /></button>
                          <button className="btn btn-o btn-s" onClick={() => setDraftDedup({ ...draftDedup, scanDirs: draftDedup.scanDirs.filter((x) => x !== dir) })}>移除</button>
                        </div>
                      </div>
                    ))}
                  </div>
                  <div className="row-sb" style={{ marginTop: 6 }}>
                    <span className="xs">原件留存策略：正式项目目录 &gt; 桌面 &gt; 微信/企微 &gt; 下载临时区；同级按最早修改+创建时间留存原件，微信重复件默认勾选，跨项目同名 CAD 图框默认防断链保护。</span>
                    <div className="row">
                      <button className="btn btn-o" disabled={busy !== ""} onClick={() => void runAct("dedup", "保存查重设置失败", async () => {
                        setDedupMsg(null);
                        const st = await api.saveDedupSettings(draftDedup);
                        setDedupInfo(st); setDraftDedup(st.config); setSchedStatus(await api.getScheduleInfo());
                        setDedupMsg(st.config.enabled && st.config.scanDirs.length > 0 ? "已保存并激活 Windows 闲时无感查重探针！" : "已保存查重配置（后台自动查重已关闭）。");
                      })}><CalendarClock size={15} /><span>{busy === "dedup" ? "处理中..." : "保存闲时规则"}</span></button>
                      <button className="btn btn-p" disabled={busy !== "" || !draftDedup.scanDirs.length} onClick={() => void runAct("dedup", "查重扫描中止", async () => {
                        setDedupMsg(null); setDedupTypes(new Set()); setDedupLimit(80);
                        const rep = await api.runDedupNow(draftDedup);
                        setDedupReport(rep); setDedupSelected(buildSmartDedupSet(rep, cfg?.excludedPaths));
                        const st = await api.getDedupState(); if (st) { setDedupInfo(st); setDraftDedup(st.config); }
                        setDedupMsg(`扫描完成（耗时 ${rep.durationMs} ms，增量缓存命中 ${rep.cacheHits} 项）：共发现 ${rep.groups.length} 组重复文件，可省 ${fmtBytes(rep.totalWastedBytes)}。`);
                      })}><Search size={15} className={busy === "dedup" ? "spin" : ""} /><span>{busy === "dedup" ? "三级漏斗极速查重中..." : "立即扫描查重"}</span></button>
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
                        <span className="badge b-safe">耗时 {dedupReport.durationMs} ms · 增量缓存命中 {dedupReport.cacheHits} 项</span>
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
                          return (
                            <div className="rule row-sb" style={{ padding: "9px 14px", background: lockSurvivor ? "#f0fdf4" : undefined }} key={f.path}>
                              <label className="row" style={{ flex: 1, minWidth: 0, cursor: lockSurvivor ? "not-allowed" : "pointer", flexWrap: "nowrap" }} title={whitelisted ? "该文件位于保护目录白名单内，已强制豁免清理" : lockSurvivor ? "每组强制保留至少 1 份原件；如需改删此文件，请先取消同组其他勾选" : ""}>
                                <input type="checkbox" className="chk" checked={checked} disabled={lockSurvivor} onChange={() => toggleSet(setDedupSelected, f.path)} />
                                <div style={{ minWidth: 0 }}>
                                  <div className="row">
                                    <b>{f.name}</b>
                                    <span className={`badge ${checked ? "b-warn" : "b-safe"}`}>{whitelisted ? "白名单保护中" : checked ? "待移入回收站" : lockSurvivor ? "保留原件（保底锁）" : "保留"}</span>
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
                    <span className="sub">🛡️ 双重防呆保护：每组必留 ≥1 份未改动原件 + 批量移入 Windows 回收站可随时还原</span>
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
                        setDedupMsg(`已安全移入系统回收站 ${res.deletedCount} 个副本，释放空间 ${fmtBytes(res.freedBytes)}${res.skippedModifiedOrProtected > 0 ? `（自动保护跳过 ${res.skippedModifiedOrProtected} 个近期变动、保底原件或超回收站配额项）` : ""}！`);
                        await syncDiskAndHist();
                      })}><Trash2 size={15} /><span>{busy === "dedupDel" ? "正在批量移入回收站..." : "将所选副本移入回收站"}</span></button>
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
          </>
        )}

        {tab === "history" && (
          <>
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
