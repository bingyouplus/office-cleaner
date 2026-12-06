import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle, ArrowRightLeft, CalendarClock, CheckCircle2, ChevronDown, ChevronUp,
  FolderOpen, HardDrive, History, RefreshCw, Search, ShieldCheck, Sparkles, Trash2, Wrench,
} from "lucide-react";
import {
  api, CATEGORIES, fmtBytes, fmtDate, RISKS, WEEKDAYS,
  type AppConfig, type CleanReport, type CleanRule, type DiskSpaceInfo, type LargeFileEntry,
  type OfficeStorageAdvisorItem, type RuleCategory, type RuleScanResult, type ScanSummary,
  type ScheduleConfig, type ScheduleStatus, type UserFoldersOverview, type WpsRelocationOverview,
} from "./core";

type Tab = "clean" | "schedule" | "advisor" | "history";

export const App: React.FC = () => {
  const [tab, setTab] = useState<Tab>("clean");
  const [disk, setDisk] = useState<DiskSpaceInfo | null>(null);
  const [catalog, setCatalog] = useState<CleanRule[]>([]);
  const [summary, setSummary] = useState<ScanSummary | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [useTrash, setUseTrash] = useState(true);
  const [ignoreBusy, setIgnoreBusy] = useState(false);
  const [busy, setBusy] = useState<"" | "scan" | "clean" | "sched" | "large" | "prof">("");
  const [lastReport, setLastReport] = useState<CleanReport | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const [schedStatus, setSchedStatus] = useState<ScheduleStatus | null>(null);
  const [draftSched, setDraftSched] = useState<ScheduleConfig | null>(null);
  const [schedMsg, setSchedMsg] = useState<string | null>(null);

  // 五大系统个人资料夹（文档/桌面/下载/图片/收藏夹）整体迁移状态
  const [profInfo, setProfInfo] = useState<UserFoldersOverview | null>(null);
  const [profDrive, setProfDrive] = useState("");
  const [profConfirmedClose, setProfConfirmedClose] = useState(false);
  const [profMsg, setProfMsg] = useState<string | null>(null);
  const [hideProfAlert, setHideProfAlert] = useState(false);

  // WPS 专项无损搬家状态
  const [wpsInfo, setWpsInfo] = useState<WpsRelocationOverview | null>(null);
  const [targetDrive, setTargetDrive] = useState("");
  const [migratingId, setMigratingId] = useState<string | null>(null);
  const [wpsMsg, setWpsMsg] = useState<string | null>(null);
  const [hideWpsAlert, setHideWpsAlert] = useState(false);

  const [advisors, setAdvisors] = useState<OfficeStorageAdvisorItem[]>([]);
  const [largeFiles, setLargeFiles] = useState<LargeFileEntry[]>([]);
  const [minMb, setMinMb] = useState(100);
  const [history, setHistory] = useState<CleanReport[]>([]);
  const [cfg, setCfg] = useState<AppConfig | null>(null);
  const [exInput, setExInput] = useState("");

  const refreshProfileDirs = async () => {
    const info = await api.getUserFoldersStatus();
    if (info) {
      setProfInfo(info);
      const fitDrive = info.drives.find((d) => d.canFit);
      setProfDrive((prev) => {
        if (prev && info.drives.some((d) => d.mountPoint === prev && d.canFit)) return prev;
        return fitDrive?.mountPoint || "";
      });
    }
  };

  const refreshWps = async () => {
    const info = await api.getWpsRelocation();
    if (info) {
      setWpsInfo(info);
      setTargetDrive((prev) => prev || info.targetDrives[0]?.mountPoint || "");
    }
  };

  useEffect(() => {
    (async () => {
      try {
        const [d, rules, hist] = await Promise.all([api.getDiskOverview(), api.getRulesCatalog(), api.getCleanHistory()]);
        setDisk(d); setCatalog(rules); setHistory(hist);
        setSelected(new Set(rules.filter((r) => r.defaultChecked).map((r) => r.id)));
        try {
          const [c, sc] = await Promise.all([api.getAppConfig(), api.getScheduleInfo()]);
          setCfg(c); setUseTrash(c.useRecycleBin); setSchedStatus(sc); setDraftSched(sc.config);
          await Promise.all([refreshProfileDirs(), refreshWps()]);
        } catch { /* web preview */ }
      } catch (e) { setErr(String(e)); }
    })();
  }, []);

  useEffect(() => {
    if (tab === "advisor" && !advisors.length) {
      api.getStorageAdvisors().then(setAdvisors).catch((e) => setErr(String(e)));
    }
  }, [tab, advisors.length]);

  const onScan = async () => {
    setErr(null); setLastReport(null); setBusy("scan");
    try {
      const [s, d] = await Promise.all([api.scanJunk(), api.getDiskOverview()]);
      setSummary(s); setDisk(d);
      setSelected(new Set(s.results.filter((r) => r.rule.defaultChecked && r.totalBytes > 0).map((r) => r.rule.id)));
      void Promise.all([refreshProfileDirs(), refreshWps()]);
    } catch (e) { setErr(`扫描失败：${String(e)}`); }
    finally { setBusy(""); }
  };

  const onClean = async () => {
    if (!selected.size) return;
    setErr(null); setBusy("clean");
    try {
      const res = await api.cleanSelected({ ruleIds: Array.from(selected), useRecycleBin: useTrash, ignoreRunningProcesses: ignoreBusy });
      setLastReport(res.report); setDisk(res.disk);
      if (res.updatedSummary) setSummary(res.updatedSummary);
      setHistory(await api.getCleanHistory());
    } catch (e) { setErr(`清理出错：${String(e)}`); }
    finally { setBusy(""); }
  };

  const onRelocateAllProfileDirs = async () => {
    if (!profDrive) return;
    setErr(null); setProfMsg(null); setBusy("prof");
    try {
      const res = await api.relocateUserFolders(profDrive);
      setProfInfo(res.overview);
      setProfConfirmedClose(false);
      setProfMsg(`整体迁移完成（耗时 ${(res.durationMs / 1000).toFixed(1)}s）！已将「${res.migratedFolders.join("、")}」共 ${res.movedFiles} 个文件统一迁入 ${res.targetBackupRoot}，释放 C 盘 ${fmtBytes(res.freedCBytes)}！`);
      const [d, hist] = await Promise.all([api.getDiskOverview(), api.getCleanHistory()]);
      setDisk(d); setHistory(hist);
    } catch (e) { setErr(`个人资料夹迁移中止：${String(e)}`); }
    finally { setBusy(""); }
  };

  const onRelocateWps = async (folderId: string) => {
    if (!targetDrive) return;
    setErr(null); setWpsMsg(null); setMigratingId(folderId);
    try {
      const res = await api.relocateWpsDir(folderId, targetDrive);
      setWpsInfo(res.overview);
      setWpsMsg(`无损搬迁完成（耗时 ${(res.durationMs / 1000).toFixed(1)}s）！已迁移 ${res.movedFiles} 个文件至 ${res.newTargetPath}，腾出 C 盘 ${fmtBytes(res.freedCBytes)}！`);
      const [d, hist] = await Promise.all([api.getDiskOverview(), api.getCleanHistory()]);
      setDisk(d); setHistory(hist);
    } catch (e) { setErr(`WPS 搬迁中止：${String(e)}`); }
    finally { setMigratingId(null); }
  };

  const toggleSet = (setter: React.Dispatch<React.SetStateAction<Set<string>>>, id: string) =>
    setter((p) => { const n = new Set(p); n.has(id) ? n.delete(id) : n.add(id); return n; });

  const selectedBytes = useMemo(
    () => (summary ? summary.results.filter((r) => selected.has(r.rule.id)).reduce((s, r) => s + r.totalBytes, 0) : 0),
    [summary, selected]
  );
  const totalFreed = useMemo(() => history.reduce((s, h) => s + h.freedBytes, 0), [history]);

  const grouped = useMemo(() => {
    const base: RuleScanResult[] = summary ? summary.results
      : catalog.map((rule) => ({ rule, totalBytes: 0, fileCount: 0, sampleFiles: [], activeProcesses: [], skippedLockedOrDenied: 0 }));
    const m = new Map<RuleCategory, RuleScanResult[]>();
    base.forEach((it) => m.set(it.rule.category, [...(m.get(it.rule.category) ?? []), it]));
    return Array.from(m.entries()).sort((a, b) => CATEGORIES[a[0]].order - CATEGORIES[b[0]].order);
  }, [summary, catalog]);

  const updateExclusions = async (next: string[]) => { if (cfg) setCfg(await api.updateAppConfig({ ...cfg, excludedPaths: next })); };
  const barCls = !disk ? "f-ok" : disk.usedPercent >= 88 ? "f-err" : disk.usedPercent >= 75 ? "f-warn" : "f-ok";
  const hasFitDriveForProf = Boolean(profInfo?.drives.some((d) => d.canFit));
  const selectedProfDriveObj = profInfo?.drives.find((d) => d.mountPoint === profDrive);

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-ico"><Sparkles size={19} /></div>
          <div>
            <div style={{ fontWeight: 700, fontSize: 15, lineHeight: 1.25 }}>办公清道夫</div>
            <span className="org-tag">设计院二院专用</span>
          </div>
        </div>
        <nav className="nav">
          {([
            ["clean", Trash2, "一键安全清理"],
            ["schedule", CalendarClock, "定期自动清理"],
            ["advisor", ArrowRightLeft, "资料与WPS搬家"],
            ["history", History, "清理日志与白名单"],
          ] as const).map(([k, Icon, label]) => (
            <button key={k} className={tab === k ? "on" : ""} onClick={() => setTab(k)}>
              <Icon size={17} /><span>{label}</span>
              {k === "advisor" && (profInfo?.anyOnC || wpsInfo?.shouldAlert) && (
                <span className="badge b-warn" style={{ marginLeft: "auto" }}>待搬迁</span>
              )}
            </button>
          ))}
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
                <HardDrive size={18} color="#2563eb" />
                <span>系统盘 ({disk?.drive ?? "C:\\"})</span>
                {disk && disk.usedPercent >= 88 && <span className="badge b-deep">空间告急 {disk.usedPercent}%</span>}
                {disk?.isPortableMode && <span className="badge b-gray">绿色便携</span>}
                {summary && <span className="badge b-safe">并行扫描 {summary.durationMs} ms</span>}
              </div>
              <span className="sub">可用 <b>{disk ? fmtBytes(disk.availableBytes) : "--"}</b> / 共 {disk ? fmtBytes(disk.totalBytes) : "--"}</span>
            </div>
            <div className="bar"><div className={barCls} style={{ width: `${Math.min(disk?.usedPercent ?? 0, 100)}%` }} /></div>
            <div className="row-sb xs">
              <span>已用：{disk ? fmtBytes(disk.usedBytes) : "--"}</span>
              <span>历史累计已释放：{fmtBytes(totalFreed)}</span>
            </div>
          </div>
          {tab === "clean" && (
            <button className="btn btn-p" onClick={onScan} disabled={busy !== ""}>
              <RefreshCw size={15} className={busy === "scan" ? "spin" : ""} />
              <span>{busy === "scan" ? "多核扫描中..." : "极速扫描办公垃圾"}</span>
            </button>
          )}
        </section>

        {/* 首页主动提醒 1：系统登录用户名下五大资料夹默认仍在 C 盘提醒 */}
        {tab === "clean" && profInfo?.anyOnC && !hideProfAlert && (
          <div className="banner bn-warn">
            <div style={{ flex: 1 }}>
              <div className="row">
                <ArrowRightLeft size={16} />
                <b>检测到当前用户下有 {profInfo.countOnC} 个系统资料夹（文档/桌面/下载/图片/收藏夹）默认仍在 C 盘（共占 {fmtBytes(profInfo.totalCBytes)}）！</b>
              </div>
              <div className="sub" style={{ marginTop: 2, color: "#92400e" }}>
                桌面文件、浏览器下载与微信文档长期堆积会撑满系统盘且重装系统易丢失。
                {hasFitDriveForProf
                  ? `已检测到可用目标盘，可一键打包统一迁移至「${profInfo.drives.find((d) => d.canFit)?.targetRoot}」下对应文件夹。`
                  : "点击查看各盘符剩余容量对比。"}
              </div>
            </div>
            <div className="row" style={{ flexShrink: 0 }}>
              <button className="btn btn-p btn-s" onClick={() => setTab("advisor")}>前往整体迁移</button>
              <button className="btn btn-o btn-s" onClick={() => setHideProfAlert(true)}>忽略</button>
            </div>
          </div>
        )}

        {/* 首页主动提醒 2：WPS 云同步与备份大户提醒 */}
        {tab === "clean" && wpsInfo?.shouldAlert && !hideWpsAlert && (
          <div className="banner bn-warn">
            <div style={{ flex: 1 }}>
              <div className="row"><ArrowRightLeft size={16} /><b>发现 WPS 云同步与自动备份正在占用 C 盘 {fmtBytes(wpsInfo.totalCBytes)} 空间！</b></div>
              <div className="sub" style={{ marginTop: 2, color: "#92400e" }}>
                WPS 默认把云文档缓存与历史备份存在 C 盘隐藏目录，支持一键无损搬迁至其他盘。
              </div>
            </div>
            <div className="row" style={{ flexShrink: 0 }}>
              <button className="btn btn-p btn-s" onClick={() => setTab("advisor")}>前往搬迁</button>
              <button className="btn btn-o btn-s" onClick={() => setHideWpsAlert(true)}>忽略</button>
            </div>
          </div>
        )}

        {schedStatus?.pathDrifted && (
          <div className="banner bn-warn">
            <div className="row"><Wrench size={17} /><span><b>检测到单文件路径变动：</b>定时任务绑定的旧路径已失效，请一键同步。</span></div>
            <button className="btn btn-o btn-s" onClick={async () => { const st = await api.repairSchedulePath(); setSchedStatus(st); setDraftSched(st.config); }}>一键修复路径</button>
          </div>
        )}

        {err && (
          <div className="banner bn-warn">
            <div className="row"><AlertTriangle size={16} /><span>{err}</span></div>
            <button className="btn btn-o btn-s" onClick={() => setErr(null)}>关闭</button>
          </div>
        )}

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
                    const rk = RISKS[rule.risk];
                    const isExp = expanded.has(rule.id);
                    return (
                      <div className="rule" key={rule.id}>
                        <div className="rule-top">
                          <div className="row" style={{ alignItems: "flex-start", flex: 1, flexWrap: "nowrap" }}>
                            <input type="checkbox" className="chk" style={{ marginTop: 3 }} checked={selected.has(rule.id)} onChange={() => toggleSet(setSelected, rule.id)} />
                            <div>
                              <div className="row">
                                <b>{rule.name}</b>
                                <span className={`badge ${rk.cls}`} title={rk.hint}>{rk.label}</span>
                                {rule.volatileCache && <span className="badge b-gray">纯缓存极速直删</span>}
                                {activeProcesses.length > 0 && <span className="badge b-warn">运行保护 ({activeProcesses.join(", ")})</span>}
                              </div>
                              <div className="sub">{rule.description}</div>
                              <div className="tip">🛡️ {rule.safetyNote}</div>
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
                <button className="btn btn-ok" disabled={!summary || !selected.size || !selectedBytes || busy !== ""} onClick={onClean}>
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
                  <select className="inp" value={draftSched.frequency} onChange={(e) => setDraftSched({ ...draftSched, frequency: e.target.value as ScheduleConfig["frequency"] })}>
                    <option value="daily">每天自动清理</option>
                    <option value="weekly">每周固定一天（推荐）</option>
                    <option value="monthly">每月固定日期</option>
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
                <div className="field">
                  <label>执行时间（建议午休 12:30）</label>
                  <input type="time" className="inp" value={draftSched.timeOfDay} onChange={(e) => setDraftSched({ ...draftSched, timeOfDay: e.target.value })} />
                </div>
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
              <button className="btn btn-p" disabled={busy === "sched"} onClick={async () => {
                setBusy("sched"); setSchedMsg(null); setErr(null);
                try {
                  const st = await api.saveSchedule(draftSched);
                  setSchedStatus(st); setDraftSched(st.config);
                  setSchedMsg(st.config.enabled ? "已同步至 Windows 任务计划程序！" : "已关闭并移除定时任务。");
                } catch (e) { setErr(`保存失败：${String(e)}`); }
                finally { setBusy(""); }
              }}>
                <CalendarClock size={15} /><span>{busy === "sched" ? "正在同步..." : "保存并同步计划任务"}</span>
              </button>
            </div>
          </section>
        )}

        {tab === "advisor" && (
          <>
            {/* ==================== 1. 系统五大个人资料夹打包整体迁移至「资料备份」 ==================== */}
            <section className="card col">
              <div className="row-sb">
                <div>
                  <div className="row">
                    <HardDrive size={17} color="#2563eb" />
                    <b style={{ fontSize: 15.5 }}>系统个人资料夹 · 一键整体迁移（文档 / 桌面 / 下载 / 图片 / 收藏夹）</b>
                    {profInfo && (
                      <span className={`badge ${profInfo.anyOnC ? "b-warn" : "b-safe"}`}>
                        {profInfo.anyOnC ? `C盘待迁共 ${fmtBytes(profInfo.totalCBytes)}（含安全余量需 ${fmtBytes(profInfo.requiredBytes)}）` : "✓ 全部已在非 C 盘"}
                      </span>
                    )}
                  </div>
                  <div className="sub">
                    统一存放到所选盘符的 <b>「资料备份\文档、桌面、下载、图片、收藏夹」</b> 对应目录；采用「系统位置重定向 + 原C盘透明目录联接」双保险，微信聊天记录与 CAD 历史记录 100% 不断链。
                  </div>
                </div>
                <button className="btn btn-o btn-s" onClick={() => void refreshProfileDirs()} disabled={busy === "prof"}>
                  重新检测状态
                </button>
              </div>

              {profMsg && <div className="banner bn-ok"><CheckCircle2 size={17} /><span>{profMsg}</span></div>}

              {/* 迁移前安全拦截与强提醒 */}
              {profInfo?.anyOnC && (
                <div className="banner bn-warn" style={{ flexDirection: "column", alignItems: "stretch", gap: 6 }}>
                  <div>
                    <b>⚠️ 迁移前安全提醒：</b>执行迁移前，请务必<b>先保存手头工作并关闭正在运行的软件（如 CAD、WPS、Office、微信/企微、浏览器）及所有打开的文件夹窗口</b>，防止因文件占用造成程序异常或资料丢失！
                  </div>
                  {profInfo.activeApps.length > 0 && (
                    <div style={{ color: "#b91c1c", fontWeight: 700 }}>
                      🚫 检测到以下关联软件仍在运行：{profInfo.activeApps.join("、")} —— 请先全部退出后点击右上角「重新检测状态」！
                    </div>
                  )}
                  {profInfo.onedriveFolders.length > 0 && (
                    <div style={{ color: "#b91c1c", fontWeight: 700 }}>
                      🚫 检测到「{profInfo.onedriveFolders.join("、")}」正被 OneDrive 接管备份 —— 请先在右下角 OneDrive「设置 → 同步和备份 → 管理备份」关闭后再迁移！
                    </div>
                  )}
                  {profInfo.selfInSource && (
                    <div style={{ color: "#b91c1c", fontWeight: 700 }}>
                      🚫 当前运行的 OfficeClean 单文件程序正放在「桌面」或「下载」目录内，会被系统锁定 —— 请先将本程序移到其他盘（或使用安装包版）后再迁移！
                    </div>
                  )}
                </div>
              )}

              {/* 五大文件夹状态明细 */}
              {profInfo && (
                <div className="grid-rules">
                  {profInfo.folders.map((f) => (
                    <div className="item-box row-sb" style={{ background: f.onCDrive ? "#fff" : "#f0fdf4" }} key={f.id}>
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <div className="row">
                          <b>{f.name}</b>
                          {f.onCDrive ? (
                            <span className="badge b-warn">在 C 盘 · {fmtBytes(f.sizeBytes)} ({f.fileCount} 项)</span>
                          ) : (
                            <span className="badge b-safe">✓ 已在非 C 盘</span>
                          )}
                          {f.onedriveManaged && <span className="badge b-deep">OneDrive接管中</span>}
                        </div>
                        <div className="mono" style={{ marginTop: 2 }}>当前：{f.currentPath}</div>
                        {f.onCDrive && selectedProfDriveObj && (
                          <div className="tip">目标：{selectedProfDriveObj.targetRoot}\{f.name}</div>
                        )}
                      </div>
                      <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(f.currentPath)}>
                        <FolderOpen size={13} />
                      </button>
                    </div>
                  ))}
                </div>
              )}

              {/* 盘符容量比对选择与整体执行操作栏 */}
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
                            {d.mountPoint}（可用 {fmtBytes(d.availableBytes)} · {d.canFit ? `空间充足 → 存入 ${d.targetRoot}` : `空间不足，需 ${fmtBytes(profInfo.requiredBytes)}`}）
                          </option>
                        ))}
                      </select>
                    )}
                    {!hasFitDriveForProf && profInfo.drives.length > 0 && (
                      <span className="badge b-deep">所有其他盘符剩余空间均不足以容纳当前资料！</span>
                    )}
                  </div>

                  <div className="row" style={{ gap: 12 }}>
                    <label className="row sub" style={{ cursor: "pointer" }}>
                      <input type="checkbox" className="chk" checked={profConfirmedClose} onChange={(e) => setProfConfirmedClose(e.target.checked)} />
                      <span><b>我已保存工作并关闭正在使用的软件与文件夹窗口</b></span>
                    </label>
                    <button
                      className="btn btn-p"
                      disabled={
                        busy !== "" ||
                        !profDrive ||
                        !hasFitDriveForProf ||
                        !profConfirmedClose ||
                        profInfo.activeApps.length > 0 ||
                        profInfo.onedriveFolders.length > 0 ||
                        profInfo.selfInSource
                      }
                      onClick={() => void onRelocateAllProfileDirs()}
                    >
                      <ArrowRightLeft size={15} className={busy === "prof" ? "spin" : ""} />
                      <span>{busy === "prof" ? "正在8核整体迁移校验中..." : `一键整体迁入 ${selectedProfDriveObj?.targetRoot || "资料备份"}`}</span>
                    </button>
                  </div>
                </div>
              )}
            </section>

            {/* ==================== 2. WPS 云同步与备份专项搬家 ==================== */}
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
              {wpsInfo && wpsInfo.editorRunning.length > 0 && (
                <div className="banner bn-warn"><span>⚠️ <b>检测到 WPS 窗口或升级程序正在运行（{wpsInfo.editorRunning.join(", ")}）</b>：请先保存并关闭文档窗口再执行搬迁。</span></div>
              )}

              {!wpsInfo || !wpsInfo.folders.length ? (
                <div className="xs">未在本机 C 盘检测到 WPS 同步或本地备份目录。</div>
              ) : wpsInfo.folders.map((f) => {
                const isMoving = migratingId === f.id;
                return (
                  <div className="item-box row-sb" style={{ background: f.alreadyMigrated && !f.targetBroken ? "#f0fdf4" : "#fff" }} key={f.id}>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div className="row">
                        <b>{f.title}</b>
                        <span className={`badge ${f.kind === "cloud_sync" ? "b-deep" : "b-warn"}`}>{f.kind === "cloud_sync" ? "云同步目录" : "自动备份库"}</span>
                        {f.alreadyMigrated ? (
                          f.targetBroken
                            ? <span className="badge b-deep">⚠️ 映射目标盘已丢失 ({f.migratedTarget})</span>
                            : <span className="badge b-safe">✓ 已无损映射至 {f.migratedTarget}</span>
                        ) : (
                          <>
                            <span className="badge b-gray">{fmtBytes(f.cDriveBytes)}（{f.fileCount} 个文件）</span>
                            {f.hasCloudStubs && <span className="badge b-warn">含云端脱机占位文件（请按下方指引在WPS内迁移）</span>}
                          </>
                        )}
                      </div>
                      <div className="mono">{f.path}</div>
                      <div className="tip">💡 {f.manualGuide}</div>
                    </div>
                    <div className="row" style={{ flexShrink: 0 }}>
                      <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(f.migratedTarget && !f.targetBroken ? f.migratedTarget : f.path)}>
                        <FolderOpen size={13} /><span>打开目录</span>
                      </button>
                      {f.alreadyMigrated && f.targetBroken && (
                        <button className="btn btn-p btn-s" onClick={async () => {
                          try { setWpsInfo(await api.repairWpsJunction(f.id)); setWpsMsg("已修复失效的悬空目录映射。"); }
                          catch (e) { setErr(String(e)); }
                        }}>修复失效映射</button>
                      )}
                      {!f.alreadyMigrated && !f.hasCloudStubs && wpsInfo.targetDrives.length > 0 && (
                        <button className="btn btn-p btn-s" disabled={migratingId !== null || wpsInfo.editorRunning.length > 0 || f.cDriveBytes === 0} onClick={() => void onRelocateWps(f.id)}>
                          <ArrowRightLeft size={13} className={isMoving ? "spin" : ""} />
                          <span>{isMoving ? "8核校验搬迁中..." : `一键搬迁至 ${targetDrive || "其他盘"}`}</span>
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </section>

            {/* ==================== 3. 大文件 Top 40 定位 & CAD/系统提示 ==================== */}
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
                  <button className="btn btn-p" disabled={busy === "large"} onClick={async () => {
                    setBusy("large"); try { setLargeFiles(await api.scanLargeFiles(minMb, 40)); } catch (e) { setErr(String(e)); } finally { setBusy(""); }
                  }}><Search size={14} /><span>{busy === "large" ? "扫描中..." : "扫描大文件"}</span></button>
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

        {tab === "history" && (
          <>
            <section className="card col">
              <b style={{ fontSize: 15.5 }}>自定义保护目录白名单（组件级严格边界匹配）</b>
              <div className="row">
                <input className="inp" style={{ flex: 1 }} placeholder="例如 C:\Users\Admin\AppData\Local\Temp\CAD_Work" value={exInput} onChange={(e) => setExInput(e.target.value)} />
                <button className="btn btn-p" onClick={() => { const v = exInput.trim(); if (v && cfg && !cfg.excludedPaths.includes(v)) void updateExclusions([...cfg.excludedPaths, v]); setExInput(""); }}>添加保护</button>
              </div>
              {cfg?.excludedPaths.map((p) => (
                <div className="item-box row-sb" key={p}><span className="mono">{p}</span><button className="btn btn-o btn-s" onClick={() => void updateExclusions(cfg.excludedPaths.filter((x) => x !== p))}>移除</button></div>
              ))}
            </section>

            <section className="card col">
              <b style={{ fontSize: 15.5 }}>历史清理与搬迁审计日志</b>
              {!history.length ? <div className="xs">暂无记录。</div> : history.map((h, i) => (
                <div className="item-box col" style={{ background: "#fff" }} key={`${h.finishedAt}-${i}`}>
                  <div className="row-sb">
                    <div className="row">
                      <b>{h.finishedAt}</b>
                      <span className={`badge ${h.triggerMode !== "manual" ? "b-safe" : "b-gray"}`}>
                        {h.triggerMode === "scheduled" ? "定期自动清理" : h.triggerMode === "profile_relocate" ? "个人资料整体迁移" : h.triggerMode === "wps_relocate" ? "WPS无损搬迁" : "手动清理"}
                      </span>
                      <span className="xs">耗时 {h.durationMs ?? 0} ms</span>
                    </div>
                    <b style={{ color: "var(--ok)" }}>释放 {fmtBytes(h.freedBytes)}（{h.deletedCount} 项）</b>
                  </div>
                  {h.details.length > 0 && <div className="xs">明细：{h.details.map((d) => `${d.ruleName} (${fmtBytes(d.freedBytes)})`).join("；")}</div>}
                </div>
              ))}
            </section>
          </>
        )}
      </main>
    </div>
  );
};
