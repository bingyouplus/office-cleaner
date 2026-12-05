import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle, CalendarClock, CheckCircle2, ChevronDown, ChevronUp,
  FolderOpen, HardDrive, History, RefreshCw, Search, ShieldCheck, Sparkles, Trash2, Wrench,
} from "lucide-react";
import {
  api, CATEGORIES, fmtBytes, fmtDate, RISKS, WEEKDAYS,
  type AppConfig, type CleanReport, type CleanRule, type DiskSpaceInfo, type LargeFileEntry,
  type OfficeStorageAdvisorItem, type RuleCategory, type RuleScanResult, type ScanSummary,
  type ScheduleConfig, type ScheduleStatus,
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

  const [scanning, setScanning] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const [lastReport, setLastReport] = useState<CleanReport | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const [schedStatus, setSchedStatus] = useState<ScheduleStatus | null>(null);
  const [draftSched, setDraftSched] = useState<ScheduleConfig | null>(null);
  const [schedMsg, setSchedMsg] = useState<string | null>(null);
  const [savingSched, setSavingSched] = useState(false);

  const [advisors, setAdvisors] = useState<OfficeStorageAdvisorItem[]>([]);
  const [largeFiles, setLargeFiles] = useState<LargeFileEntry[]>([]);
  const [minMb, setMinMb] = useState(100);
  const [scanningLarge, setScanningLarge] = useState(false);

  const [history, setHistory] = useState<CleanReport[]>([]);
  const [cfg, setCfg] = useState<AppConfig | null>(null);
  const [exInput, setExInput] = useState("");

  useEffect(() => {
    (async () => {
      try {
        const [d, rules, hist] = await Promise.all([
          api.getDiskOverview(), api.getRulesCatalog(), api.getCleanHistory(),
        ]);
        setDisk(d);
        setCatalog(rules);
        setHistory(hist);
        setSelected(new Set(rules.filter((r) => r.defaultChecked).map((r) => r.id)));
        try {
          const [c, sc] = await Promise.all([api.getAppConfig(), api.getScheduleInfo()]);
          setCfg(c);
          setUseTrash(c.useRecycleBin);
          setSchedStatus(sc);
          setDraftSched(sc.config);
        } catch { /* browser preview */ }
      } catch (e) { setErr(String(e)); }
    })();
  }, []);

  useEffect(() => {
    if (tab === "advisor" && advisors.length === 0) {
      api.getStorageAdvisors().then(setAdvisors).catch((e) => setErr(String(e)));
    }
  }, [tab, advisors.length]);

  const onScan = async () => {
    setErr(null); setLastReport(null); setScanning(true);
    try {
      const [s, d] = await Promise.all([api.scanJunk(), api.getDiskOverview()]);
      setSummary(s);
      setDisk(d);
      setSelected(new Set(s.results.filter((r) => r.rule.defaultChecked && r.totalBytes > 0).map((r) => r.rule.id)));
    } catch (e) { setErr(`扫描失败：${String(e)}`); }
    finally { setScanning(false); }
  };

  const onClean = async () => {
    if (!selected.size) return;
    setErr(null); setCleaning(true);
    try {
      const res = await api.cleanSelected({
        ruleIds: Array.from(selected), useRecycleBin: useTrash, ignoreRunningProcesses: ignoreBusy,
      });
      setLastReport(res.report);
      setDisk(res.disk);
      if (res.updatedSummary) setSummary(res.updatedSummary);
      setHistory(await api.getCleanHistory());
    } catch (e) { setErr(`清理出错：${String(e)}`); }
    finally { setCleaning(false); }
  };

  const toggleSet = (setter: React.Dispatch<React.SetStateAction<Set<string>>>, id: string) =>
    setter((prev) => { const n = new Set(prev); n.has(id) ? n.delete(id) : n.add(id); return n; });

  const selectedBytes = useMemo(
    () => (summary ? summary.results.filter((r) => selected.has(r.rule.id)).reduce((s, r) => s + r.totalBytes, 0) : 0),
    [summary, selected]
  );
  const totalFreed = useMemo(() => history.reduce((s, h) => s + h.freedBytes, 0), [history]);

  const grouped = useMemo(() => {
    const base: RuleScanResult[] = summary
      ? summary.results
      : catalog.map((rule) => ({ rule, totalBytes: 0, fileCount: 0, sampleFiles: [], activeProcesses: [], skippedLockedOrDenied: 0 }));
    const m = new Map<RuleCategory, RuleScanResult[]>();
    base.forEach((item) => m.set(item.rule.category, [...(m.get(item.rule.category) ?? []), item]));
    return Array.from(m.entries()).sort((a, b) => CATEGORIES[a[0]].order - CATEGORIES[b[0]].order);
  }, [summary, catalog]);

  const onSaveSchedule = async () => {
    if (!draftSched) return;
    setSavingSched(true); setSchedMsg(null); setErr(null);
    try {
      const st = await api.saveSchedule(draftSched);
      setSchedStatus(st); setDraftSched(st.config);
      setSchedMsg(st.config.enabled ? "已写入 Windows 任务计划程序（平时 0 内存驻留，后台空闲 I/O 执行）！" : "已关闭并移除定时任务。");
    } catch (e) { setErr(`保存定时任务失败：${String(e)}`); }
    finally { setSavingSched(false); }
  };

  const updateExclusions = async (nextPaths: string[]) => {
    if (!cfg) return;
    const saved = await api.updateAppConfig({ ...cfg, excludedPaths: nextPaths });
    setCfg(saved);
  };

  const barCls = !disk ? "f-ok" : disk.usedPercent >= 88 ? "f-err" : disk.usedPercent >= 75 ? "f-warn" : "f-ok";

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-ico"><Sparkles size={19} /></div>
          <div>
            <div style={{ fontWeight: 700, fontSize: 15 }}>办公清道夫</div>
            <div className="xs">CAD · WPS · Office 极速版</div>
          </div>
        </div>
        <nav className="nav">
          {([
            ["clean", Trash2, "一键安全清理"],
            ["schedule", CalendarClock, "定期自动清理"],
            ["advisor", Search, "空间诊断与大文件"],
            ["history", History, "清理日志与白名单"],
          ] as const).map(([k, Icon, label]) => (
            <button key={k} className={tab === k ? "on" : ""} onClick={() => setTab(k)}>
              <Icon size={17} /><span>{label}</span>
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
            <button className="btn btn-p" onClick={onScan} disabled={scanning || cleaning}>
              <RefreshCw size={15} className={scanning ? "spin" : ""} />
              <span>{scanning ? "多核扫描中..." : "极速扫描办公垃圾"}</span>
            </button>
          )}
        </section>

        {schedStatus?.pathDrifted && (
          <div className="banner bn-warn">
            <div className="row"><Wrench size={17} /><span><b>检测到单文件路径变动：</b>定时任务绑定的旧路径已失效，请一键同步最新位置。</span></div>
            <button className="btn btn-o btn-s" onClick={async () => {
              const st = await api.repairSchedulePath();
              setSchedStatus(st); setDraftSched(st.config);
            }}>一键修复路径</button>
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
                    <span>仍清理上述运行中软件未被锁定的历史旧缓存</span>
                  </label>
                </div>
              </div>
            )}

            {lastReport && (
              <div className="banner bn-ok">
                <div className="row">
                  <CheckCircle2 size={19} />
                  <span>
                    <b>清理完成（耗时 {lastReport.durationMs} ms）！共释放 {fmtBytes(lastReport.freedBytes)}</b>
                    （处理 {lastReport.deletedCount} 项
                    {lastReport.skippedRunningRules.length > 0 && `；自动避让：${lastReport.skippedRunningRules.join("、")}`}）
                  </span>
                </div>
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
                                <span>{isExp ? "收起" : "预览"}</span>
                                {isExp ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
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
                                  {rule.targetKind !== "recycle_bin" && (
                                    <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(f.path)}>定位</button>
                                  )}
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
                <button className="btn btn-ok" disabled={!summary || !selected.size || !selectedBytes || cleaning || scanning} onClick={onClean}>
                  <Trash2 size={15} /><span>{cleaning ? "极速清理中..." : "立即安全清理"}</span>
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
                <div className="sub">对接系统任务计划程序，<b>0 常驻内存 + NT 内核空闲级磁盘 I/O</b>；运行 CAD/WPS/Office 时自动避让，关机错过时间开机自动补执行。</div>
              </div>
              <span className={`badge ${schedStatus?.taskExistsInOs ? "b-safe" : "b-gray"}`}>
                {schedStatus?.taskExistsInOs ? "计划任务已激活" : "未开启"}
              </span>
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
                <label className="row sub" style={{ cursor: "pointer" }}>
                  <input type="checkbox" className="chk" checked={draftSched.useRecycleBin} onChange={(e) => setDraftSched({ ...draftSched, useRecycleBin: e.target.checked })} />
                  <span>非纯缓存临时文件移入回收站</span>
                </label>
                <label className="row sub" style={{ cursor: "pointer" }}>
                  <input type="checkbox" className="chk" checked={draftSched.runOnlyWhenIdle} onChange={(e) => setDraftSched({ ...draftSched, runOnlyWhenIdle: e.target.checked })} />
                  <span>仅当电脑空闲时触发</span>
                </label>
              </div>
            </div>
            <div>
              <b>自动清理规则范围（仅开放「安全推荐」级别，严防后台误删历史备份）：</b>
              <div className="grid-rules">
                {catalog.filter((r) => r.risk === "safe").map((r) => {
                  const on = draftSched.selectedRuleIds.includes(r.id);
                  return (
                    <label key={r.id} className="item-box row" style={{ background: "#fff", cursor: "pointer" }}>
                      <input type="checkbox" className="chk" checked={on} onChange={() => setDraftSched({
                        ...draftSched,
                        selectedRuleIds: on ? draftSched.selectedRuleIds.filter((x) => x !== r.id) : [...draftSched.selectedRuleIds, r.id],
                      })} />
                      <span className="sub" style={{ color: "var(--tx)" }}>{r.name}</span>
                    </label>
                  );
                })}
              </div>
            </div>
            <div className="row-sb" style={{ marginTop: 6 }}>
              <span className="xs">绑定程序：<span className="mono">{schedStatus?.currentExePath || "-"}</span></span>
              <button className="btn btn-p" onClick={onSaveSchedule} disabled={savingSched}>
                <CalendarClock size={15} /><span>{savingSched ? "正在同步..." : "保存并同步计划任务"}</span>
              </button>
            </div>
          </section>
        )}

        {tab === "advisor" && (
          <>
            <section className="card col">
              <div className="row-sb">
                <div>
                  <b style={{ fontSize: 15.5 }}>办公软件「治本」无损迁移向导</b>
                  <div className="sub">WPS 云同步、微信群聊图纸 PDF 常占几十 GB 且不可盲删，按提示在原软件设置中改至 D 盘最安全。</div>
                </div>
                <button className="btn btn-o btn-s" onClick={() => api.getStorageAdvisors().then(setAdvisors)}>刷新统计</button>
              </div>
              {advisors.map((a) => (
                <div className="item-box row-sb" key={a.path}>
                  <div style={{ flex: 1 }}>
                    <div className="row"><b>{a.appName}</b><span className="badge b-gray">{a.exists ? fmtBytes(a.sizeBytes) : "未安装/不存在"}</span></div>
                    <div className="mono">{a.path}</div>
                    <div className="tip">💡 {a.advice}</div>
                  </div>
                  {a.exists && <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(a.path)}><FolderOpen size={13} /><span>打开目录</span></button>}
                </div>
              ))}
            </section>

            <section className="card col">
              <div className="row-sb">
                <div>
                  <b style={{ fontSize: 15.5 }}>C 盘个人目录大文件 Top 40 极速定位（只读不删）</b>
                  <div className="sub">自动剪枝海量小缓存目录与云盘脱机占位符，精准定位真实占盘大文件。</div>
                </div>
                <div className="row">
                  <select className="inp" value={minMb} onChange={(e) => setMinMb(Number(e.target.value))}>
                    {[50, 100, 300, 500].map((m) => <option key={m} value={m}>大于 {m} MB</option>)}
                  </select>
                  <button className="btn btn-p" disabled={scanningLarge} onClick={async () => {
                    setScanningLarge(true);
                    try { setLargeFiles(await api.scanLargeFiles(minMb, 40)); }
                    catch (e) { setErr(String(e)); }
                    finally { setScanningLarge(false); }
                  }}>
                    <Search size={14} /><span>{scanningLarge ? "扫描中..." : "扫描大文件"}</span>
                  </button>
                </div>
              </div>
              {largeFiles.map((f) => (
                <div className="item-box row-sb" style={{ background: "#fff" }} key={f.path}>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div className="row"><b>{f.name}</b><span className="badge b-gray">{f.tag}</span><span className="xs">{fmtDate(f.modifiedTs)}</span></div>
                    <div className="mono">{f.path}</div>
                    <div className="sub">{f.advice}</div>
                  </div>
                  <div className="row" style={{ flexShrink: 0 }}>
                    <b>{fmtBytes(f.sizeBytes)}</b>
                    <button className="btn btn-o btn-s" onClick={() => api.openInExplorer(f.path)}><FolderOpen size={13} /><span>定位</span></button>
                  </div>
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
                <input className="inp" style={{ flex: 1 }} placeholder="输入永不扫描的完整目录路径，例如 C:\Users\Admin\AppData\Local\Temp\CAD_Work" value={exInput} onChange={(e) => setExInput(e.target.value)} />
                <button className="btn btn-p" onClick={() => {
                  const v = exInput.trim();
                  if (v && cfg && !cfg.excludedPaths.includes(v)) void updateExclusions([...cfg.excludedPaths, v]);
                  setExInput("");
                }}>添加保护</button>
              </div>
              {cfg?.excludedPaths.map((p) => (
                <div className="item-box row-sb" key={p}>
                  <span className="mono">{p}</span>
                  <button className="btn btn-o btn-s" onClick={() => void updateExclusions(cfg.excludedPaths.filter((x) => x !== p))}>移除</button>
                </div>
              ))}
            </section>

            <section className="card col">
              <b style={{ fontSize: 15.5 }}>历史清理审计日志</b>
              {history.length === 0 ? <div className="xs">暂无清理记录。</div> : history.map((h, i) => (
                <div className="item-box col" style={{ background: "#fff" }} key={`${h.finishedAt}-${i}`}>
                  <div className="row-sb">
                    <div className="row">
                      <b>{h.finishedAt}</b>
                      <span className={`badge ${h.triggerMode === "scheduled" ? "b-safe" : "b-gray"}`}>
                        {h.triggerMode === "scheduled" ? "定期自动清理" : "手动清理"}
                      </span>
                      <span className="xs">耗时 {h.durationMs ?? 0} ms</span>
                    </div>
                    <b style={{ color: "var(--ok)" }}>释放 {fmtBytes(h.freedBytes)}（{h.deletedCount} 项）</b>
                  </div>
                  {h.details.length > 0 && (
                    <div className="xs">明细：{h.details.map((d) => `${d.ruleName} (${fmtBytes(d.freedBytes)})`).join("；")}</div>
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
