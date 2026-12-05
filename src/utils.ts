import type { RiskLevel, RuleCategory } from "./types";

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const k = 1024;
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(k)), units.length - 1);
  const val = bytes / Math.pow(k, i);
  return `${val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[i]}`;
}

export function formatTimestamp(unixSeconds: number): string {
  if (!unixSeconds) return "-";
  const d = new Date(unixSeconds * 1000);
  const yyyy = d.getFullYear();
  const mm = String(d.getMonth() + 1).padStart(2, "0");
  const dd = String(d.getDate()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd}`;
}

export const CATEGORY_META: Record<
  RuleCategory,
  { title: string; subtitle: string; order: number }
> = {
  cad: {
    title: "CAD 制图软件专项",
    subtitle: "AutoCAD / 中望CAD / 浩辰CAD 临时交换、组件缓存与过期快照",
    order: 1,
  },
  wps: {
    title: "WPS Office 办公专项",
    subtitle: "WPS 运行缓存、内置网页与超期本地备份瘦身",
    order: 2,
  },
  office: {
    title: "Microsoft Office 专项",
    subtitle: "Word / Excel / PPT 加载项缓存、遥测日志与旧恢复残留",
    order: 3,
  },
  comm_browser: {
    title: "办公沟通与主流浏览器",
    subtitle: "Edge / Chrome 网页缓存及微信/企微/钉钉/飞书小程序缓存（不动密码与聊天记录）",
    order: 4,
  },
  system: {
    title: "Windows 系统与显卡缓存",
    subtitle: "临时目录、程序崩溃转储、CAD 显卡着色器缓存与回收站",
    order: 5,
  },
};

export const RISK_META: Record<
  RiskLevel,
  { label: string; className: string; hint: string }
> = {
  safe: {
    label: "安全推荐",
    className: "badge-safe",
    hint: "纯缓存与垃圾，支持无人值守定期自动清理",
  },
  caution: {
    label: "谨慎核实",
    className: "badge-caution",
    hint: "过期备份或回收站，建议人工确认后按需勾选",
  },
  deep: {
    label: "需管理员",
    className: "badge-deep",
    hint: "系统级缓存，需右键以管理员身份运行方可完全清理",
  },
};

export const WEEKDAY_OPTIONS = [
  { value: 1, label: "每周一" },
  { value: 2, label: "每周二" },
  { value: 3, label: "每周三" },
  { value: 4, label: "每周四" },
  { value: 5, label: "每周五（推荐）" },
  { value: 6, label: "每周六" },
  { value: 7, label: "每周日" },
];
