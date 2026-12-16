#!/usr/bin/env python3
"""
OfficeClean (办公清道夫 · 粤建二院专用) 云端上游流氓特征与数字证书信源自动采集清洗脚本
每 3 天由 GitHub Actions 自动运行：
1. 拉取上游高星开源项目 the1812/Malware-Patch 最新 master 证书库与分类映射；
2. 逐张使用 OpenSSL 解析 X.509 Subject / Issuer / SHA-1 指纹并标准化为二进制 DER；
3. 强制通过「粤建二院办公安全白名单清洗阀」，100% 剔除任何涉及 WPS Office（珠海金山办公）、
   360浏览器共享证书、腾讯（微信/企微/腾讯会议）、百度网盘、阿里钉钉、CAD、微软等正常办公证书；
4. 输出带 FIPS 180-4 SHA-256 完整性校验指纹的 rules/officeclean-rogue-feed.json。
"""

import base64
import datetime
import hashlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import urllib.request

UPSTREAM_TARBALL_URL = "https://codeload.github.com/the1812/Malware-Patch/tar.gz/refs/heads/master"
UPSTREAM_COMMIT_API = "https://api.github.com/repos/the1812/Malware-Patch/commits/master"

# 允许纳入「直接封禁厂商证书 (Disallowed)」的纯流氓/推广/指定必拦分类
# 注：360 分类下仅提取鲁大师(奇鲁科技)与壁纸马甲(天津珊瑚)，自动剔除与 360浏览器共用的北京奇虎主证书；
#     Kingsoft 分类下仅提取金山毒霸/猎豹安全(北京金山安全)，自动剔除珠海金山办公(WPS Office)证书！
TARGET_UPSTREAM_GROUPS = {
    "2345",
    "6789",
    "HeiNote",          # 7654 / 小黑记事本捆绑系
    "KuaiZip",          # 快压全家桶
    "Riyue",            # P2P / @高速下载器捆绑联盟（日月同行、星辰、风起、听风雨、图灵时代、沙巴克等）
    "Aogewei",          # 奥格威捆绑下载器
    "Baishengtong",     # 百胜通捆绑推广
    "Shaji",            # 永楚网络捆绑系
    "WindSoul",         # 云傲捆绑系
    "Yunbiao",          # 云表推广系
    "DongfangToutiao",  # 东方头条迷你弹窗
    "DriverLife",       # 驱动人生推广端
    "ZhongCheng",       # 重庆重橙（国内特供版 Flash 广告弹窗中心）
    "Rising",           # 瑞星推广安全包
    "Kingsoft",         # 经白名单过滤后仅保留 Beijing Kingsoft Security (金山毒霸/猎豹)
    "360",              # 经白名单过滤后仅保留 成都奇鲁科技(鲁大师) 与 天津珊瑚(壁纸推广)
    "Xundu",            # 迅读推广捆绑系
}

# 粤建二院办公软件绝对保护白名单（命中 X.509 Subject 或文件名关键词即 100% 剔除，严禁进入证书黑名单！）
STRICT_PROTECTED_SUBJECT_KEYWORDS = [
    # 1. WPS Office（珠海金山办公 —— 必须与北京金山安全/毒霸严格区分！）
    "zhuhai kingsoft office",
    "kingsoft office software",
    "金山办公",
    # 2. 360 浏览器共用证书（北京奇虎 / Qihoo 360 —— 院内审图/政务/网银需保留 360浏览器，卫士与360压缩走 SRP+IFEO 精准拦截！）
    "beijing qihu technology",
    "qihoo 360 software",
    # 3. 微信 / 企业微信 / QQ / 腾讯会议（腾讯主证书）
    "tencent technology",
    "腾讯",
    # 4. 百度网盘（设计院图纸收发常用）
    "baidu",
    "duyou",
    "百度",
    # 5. 钉钉 / 阿里系 / 飞书 / 字节系
    "alibaba",
    "阿里巴巴",
    "bytedance",
    "feishu",
    "dingtalk",
    # 6. 系统核心与设计院 CAD / 专业工具 / 输入法
    "microsoft",
    "windows",
    "autodesk",
    "adobe",
    "zwsoft",
    "中望",
    "gstarsoft",
    "浩辰",
    "sogou",
    "搜狗",
    "netease",
    "网易",
    "thunder networking",
    "深圳市迅雷",
    "igor pavlov",
    "win.rar",
    "bandisoft",
    "google",
    "mozilla",
    "apple",
    "nvidia",
    "intel",
]

STRICT_PROTECTED_FILENAME_KEYWORDS = [
    "kingsoft wps",
    "360 browser",
    "tencent",
    "weixin",
    "wechat",
    "baidu netdisk",
]

CA_OR_TSA_KEYWORDS = [
    "root ca",
    "certification authority",
    "digicert",
    "sectigo",
    "globalsign",
    "verisign",
    "symantec",
    "thawte",
    "entrust",
    "comodo",
    "godaddy",
    "certum",
    "cfca",
    "trustasia",
    "wosign",
    "timestamp",
    "time-stamp",
    "time stamping",
    "code signing ca",
]


def load_tarball_bytes(local_override: str | None) -> tuple[bytes, str]:
    if local_override and os.path.isfile(local_override):
        return pathlib.Path(local_override).read_bytes(), "master"

    commit_sha = "master"
    try:
        req = urllib.request.Request(
            UPSTREAM_COMMIT_API,
            headers={"User-Agent": "OfficeClean-FeedSync/1.0", "Accept": "application/vnd.github+json"},
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            info = json.loads(resp.read().decode("utf-8"))
            commit_sha = str(info.get("sha", "master"))[:7]
    except Exception:
        pass

    req = urllib.request.Request(
        UPSTREAM_TARBALL_URL,
        headers={"User-Agent": "OfficeClean-FeedSync/1.0"},
    )
    with urllib.request.urlopen(req, timeout=45) as resp:
        return resp.read(), commit_sha


def parse_x509_to_der_and_meta(raw: bytes) -> dict | None:
    fmt = "PEM" if raw.lstrip().startswith(b"-----BEGIN") else "DER"
    p_der = subprocess.run(
        ["openssl", "x509", "-inform", fmt, "-outform", "DER"],
        input=raw,
        capture_output=True,
    )
    if p_der.returncode != 0 or not p_der.stdout:
        return None
    der = p_der.stdout

    p_meta = subprocess.run(
        ["openssl", "x509", "-inform", "DER", "-nameopt", "utf8,sname", "-noout", "-subject", "-issuer", "-fingerprint", "-sha1"],
        input=der,
        capture_output=True,
    )
    if p_meta.returncode != 0:
        return None

    subject, issuer, sha1 = "", "", ""
    for line in p_meta.stdout.decode("utf-8", "replace").splitlines():
        line_s = line.strip()
        low = line_s.lower()
        if low.startswith("subject="):
            subject = line_s[len("subject="):].strip()
        elif low.startswith("issuer="):
            issuer = line_s[len("issuer="):].strip()
        elif "fingerprint=" in low:
            sha1 = line_s.split("=", 1)[1].replace(":", "").strip().upper()

    if len(sha1) != 40 or not subject:
        return None
    return {
        "der": der,
        "sha1": sha1,
        "subject": subject,
        "issuer": issuer,
    }


def is_safe_to_block_cert(filename: str, group: str, subject: str, issuer: str) -> bool:
    fn_low = filename.lower()
    sub_low = subject.lower()
    iss_low = issuer.lower()

    # 1. 严禁拉黑自签名根证书、中间 CA 或时间戳服务器证书
    if sub_low == iss_low:
        return False
    if any(k in sub_low for k in CA_OR_TSA_KEYWORDS):
        return False

    # 2. 严禁触碰任何受保护办公软件、360浏览器共享证书、WPS Office、微信、百度网盘等
    if any(k in fn_low for k in STRICT_PROTECTED_FILENAME_KEYWORDS):
        return False
    if any(k in sub_low for k in STRICT_PROTECTED_SUBJECT_KEYWORDS):
        return False

    # 3. 分类准入：命中目标流氓/推广分类，或文件名明确标记为 (at) 高速下载器联盟
    if group in TARGET_UPSTREAM_GROUPS or "(at)" in fn_low:
        return True
    return False


def compute_certs_sha256(certs: list[dict], srp_patterns: list[str], ifeo_exes: list[str], ad_domains: list[str]) -> str:
    lines = [f"{c['thumbprint']}:{c['derBase64']}" for c in sorted(certs, key=lambda x: x["thumbprint"])]
    lines.extend(f"srp:{p}" for p in sorted(srp_patterns))
    lines.extend(f"ifeo:{e}" for e in sorted(ifeo_exes))
    lines.extend(f"dom:{d}" for d in sorted(ad_domains))
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


# 严禁进入 Hosts 屏蔽的办公核心域名关键词（确保 WPS 登录/云文档、微信/企微、百度网盘、微软更新与认证、CAD 授权、政务网 100% 正常！）
PROTECTED_DOMAIN_KEYWORDS = [
    "account.", "login.", "passport.", "auth.", "cloud.", "drive.", "kdocs.cn",
    "weixin.qq.com", "wx.qq.com", "work.weixin", "meeting.tencent", "pan.baidu",
    "pcs.baidu", "autodesk.", "windowsupdate.", "microsoftonline.", "live.com",
    "office.com", "office365.", "github.com", "githubusercontent.com", ".gov.cn",
]


def sanitize_ad_domains(raw_domains: list[str]) -> list[str]:
    out = set()
    for d in raw_domains:
        clean = d.strip().lower().strip(".")
        if not clean or "." not in clean or any(ch in clean for ch in " /:\\\t\r\n#"):
            continue
        if clean in ("localhost", "broadcasthost", "local"):
            continue
        if any(pk in clean for pk in PROTECTED_DOMAIN_KEYWORDS):
            continue
        out.add(clean)
    return sorted(out)


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    out_path = repo_root / "rules" / "officeclean-rogue-feed.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    local_tar = sys.argv[1] if len(sys.argv) > 1 else None
    tar_bytes, upstream_rev = load_tarball_bytes(local_tar)

    tf = tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz")
    cert_map: dict[str, list[str]] = {}
    cert_files: dict[str, bytes] = {}

    for m in tf.getmembers():
        if not m.isfile():
            continue
        if m.name.endswith("/Assets/certificate-map.json"):
            cert_map = json.loads(tf.extractfile(m).read().decode("utf-8"))
        elif "/Certificates/" in m.name and m.name.lower().endswith((".cer", ".crt")):
            fname = m.name.split("/")[-1]
            cert_files[fname] = tf.extractfile(m).read()

    file_to_group: dict[str, str] = {}
    for grp, flist in cert_map.items():
        for fn in flist:
            file_to_group[fn] = grp

    seen_sha1: set[str] = set()
    blocked_certs: list[dict] = []
    filtered_protected_count = 0

    for fname in sorted(cert_files.keys()):
        grp = file_to_group.get(fname, "Uncategorized")
        parsed = parse_x509_to_der_and_meta(cert_files[fname])
        if not parsed:
            continue
        if not is_safe_to_block_cert(fname, grp, parsed["subject"], parsed["issuer"]):
            filtered_protected_count += 1
            continue
        sha1 = parsed["sha1"]
        if sha1 in seen_sha1:
            continue
        seen_sha1.add(sha1)
        blocked_certs.append({
            "thumbprint": sha1,
            "group": grp,
            "sourceFile": fname,
            "subject": parsed["subject"],
            "derBase64": base64.b64encode(parsed["der"]).decode("ascii"),
        })

    blocked_certs.sort(key=lambda x: (x["group"], x["thumbprint"]))

    if len(blocked_certs) < 20:
        raise RuntimeError(f"上游证书解析数量异常偏少 ({len(blocked_certs)})，中止覆盖以保护既有健康规则库")

    # 二次断言：确保没有任何受保护关键词漏入最终产物
    for c in blocked_certs:
        sl = c["subject"].lower()
        assert "zhuhai kingsoft office" not in sl, f"FATAL: WPS cert leaked: {c}"
        assert "tencent" not in sl, f"FATAL: Tencent cert leaked: {c}"
        assert "beijing qihu" not in sl and "qihoo 360" not in sl, f"FATAL: 360 Browser shared cert leaked: {c}"
        assert "baidu" not in sl, f"FATAL: Baidu cert leaked: {c}"

    # 若上游证书与附加规则集合未发生实质变化，保持幂等或更新版本号
    today_str = datetime.date.today().strftime("%Y.%m.%d")
    feed_version = f"{today_str}-{upstream_rev}" if upstream_rev != "master" else today_str

    extra_srp_patterns = [
        "*360safesetup*.exe", "*360safe_setup*.exe", "*inst360safe*.exe", "*360softmgr*.exe",
        "*360zip*.exe", "*ludashi*.exe", "*computerz*.exe", "*duba_setup*.exe", "*inst_duba*.exe",
        "*kxesetup*.exe", "*qqpcmgr*.exe", "*pcmgr_setup*.exe", "*2345explorer*.exe",
        "*2345pack*.exe", "*2345pic*.exe", "*haozip*.exe", "*kuaizip*.exe", "*budingzip*.exe",
        "*shandianzip*.exe", "*mahuazip*.exe", "*jisuzip*.exe", "*birdwallpaper*.exe",
        "*qingyanwallpaper*.exe", "*gaosudownload*.exe", "*fastdownloader*.exe", "*p2pdownloader*.exe",
        "*tanwangame*.exe", "*mininews*.exe",
    ]

    extra_ifeo_exes = [
        "7654Browser.exe", "XiaoheiNotepad.exe", "DongfangToutiao.exe", "FlashHelperService.exe",
        "FFNews.exe", "XunduPdfPop.exe", "ShajiHelper.exe",
    ]

    extra_danger_keywords = [
        {"keyword": "ludashi", "reason": "检出『鲁大师 (ComputerZ)』推广包特征（院内默认屏蔽名单）"},
        {"keyword": "成都奇鲁", "reason": "检出『鲁大师（成都奇鲁科技）』数字签名特征（院内默认屏蔽名单）"},
        {"keyword": "360safesetup", "reason": "检出『360安全卫士』安装引导器特征（院内默认屏蔽名单）"},
        {"keyword": "360zip", "reason": "检出『360压缩』安装包特征（院内默认屏蔽名单，请改用 7-Zip / WinRAR）"},
        {"keyword": "kingsoft security", "reason": "检出『金山毒霸（北京金山安全）』安装包特征（院内默认屏蔽名单）"},
        {"keyword": "kxesetup", "reason": "检出『金山毒霸』静默安装引导器特征（院内默认屏蔽名单）"},
        {"keyword": "qqpcmgr", "reason": "检出『腾讯电脑管家』推广安装包特征（院内默认屏蔽名单）"},
        {"keyword": "riyue tongxing", "reason": "检出『日月同行 @ 高速下载器联盟』捆绑母体签名"},
        {"keyword": "xingchen network", "reason": "检出『星辰网络 @ 高速下载器联盟』捆绑母体签名"},
        {"keyword": "fengqi technology", "reason": "检出『风起科技 @ 高速下载器联盟』捆绑母体签名"},
        {"keyword": "zhongcheng network", "reason": "检出『重橙特供版 Flash 广告中心』推广组件特征"},
    ]

    raw_ad_domains = [
        # 1. WPS 纯广告投放与迷你资讯物料下发域名（严格避开 account.wps.cn / drive.wps.cn / kdocs.cn 云文档与登录！）
        "ad.wps.cn", "ads.wps.cn", "banner.wps.cn", "push.wps.cn", "uad.wps.cn",
        "mininews.wps.cn", "gou.wps.cn", "adm.wps.cn", "ic.wps.cn", "info.wps.cn",
        # 2. 搜狗输入法弹窗广告与商业推广域名（不影响词库同步与云输入！）
        "inte.sogou.com", "inte.sogoucdn.com", "lu.sogoucdn.com", "cpc.sogou.com",
        "wangmeng.sogou.com", "uranus.sogou.com", "Oscar.sogou.com", "pb.sogou.com",
        # 3. 2345 / 快压 / 鲁大师 / 毒霸 / 特供版 Flash / 迷你弹窗广告下发域名
        "popup.2345.com", "wan.2345.com", "mini.2345.com", "update.2345.cn",
        "ad.ludashi.com", "lds.ludashi.com", "pop.ludashi.com",
        "pop.duba.net", "inf.duba.net", "ad.docer.com",
        "mini.flash.cn", "ad.flash.cn", "Helper.flash.cn",
        "tanwan.com", "pop.tanwan.com",
        # 4. Windows 桌面/开始菜单纯广告追踪与遥测信标（StevenBlack / Win11Debloat 安全子集，不影响系统更新与商店！）
        "ads.msn.com", "adnexus.net", "rad.msn.com", "acdn.adnxs.com",
        "oca.telemetry.microsoft.com", "telemetry.urs.microsoft.com",
        "vortex-win.data.microsoft.com", "watson.telemetry.microsoft.com",
    ]
    ad_domains = sanitize_ad_domains(raw_ad_domains)

    core_payload = {
        "schemaVersion": 1,
        "feedVersion": feed_version,
        "syncIntervalDays": 3,
        "upstreamSources": [
            "the1812/Malware-Patch (Certificates & Map)",
            "StevenBlack/hosts & Win11Debloat (Office-Safe Ad/Telemetry Domains)",
            "OfficeClean 粤建二院办公白名单安全清洗阀",
        ],
        "stats": {
            "blockedCertCount": len(blocked_certs),
            "filteredProtectedCertCount": filtered_protected_count,
            "srpPatternCount": len(extra_srp_patterns),
            "adDomainCount": len(ad_domains),
        },
        "certs": blocked_certs,
        "extraSrpPatterns": extra_srp_patterns,
        "extraIfeoExes": extra_ifeo_exes,
        "extraDangerKeywords": extra_danger_keywords,
        "adDomains": ad_domains,
    }

    new_digest = compute_certs_sha256(blocked_certs, extra_srp_patterns, extra_ifeo_exes, ad_domains)

    # 如果现有文件证书与规则内容指纹完全一致，则不重复产生无意义 git 变更
    if out_path.is_file():
        try:
            old_obj = json.loads(out_path.read_text("utf-8"))
            if old_obj.get("payloadSha256") == new_digest:
                print(f"[NO-CHANGE] 规则库内容已是最新 ({old_obj.get('feedVersion')}, 共 {len(blocked_certs)} 张流氓证书)，无需重写。")
                return 0
        except Exception:
            pass

    core_payload["updatedAt"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    final_obj = dict(core_payload)
    final_obj["payloadSha256"] = new_digest

    out_path.write_text(json.dumps(final_obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(
        f"[OK] 成功生成粤建二院安全清洗规则信源包: {out_path}\n"
        f"     版本={feed_version} | 收录流氓证书={len(blocked_certs)} 张 | 安全拦截保护剔除={filtered_protected_count} 张 | SHA256={new_digest}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
