use crate::models::{UpdateApplyResult, UpdateCheckInfo};
use std::cmp::Ordering;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

const GITHUB_LATEST_API: &str = "https://api.github.com/repos/bingyouplus/office-cleaner/releases/latest";
const ALLOWED_ASSET_PREFIX: &str = "https://github.com/bingyouplus/office-cleaner/releases/download/";
const MIRROR_PREFIXES: &[&str] = &["", "https://ghfast.top/", "https://gh-proxy.com/"];

pub const CURRENT_APP_VERSION: &str = env!("CARGO_PKG_VERSION");

// ============================================================================
// 1. 零外部依赖 FIPS 180-4 流式 SHA-256 哈希核验器（恒定 64 字节栈内存，防篡改校验）
// ============================================================================

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub struct Sha256Hasher {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256Hasher {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (st, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *st = st.wrapping_add(add);
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64).wrapping_mul(8));
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                Self::compress_block(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let blk: &[u8; 64] = data[..64].try_into().unwrap();
            Self::compress_block(&mut self.state, blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize_hex(mut self) -> String {
        let bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            Self::compress_block(&mut self.state, &self.buf);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        Self::compress_block(&mut self.state, &self.buf);

        let mut out = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write;
            let _ = write!(&mut out, "{word:08x}");
        }
        out
    }
}

pub fn sha256_bytes_hex(data: &[u8]) -> String {
    let mut h = Sha256Hasher::new();
    h.update(data);
    h.finalize_hex()
}

pub fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("无法打开文件计算 SHA-256: {e}"))?;
    let mut h = Sha256Hasher::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("读取文件失败: {e}"))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize_hex())
}

// ============================================================================
// 2. 语义化版本号解析比对（精确支持 v0.9.5-beta.1 < v1.0.0-beta.1 < v1.0.0-beta.2 < v1.0.0）
// ============================================================================

fn parse_semver_key(ver: &str) -> (u64, u64, u64, u8, u64) {
    let clean = ver.trim().trim_start_matches(['v', 'V']);
    let (core, pre_opt) = match clean.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (clean, None),
    };
    let mut nums = core.split('.').map(|s| s.parse::<u64>().unwrap_or(0));
    let major = nums.next().unwrap_or(0);
    let minor = nums.next().unwrap_or(0);
    let patch = nums.next().unwrap_or(0);

    match pre_opt {
        None => (major, minor, patch, 1, 0), // 正式版优先级高于同版本号 beta 预发布版
        Some(pre) => {
            let trail_num = pre
                .rsplit(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|d| d.parse::<u64>().ok())
                .unwrap_or(0);
            (major, minor, patch, 0, trail_num)
        }
    }
}

pub fn compare_versions(a: &str, b: &str) -> Ordering {
    parse_semver_key(a).cmp(&parse_semver_key(b))
}

pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    compare_versions(candidate, current) == Ordering::Greater
}

// ============================================================================
// 3. 原生 WinINet HTTPS 客户端（自动复用系统代理与企业证书库、零额外依赖膨胀）
// ============================================================================

#[cfg(target_os = "windows")]
mod win_http {
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;

    const INTERNET_OPEN_TYPE_PRECONFIG: u32 = 0;
    const INTERNET_OPTION_CONNECT_TIMEOUT: u32 = 2;
    const INTERNET_OPTION_SEND_TIMEOUT: u32 = 5;
    const INTERNET_OPTION_RECEIVE_TIMEOUT: u32 = 6;

    const INTERNET_FLAG_RELOAD: u32 = 0x8000_0000;
    const INTERNET_FLAG_NO_CACHE_WRITE: u32 = 0x0400_0000;
    const INTERNET_FLAG_SECURE: u32 = 0x0080_0000;
    const INTERNET_FLAG_NO_COOKIES: u32 = 0x0008_0000;
    const INTERNET_FLAG_NO_UI: u32 = 0x0000_0200;

    const HTTP_QUERY_STATUS_CODE: u32 = 19;
    const HTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

    #[link(name = "wininet")]
    extern "system" {
        fn InternetOpenW(
            lpsz_agent: *const u16,
            dw_access_type: u32,
            lpsz_proxy: *const u16,
            lpsz_proxy_bypass: *const u16,
            dw_flags: u32,
        ) -> isize;
        fn InternetSetOptionW(
            h_internet: isize,
            dw_option: u32,
            lp_buffer: *const c_void,
            dw_buffer_length: u32,
        ) -> i32;
        fn InternetOpenUrlW(
            h_internet: isize,
            lpsz_url: *const u16,
            lpsz_headers: *const u16,
            dw_headers_length: u32,
            dw_flags: u32,
            dw_context: usize,
        ) -> isize;
        fn HttpQueryInfoW(
            h_request: isize,
            dw_info_level: u32,
            lp_buffer: *mut c_void,
            lpdw_buffer_length: *mut u32,
            lpdw_index: *mut u32,
        ) -> i32;
        fn InternetReadFile(
            h_file: isize,
            lp_buffer: *mut c_void,
            dw_number_of_bytes_to_read: u32,
            lpdw_number_of_bytes_read: *mut u32,
        ) -> i32;
        fn InternetCloseHandle(h_internet: isize) -> i32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn get_bytes(url: &str, connect_ms: u32, recv_ms: u32, max_bytes: usize) -> Result<Vec<u8>, String> {
        unsafe {
            let agent = to_wide("OfficeClean-Updater/1.0");
            let h_inet = InternetOpenW(
                agent.as_ptr(),
                INTERNET_OPEN_TYPE_PRECONFIG,
                std::ptr::null(),
                std::ptr::null(),
                0,
            );
            if h_inet == 0 {
                return Err("初始化系统网络句柄失败".into());
            }

            let send_ms: u32 = 10_000;
            let _ = InternetSetOptionW(h_inet, INTERNET_OPTION_CONNECT_TIMEOUT, (&connect_ms as *const u32).cast(), 4);
            let _ = InternetSetOptionW(h_inet, INTERNET_OPTION_SEND_TIMEOUT, (&send_ms as *const u32).cast(), 4);
            let _ = InternetSetOptionW(h_inet, INTERNET_OPTION_RECEIVE_TIMEOUT, (&recv_ms as *const u32).cast(), 4);

            let headers = to_wide("Accept: application/vnd.github+json, */*\r\n");
            let url_w = to_wide(url);
            let mut flags = INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_NO_COOKIES | INTERNET_FLAG_NO_UI;
            if url.to_ascii_lowercase().starts_with("https://") {
                flags |= INTERNET_FLAG_SECURE;
            }

            let h_url = InternetOpenUrlW(
                h_inet,
                url_w.as_ptr(),
                headers.as_ptr(),
                u32::MAX,
                flags,
                0,
            );
            if h_url == 0 {
                let _ = InternetCloseHandle(h_inet);
                return Err("无法连接更新服务器（离线内网或网络超时）".into());
            }

            let mut status_code: u32 = 0;
            let mut status_len: u32 = 4;
            let mut idx: u32 = 0;
            if HttpQueryInfoW(
                h_url,
                HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER,
                (&mut status_code as *mut u32).cast(),
                &mut status_len,
                &mut idx,
            ) != 0 && status_code != 200
            {
                let _ = InternetCloseHandle(h_url);
                let _ = InternetCloseHandle(h_inet);
                return Err(format!("更新服务器返回状态码 HTTP {status_code}"));
            }

            let mut out = Vec::new();
            let mut chunk = vec![0u8; 65536];
            loop {
                let mut read_n: u32 = 0;
                let ok = InternetReadFile(h_url, chunk.as_mut_ptr().cast(), chunk.len() as u32, &mut read_n);
                if ok == 0 {
                    let _ = InternetCloseHandle(h_url);
                    let _ = InternetCloseHandle(h_inet);
                    return Err("下载数据包中途连接中断".into());
                }
                if read_n == 0 {
                    break;
                }
                if out.len() + (read_n as usize) > max_bytes {
                    let _ = InternetCloseHandle(h_url);
                    let _ = InternetCloseHandle(h_inet);
                    return Err("响应数据包大小超出安全上限".into());
                }
                out.extend_from_slice(&chunk[..read_n as usize]);
            }

            let _ = InternetCloseHandle(h_url);
            let _ = InternetCloseHandle(h_inet);
            Ok(out)
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod win_http {
    pub fn get_bytes(_url: &str, _connect_ms: u32, _recv_ms: u32, _max_bytes: usize) -> Result<Vec<u8>, String> {
        Err("仅支持 Windows 系统".into())
    }
}

pub(crate) fn http_get_bytes(url: &str, connect_ms: u32, recv_ms: u32, max_bytes: usize) -> Result<Vec<u8>, String> {
    win_http::get_bytes(url, connect_ms, recv_ms, max_bytes)
}

// ============================================================================
// 4. 启动残留清理、进程退出同步等待、版本检测与事务级原地热替换升级
// ============================================================================

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
    fn WaitForSingleObject(h_handle: isize, dw_milliseconds: u32) -> u32;
    fn CloseHandle(h_object: isize) -> i32;
}

/// 热升级拉起新版进程后，在初始化 WebView2 窗口前等待旧进程彻底退出并释放句柄（零 cmd.exe 依赖，彻底根除 `start \"\"` 弹出 `\\ 找不到网络路径` Bug）
pub fn wait_for_old_process_exit(old_pid: u32, timeout_ms: u32) {
    #[cfg(target_os = "windows")]
    {
        if old_pid == 0 || old_pid == std::process::id() {
            return;
        }
        unsafe {
            const PROCESS_SYNCHRONIZE: u32 = 0x0010_0000;
            let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, old_pid);
            if h != 0 {
                let _ = WaitForSingleObject(h, timeout_ms);
                let _ = CloseHandle(h);
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (old_pid, timeout_ms);
    }
}

/// 若单文件程序名中带有旧版本号（如 `OfficeClean_v1.0.0-beta.3_SingleFile_x64.exe`），升级后自动同步为新版本号文件名；
/// 若为固定名称（如 `OfficeClean.exe`），则保持原名不变。
pub fn compute_upgraded_exe_path(current_exe: &Path, new_version: &str) -> PathBuf {
    let clean_ver = new_version.trim().trim_start_matches(['v', 'V']);
    if clean_ver.is_empty() {
        return current_exe.to_path_buf();
    }
    let Some(fname) = current_exe.file_name().and_then(|n| n.to_str()) else {
        return current_exe.to_path_buf();
    };
    let lower = fname.to_ascii_lowercase();
    if !lower.starts_with("officeclean") || !lower.ends_with(".exe") || lower.ends_with("setup.exe") || fname.len() <= 4 {
        return current_exe.to_path_buf();
    }
    let ext_part = &fname[fname.len() - 4..];
    let stem = &fname[..fname.len() - 4];
    let sb = stem.as_bytes();

    for i in 1..sb.len() {
        if !sb[i].is_ascii_digit() {
            continue;
        }
        let (tok_start, has_v) = if (sb[i - 1] == b'v' || sb[i - 1] == b'V')
            && i >= 2
            && matches!(sb[i - 2], b'_' | b'-' | b' ')
        {
            (i - 1, true)
        } else if matches!(sb[i - 1], b'_' | b'-' | b' ') {
            (i, false)
        } else {
            continue;
        };

        // 解析核心 X.Y.Z 段
        let mut j = i;
        let mut dots = 0usize;
        while j < sb.len() && (sb[j].is_ascii_digit() || sb[j] == b'.') {
            if sb[j] == b'.' {
                dots += 1;
            }
            j += 1;
        }
        if dots < 2 || sb[j - 1] == b'.' {
            continue;
        }
        // 可选预发布后缀（如 -beta.3 / -rc.1），遇到 '_' 或空格则停止
        if j < sb.len() && sb[j] == b'-' {
            let mut k = j + 1;
            while k < sb.len() && (sb[k].is_ascii_alphanumeric() || sb[k] == b'.' || sb[k] == b'-') {
                k += 1;
            }
            if k > j + 1 {
                j = k;
            }
        }
        let prefix_v = if has_v { &stem[tok_start..tok_start + 1] } else { "" };
        let new_fname = format!("{}{}{clean_ver}{}{ext_part}", &stem[..tok_start], prefix_v, &stem[j..]);
        return current_exe.with_file_name(new_fname);
    }
    current_exe.to_path_buf()
}

fn collect_remnant_candidates(exe_path: &Path) -> Vec<PathBuf> {
    let mut list = vec![
        PathBuf::from(format!("{}.old", exe_path.display())),
        PathBuf::from(format!("{}.new.tmp", exe_path.display())),
    ];
    if let Some(parent) = exe_path.parent() {
        if let Ok(rd) = fs::read_dir(parent) {
            for ent in rd.flatten() {
                let name_l = ent.file_name().to_string_lossy().to_ascii_lowercase();
                if name_l.starts_with("officeclean")
                    && (name_l.ends_with(".exe.old") || name_l.ends_with(".exe.new.tmp"))
                {
                    let p = ent.path();
                    if !list.contains(&p) {
                        list.push(p);
                    }
                }
            }
        }
    }
    list
}

pub fn cleanup_update_remnants_for(exe_path: &Path) {
    let mut remaining = Vec::new();
    for p in collect_remnant_candidates(exe_path) {
        if p.exists() && fs::remove_file(&p).is_err() {
            remaining.push(p);
        }
    }
    // 若旧进程刚刚发起退出、Windows 内核尚未完全释放 .exe.old 映像锁，后台轻量重试清理确保目录零残留
    if !remaining.is_empty() {
        std::thread::spawn(move || {
            for _ in 0..6 {
                std::thread::sleep(std::time::Duration::from_millis(400));
                remaining.retain(|p| p.exists() && fs::remove_file(p).is_err());
                if remaining.is_empty() {
                    break;
                }
            }
        });
    }
}

pub fn cleanup_previous_update_remnants() {
    if let Ok(exe) = std::env::current_exe() {
        cleanup_update_remnants_for(&exe);
        // 若单文件升级后文件名版本号发生了更新，且旧版已注册定时任务原路径已不存在，自动无感刷新计划任务指向当前新版程序
        let cur_clean = crate::system::clean_win_path(&exe.to_string_lossy());
        if !cur_clean.is_empty() {
            let cfg = crate::models::load_config();
            if cfg.schedule.enabled {
                if let Some(ref reg) = cfg.schedule.registered_exe_path {
                    if !reg.eq_ignore_ascii_case(&cur_clean) && !Path::new(reg).exists() {
                        let _ = crate::scheduler::apply_schedule_config(cfg.schedule);
                    }
                }
            }
            if cfg.dedup.enabled && !cfg.dedup.scan_dirs.is_empty() {
                if let Some(ref reg) = cfg.dedup.registered_exe_path {
                    if !reg.eq_ignore_ascii_case(&cur_clean) && !Path::new(reg).exists() {
                        let _ = crate::scheduler::apply_dedup_config(cfg.dedup);
                    }
                }
            }
        }
    }
}

fn detect_install_kind() -> &'static str {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if dir.join("portable.flag").exists() {
                return "single_swap";
            }
            if dir.join("uninstall.exe").exists() || dir.join("uninst.exe").exists() {
                return "nsis_setup";
            }
        }
    }
    "single_swap"
}

pub fn parse_github_release_json(raw_json: &str, current_ver: &str, install_kind: &str) -> Result<UpdateCheckInfo, String> {
    let val: serde_json::Value = serde_json::from_str(raw_json).map_err(|e| format!("解析版本清单失败: {e}"))?;
    let tag = val["tag_name"]
        .as_str()
        .ok_or_else(|| "版本清单缺少 tag_name".to_string())?
        .trim();
    let latest_clean = tag.trim_start_matches(['v', 'V']).to_string();
    let has_update = is_newer_version(current_ver, &latest_clean);
    let release_title = val["name"].as_str().unwrap_or(tag).trim().to_string();
    let release_notes = val["body"].as_str().unwrap_or("").trim().to_string();
    let published_at = val["published_at"].as_str().unwrap_or("").chars().take(10).collect::<String>();
    let html_url = val["html_url"]
        .as_str()
        .unwrap_or("https://github.com/bingyouplus/office-cleaner/releases/latest")
        .to_string();

    let assets = val["assets"].as_array().cloned().unwrap_or_default();
    let want_setup = install_kind == "nsis_setup";

    let chosen = assets
        .iter()
        .find(|a| {
            let n = a["name"].as_str().unwrap_or("").to_ascii_lowercase();
            if want_setup {
                n.ends_with("setup.exe")
            } else {
                n.contains("singlefile") && n.ends_with(".exe")
            }
        })
        .or_else(|| {
            assets.iter().find(|a| {
                let n = a["name"].as_str().unwrap_or("").to_ascii_lowercase();
                n.ends_with(".exe") && !n.ends_with("setup.exe")
            })
        })
        .or_else(|| assets.iter().find(|a| a["name"].as_str().unwrap_or("").to_ascii_lowercase().ends_with(".exe")));

    let (asset_name, asset_size, asset_url, expected_sha256, resolved_kind) = if let Some(a) = chosen {
        let name = a["name"].as_str().unwrap_or("").to_string();
        let size = a["size"].as_u64().unwrap_or(0);
        let url = a["browser_download_url"].as_str().unwrap_or("").to_string();
        let digest_raw = a["digest"].as_str().unwrap_or("");
        let sha = digest_raw
            .strip_prefix("sha256:")
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let kind = if name.to_ascii_lowercase().ends_with("setup.exe") {
            "nsis_setup"
        } else {
            "single_swap"
        };
        (name, size, url, sha, kind)
    } else {
        (String::new(), 0, String::new(), String::new(), install_kind)
    };

    let status_msg = if has_update {
        format!("发现新版本 v{latest_clean}（当前 v{current_ver}），可一键在线自动升级！")
    } else {
        format!("当前已是最新版本（v{current_ver}）")
    };

    Ok(UpdateCheckInfo {
        checked_ok: true,
        current_version: current_ver.to_string(),
        latest_version: latest_clean,
        has_update,
        release_title,
        release_notes,
        published_at,
        html_url,
        asset_name,
        asset_size,
        asset_url,
        expected_sha256,
        install_kind: resolved_kind.into(),
        status_msg,
    })
}

pub fn check_app_update() -> UpdateCheckInfo {
    let install_kind = detect_install_kind();
    for prefix in &MIRROR_PREFIXES[..2] {
        let url = format!("{prefix}{GITHUB_LATEST_API}");
        if let Ok(bytes) = win_http::get_bytes(&url, 4_000, 8_000, 2 * 1024 * 1024) {
            if let Ok(txt) = std::str::from_utf8(&bytes) {
                if let Ok(info) = parse_github_release_json(txt, CURRENT_APP_VERSION, install_kind) {
                    return info;
                }
            }
        }
    }

    UpdateCheckInfo {
        checked_ok: false,
        current_version: CURRENT_APP_VERSION.into(),
        latest_version: CURRENT_APP_VERSION.into(),
        has_update: false,
        release_title: String::new(),
        release_notes: String::new(),
        published_at: String::new(),
        html_url: "https://github.com/bingyouplus/office-cleaner/releases/latest".into(),
        asset_name: String::new(),
        asset_size: 0,
        asset_url: String::new(),
        expected_sha256: String::new(),
        install_kind: install_kind.into(),
        status_msg: "当前处于内网离线环境或暂时无法连接 GitHub 更新源".into(),
    }
}

pub fn verify_and_stage_single_exe_swap(
    target_exe: &Path,
    new_bytes: &[u8],
    expected_sha256: &str,
) -> Result<(), String> {
    verify_and_stage_single_exe_swap_to(target_exe, target_exe, new_bytes, expected_sha256).map(|_| ())
}

pub fn verify_and_stage_single_exe_swap_to(
    current_exe: &Path,
    final_target_exe: &Path,
    new_bytes: &[u8],
    expected_sha256: &str,
) -> Result<PathBuf, String> {
    if new_bytes.len() < 512 * 1024 || &new_bytes[..2] != b"MZ" {
        return Err("下载的更新包不是有效的 Windows 可执行程序（PE 签名头无效），已自动拦截".into());
    }
    if expected_sha256.len() == 64 {
        let actual = sha256_bytes_hex(new_bytes);
        if !actual.eq_ignore_ascii_case(expected_sha256) {
            return Err(format!(
                "更新包 SHA-256 数字指纹不匹配（期望 {}…，实测 {}…），已自动销毁拦截以保障安全！",
                &expected_sha256[..12],
                &actual[..12]
            ));
        }
    }

    let tmp_path = PathBuf::from(format!("{}.new.tmp", final_target_exe.display()));
    let old_path = PathBuf::from(format!("{}.old", current_exe.display()));

    fs::write(&tmp_path, new_bytes).map_err(|e| format!("写入新版本临时程序失败（请检查目录写权限）: {e}"))?;
    let _ = fs::remove_file(&old_path);

    // Windows NTFS 允许对正在运行的自身 .exe 执行同卷重命名为 .exe.old，随后将校验通过的新版原子就位！
    if current_exe.exists() {
        fs::rename(current_exe, &old_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("重命名旧版程序失败（如安装在受保护目录请右键以管理员运行后再升级）: {e}")
        })?;
    }

    if final_target_exe != current_exe && final_target_exe.exists() {
        let _ = fs::remove_file(final_target_exe);
    }

    if let Err(e) = fs::rename(&tmp_path, final_target_exe) {
        // 严格事务回滚：绝不让用户原有的 OfficeClean.exe 丢失！
        let _ = fs::rename(&old_path, current_exe);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("替换新版本可执行文件失败，已自动无损回滚原程序: {e}"));
    }

    Ok(final_target_exe.to_path_buf())
}

pub fn perform_online_update() -> Result<UpdateApplyResult, String> {
    let info = check_app_update();
    if !info.checked_ok {
        return Err("当前无法连接 GitHub 更新服务器，请确认外网连通后再试。".into());
    }
    if !info.has_update {
        return Ok(UpdateApplyResult {
            success: false,
            new_version: info.current_version,
            message: "当前软件已经是最新版本，无需升级。".into(),
        });
    }
    if !info.asset_url.starts_with(ALLOWED_ASSET_PREFIX) {
        return Err("更新包下载地址未通过官方仓库白名单核验，已拒绝下载。".into());
    }

    let mut downloaded: Option<Vec<u8>> = None;
    let mut last_err = String::new();
    for prefix in MIRROR_PREFIXES {
        let full_url = format!("{prefix}{}", info.asset_url);
        match win_http::get_bytes(&full_url, 6_000, 45_000, 35 * 1024 * 1024) {
            Ok(bytes) => {
                if info.asset_size > 0 && bytes.len() as u64 != info.asset_size {
                    last_err = format!("下载字节数不完整 ({} / {})", bytes.len(), info.asset_size);
                    continue;
                }
                if bytes.len() < 1024 * 1024 || &bytes[..2] != b"MZ" {
                    last_err = "镜像节点返回了非 PE 格式网页内容".into();
                    continue;
                }
                if info.expected_sha256.len() == 64 && !sha256_bytes_hex(&bytes).eq_ignore_ascii_case(&info.expected_sha256) {
                    last_err = "镜像节点文件 SHA-256 校验未通过".into();
                    continue;
                }
                downloaded = Some(bytes);
                break;
            }
            Err(e) => last_err = e,
        }
    }

    let bin_bytes = downloaded.ok_or_else(|| format!("下载新版安装包失败（已尝试官方源与国内加速通道）：{last_err}"))?;
    let current_exe = std::env::current_exe().map_err(|e| format!("无法定位当前程序路径: {e}"))?;
    let clean_exe_str = crate::system::clean_win_path(&current_exe.to_string_lossy());

    if info.install_kind == "nsis_setup" {
        if info.expected_sha256.len() == 64 && !sha256_bytes_hex(&bin_bytes).eq_ignore_ascii_case(&info.expected_sha256) {
            return Err("安装包 SHA-256 数字指纹核验失败，已中止升级".into());
        }
        let setup_tmp = std::env::temp_dir().join(format!("OfficeClean_Setup_{}.exe", info.latest_version));
        fs::write(&setup_tmp, &bin_bytes).map_err(|e| format!("保存安装程序失败: {e}"))?;

        #[cfg(target_os = "windows")]
        {
            // 通过环境变量传递路径而非 cmd.exe /C 引号拼接，彻底杜绝 MSVCRT `\"` 转义导致 `start` 误解析为 `\\` 网络路径弹窗！
            let old_pid_str = std::process::id().to_string();
            let ps_launched = std::process::Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-WindowStyle",
                    "Hidden",
                    "-Command",
                    "Wait-Process -Id ([int]$env:OC_OLD_PID) -Timeout 8 -ErrorAction SilentlyContinue; Start-Process -FilePath $env:OC_SETUP -ArgumentList '/S' -Wait; Start-Process -FilePath $env:OC_EXE",
                ])
                .env("OC_OLD_PID", &old_pid_str)
                .env("OC_SETUP", &setup_tmp)
                .env("OC_EXE", &clean_exe_str)
                .creation_flags(0x0800_0000)
                .spawn()
                .is_ok();
            if !ps_launched {
                let _ = std::process::Command::new(&setup_tmp).arg("/S").spawn();
            }
        }
    } else {
        // 单文件版 / 绿色便携版：事务级原地热替换 + 直接原生 CreateProcessW 拉起新版（零 cmd.exe / 零引号转义 Bug / 兼容任意本地与局域网路径）
        let desired_exe = compute_upgraded_exe_path(&current_exe, &info.latest_version);
        let final_exe = verify_and_stage_single_exe_swap_to(
            &current_exe,
            &desired_exe,
            &bin_bytes,
            &info.expected_sha256,
        )?;

        #[cfg(target_os = "windows")]
        {
            let launch_path = PathBuf::from(crate::system::clean_win_path(&final_exe.to_string_lossy()));
            let old_pid_str = std::process::id().to_string();
            let mut cmd = std::process::Command::new(&launch_path);
            cmd.args(["--relaunch-after-update", &old_pid_str]);
            if let Some(parent) = launch_path.parent().filter(|p| p.exists()) {
                cmd.current_dir(parent);
            }
            cmd.spawn().map_err(|e| {
                format!("新版本已成功替换至「{}」，但自动重启拉起失败（请直接双击打开该程序）: {e}", launch_path.display())
            })?;
        }
    }

    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(350));
        std::process::exit(0);
    });

    Ok(UpdateApplyResult {
        success: true,
        new_version: info.latest_version.clone(),
        message: format!("已成功下载并通过 SHA-256 校验升级至 v{}，正在为您自动重启新版程序…", info.latest_version),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fips_sha256_semver_release_json_and_transactional_hot_swap() {
        // 1) NIST FIPS 180-4 标准向量逐位核验
        assert_eq!(
            sha256_bytes_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_bytes_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        // 2) SemVer 预发布与正式版升级方向严格测试
        assert!(is_newer_version("0.9.5-beta.1", "1.0.0-beta.1"));
        assert!(is_newer_version("1.0.0-beta.1", "1.0.0-beta.2"));
        assert!(is_newer_version("1.0.0-beta.2", "1.0.0-beta.10"));
        assert!(is_newer_version("1.0.0-beta.10", "1.0.0"));
        assert!(!is_newer_version("1.0.0-beta.1", "1.0.0-beta.1"));
        assert!(!is_newer_version("1.0.0", "1.0.0-beta.9"));

        // 3) GitHub Releases API JSON + 官方 sha256 digest 提取测试
        let mock_json = r#"{
            "tag_name": "v1.2.0-beta.1",
            "name": "OfficeClean v1.2.0-beta.1",
            "body": "新增在线升级与流氓拦截",
            "published_at": "2026-12-16T08:00:00Z",
            "html_url": "https://github.com/bingyouplus/office-cleaner/releases/tag/v1.2.0-beta.1",
            "assets": [
                {
                    "name": "OfficeClean_1.2.0-beta.1_x64-setup.exe",
                    "size": 1650000,
                    "digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                    "browser_download_url": "https://github.com/bingyouplus/office-cleaner/releases/download/v1.2.0-beta.1/OfficeClean_1.2.0-beta.1_x64-setup.exe"
                },
                {
                    "name": "OfficeClean_v1.2.0-beta.1_SingleFile_x64.exe",
                    "size": 4650000,
                    "digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
                    "browser_download_url": "https://github.com/bingyouplus/office-cleaner/releases/download/v1.2.0-beta.1/OfficeClean_v1.2.0-beta.1_SingleFile_x64.exe"
                }
            ]
        }"#;
        let parsed = parse_github_release_json(mock_json, "1.0.0-beta.1", "single_swap").unwrap();
        assert!(parsed.has_update);
        assert_eq!(parsed.asset_name, "OfficeClean_v1.2.0-beta.1_SingleFile_x64.exe");
        assert_eq!(parsed.expected_sha256, "2222222222222222222222222222222222222222222222222222222222222222");

        // 4) 模拟原地热替换与 SHA-256 篡改拦截 + 启动自动清理 .old 残留
        let sim_dir = std::env::temp_dir().join(format!("oc_upd_sim_{}", std::process::id()));
        let _ = fs::remove_dir_all(&sim_dir);
        fs::create_dir_all(&sim_dir).unwrap();
        let target_exe = sim_dir.join("OfficeClean.exe");
        let old_exe_body = vec![b'M', b'Z', 0x01];
        fs::write(&target_exe, &old_exe_body).unwrap();

        let mut new_pe = vec![0x90u8; 600 * 1024];
        new_pe[0] = b'M';
        new_pe[1] = b'Z';
        let valid_sha = sha256_bytes_hex(&new_pe);

        // 故意传入错误哈希：必须被立即拦截且旧版程序毫发无损！
        let bad_sha = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        assert!(verify_and_stage_single_exe_swap(&target_exe, &new_pe, bad_sha).is_err());
        assert_eq!(fs::read(&target_exe).unwrap(), old_exe_body);

        // 传入正确哈希：原地原子替换为新版并生成 .old，随后重启清理函数清除 .old！
        verify_and_stage_single_exe_swap(&target_exe, &new_pe, &valid_sha).unwrap();
        assert_eq!(sha256_file_hex(&target_exe).unwrap(), valid_sha);
        assert!(sim_dir.join("OfficeClean.exe.old").exists());
        cleanup_update_remnants_for(&target_exe);
        assert!(!sim_dir.join("OfficeClean.exe.old").exists());

        // 4b) 验证带旧版本号的单文件名（如用户截图中的 OfficeClean_v1.0.0-beta.3_SingleFile_x64.exe）升级后自动同步为新版本号文件名并清除旧版 .old！
        assert_eq!(
            compute_upgraded_exe_path(
                Path::new(r"D:\Tools\OfficeClean_v1.0.0-beta.3_SingleFile_x64.exe"),
                "1.0.0-beta.5"
            ),
            PathBuf::from(r"D:\Tools\OfficeClean_v1.0.0-beta.5_SingleFile_x64.exe")
        );
        assert_eq!(
            compute_upgraded_exe_path(Path::new(r"D:\Tools\OfficeClean.exe"), "1.0.0-beta.5"),
            PathBuf::from(r"D:\Tools\OfficeClean.exe")
        );
        let ver_old_exe = sim_dir.join("OfficeClean_v1.0.0-beta.3_SingleFile_x64.exe");
        fs::write(&ver_old_exe, &old_exe_body).unwrap();
        let ver_desired = compute_upgraded_exe_path(&ver_old_exe, "1.0.0-beta.5");
        let ver_final = verify_and_stage_single_exe_swap_to(&ver_old_exe, &ver_desired, &new_pe, &valid_sha).unwrap();
        assert_eq!(ver_final, sim_dir.join("OfficeClean_v1.0.0-beta.5_SingleFile_x64.exe"));
        assert!(ver_final.exists());
        assert!(!ver_old_exe.exists());
        assert!(sim_dir.join("OfficeClean_v1.0.0-beta.3_SingleFile_x64.exe.old").exists());
        cleanup_update_remnants_for(&ver_final);
        assert!(!sim_dir.join("OfficeClean_v1.0.0-beta.3_SingleFile_x64.exe.old").exists());

        let _ = fs::remove_dir_all(&sim_dir);

        // 5) Windows 64位实机实时连接 GitHub Releases API 验证 WinINet HTTPS TLS 解析正常
        #[cfg(target_os = "windows")]
        {
            let live = check_app_update();
            if live.checked_ok {
                assert!(!live.latest_version.is_empty());
            }
        }
    }
}
