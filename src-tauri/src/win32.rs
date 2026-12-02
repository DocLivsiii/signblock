#![allow(
    dead_code,
    non_snake_case,
    non_camel_case_types,
    clippy::upper_case_acronyms
)]

use crate::models::FileInspection;
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

type BOOL = i32;
type DWORD = u32;
type HANDLE = *mut c_void;
type HCERTSTORE = *mut c_void;

const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;
const TH32CS_SNAPPROCESS: DWORD = 0x00000002;
const PROCESS_TERMINATE: DWORD = 0x0001;
const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;

const CERT_QUERY_OBJECT_FILE: DWORD = 0x00000001;
const CERT_QUERY_CONTENT_PKCS7_SIGNED_EMBED: DWORD = 10;
const CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED: DWORD =
    1 << CERT_QUERY_CONTENT_PKCS7_SIGNED_EMBED;
const CERT_QUERY_FORMAT_BINARY: DWORD = 1;
const CERT_QUERY_FORMAT_FLAG_BINARY: DWORD = 1 << CERT_QUERY_FORMAT_BINARY;

const CERT_NAME_RDN_TYPE: DWORD = 2;
const CERT_NAME_SIMPLE_DISPLAY_TYPE: DWORD = 4;
const CERT_NAME_ISSUER_FLAG: DWORD = 0x1;
const CERT_X500_NAME_STR: DWORD = 3;
const CERT_NAME_STR_REVERSE_FLAG: DWORD = 0x02000000;
const CERT_HASH_PROP_ID: DWORD = 3;
const CERT_STORE_ADD_REPLACE_EXISTING: DWORD = 3;
const X509_ASN_ENCODING: DWORD = 0x00000001;
const PKCS_7_ASN_ENCODING: DWORD = 0x00010000;

const SPI_GETWORKAREA: DWORD = 0x0030;
const OFN_PATHMUSTEXIST: DWORD = 0x00000800;
const OFN_FILEMUSTEXIST: DWORD = 0x00001000;
const OFN_NOCHANGEDIR: DWORD = 0x00000008;

#[repr(C)]
struct PROCESSENTRY32W {
    dwSize: DWORD,
    cntUsage: DWORD,
    th32ProcessID: DWORD,
    th32DefaultHeapID: usize,
    th32ModuleID: DWORD,
    cntThreads: DWORD,
    th32ParentProcessID: DWORD,
    pcPriClassBase: i32,
    dwFlags: DWORD,
    szExeFile: [u16; 260],
}

#[repr(C)]
struct CERT_CONTEXT {
    dwCertEncodingType: DWORD,
    pbCertEncoded: *mut u8,
    cbCertEncoded: DWORD,
    pCertInfo: *mut c_void,
    hCertStore: HCERTSTORE,
}

#[repr(C)]
struct UNICODE_STRING {
    Length: u16,
    MaximumLength: u16,
    Buffer: *mut u16,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct RECT {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
struct LANGANDCODEPAGE {
    wLanguage: u16,
    wCodePage: u16,
}

#[repr(C)]
struct OPENFILENAMEW {
    lStructSize: DWORD,
    hwndOwner: isize,
    hInstance: isize,
    lpstrFilter: *const u16,
    lpstrCustomFilter: *mut u16,
    nMaxCustFilter: DWORD,
    nFilterIndex: DWORD,
    lpstrFile: *mut u16,
    nMaxFile: DWORD,
    lpstrFileTitle: *mut u16,
    nMaxFileTitle: DWORD,
    lpstrInitialDir: *const u16,
    lpstrTitle: *const u16,
    Flags: DWORD,
    nFileOffset: u16,
    nFileExtension: u16,
    lpstrDefExt: *const u16,
    lCustData: isize,
    lpfnHook: isize,
    lpTemplateName: *const u16,
    pvReserved: *mut c_void,
    dwReserved: DWORD,
    FlagsEx: DWORD,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateToolhelp32Snapshot(dwFlags: DWORD, th32ProcessID: DWORD) -> HANDLE;
    fn Process32FirstW(hSnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
    fn Process32NextW(hSnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
    fn OpenProcess(dwDesiredAccess: DWORD, bInheritHandle: BOOL, dwProcessId: DWORD) -> HANDLE;
    fn QueryFullProcessImageNameW(
        hProcess: HANDLE,
        dwFlags: DWORD,
        lpExeName: *mut u16,
        lpdwSize: *mut DWORD,
    ) -> BOOL;
    fn TerminateProcess(hProcess: HANDLE, uExitCode: u32) -> BOOL;
    fn CloseHandle(hObject: HANDLE) -> BOOL;
    fn GetCurrentProcessId() -> DWORD;
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(
        ProcessHandle: HANDLE,
        ProcessInformationClass: u32,
        ProcessInformation: *mut c_void,
        ProcessInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> i32;
}

#[link(name = "crypt32")]
extern "system" {
    fn CryptQueryObject(
        dwObjectType: DWORD,
        pvObject: *const c_void,
        dwExpectedContentTypeFlags: DWORD,
        dwExpectedFormatTypeFlags: DWORD,
        dwFlags: DWORD,
        pdwMsgAndCertEncodingType: *mut DWORD,
        pdwContentType: *mut DWORD,
        pdwFormatType: *mut DWORD,
        phCertStore: *mut HCERTSTORE,
        phMsg: *mut *mut c_void,
        ppvContext: *mut *const c_void,
    ) -> BOOL;
    fn CertEnumCertificatesInStore(
        hCertStore: HCERTSTORE,
        pPrevCertContext: *const CERT_CONTEXT,
    ) -> *const CERT_CONTEXT;
    fn CertGetNameStringW(
        pCertContext: *const CERT_CONTEXT,
        dwType: DWORD,
        dwFlags: DWORD,
        pvTypePara: *mut c_void,
        pszNameString: *mut u16,
        cchNameString: DWORD,
    ) -> DWORD;
    fn CertGetCertificateContextProperty(
        pCertContext: *const CERT_CONTEXT,
        dwPropId: DWORD,
        pvData: *mut c_void,
        pcbData: *mut DWORD,
    ) -> BOOL;
    fn CertFreeCertificateContext(pCertContext: *const CERT_CONTEXT) -> BOOL;
    fn CertCloseStore(hCertStore: HCERTSTORE, dwFlags: DWORD) -> BOOL;
    fn CertOpenSystemStoreW(hProv: usize, szSubsystemProtocol: *const u16) -> HCERTSTORE;
    fn CertAddEncodedCertificateToStore(
        hCertStore: HCERTSTORE,
        dwCertEncodingType: DWORD,
        pbCertEncoded: *const u8,
        cbCertEncoded: DWORD,
        dwAddDisposition: DWORD,
        ppCertContext: *mut *const CERT_CONTEXT,
    ) -> BOOL;
    fn CryptMsgClose(hCryptMsg: *mut c_void) -> BOOL;
}

#[link(name = "version")]
extern "system" {
    fn GetFileVersionInfoSizeW(lptstrFilename: *const u16, lpdwHandle: *mut DWORD) -> DWORD;
    fn GetFileVersionInfoW(
        lptstrFilename: *const u16,
        dwHandle: DWORD,
        dwLen: DWORD,
        lpData: *mut c_void,
    ) -> BOOL;
    fn VerQueryValueW(
        pBlock: *const c_void,
        lpSubBlock: *const u16,
        lplpBuffer: *mut *mut c_void,
        puLen: *mut u32,
    ) -> BOOL;
}

#[link(name = "shell32")]
extern "system" {
    fn IsUserAnAdmin() -> BOOL;
}

#[link(name = "user32")]
extern "system" {
    fn SystemParametersInfoW(
        uiAction: DWORD,
        uiParam: DWORD,
        pvParam: *mut c_void,
        fWinIni: DWORD,
    ) -> BOOL;
}

#[link(name = "comdlg32")]
extern "system" {
    fn GetOpenFileNameW(lpofn: *mut OPENFILENAMEW) -> BOOL;
}

const HKEY_CURRENT_USER: isize = -2147483647i32 as isize; // 0x80000001
const KEY_SET_VALUE: DWORD = 0x0002;
const REG_SZ: DWORD = 1;

#[link(name = "advapi32")]
extern "system" {
    fn RegCreateKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        Reserved: DWORD,
        lpClass: *const u16,
        dwOptions: DWORD,
        samDesired: DWORD,
        lpSecurityAttributes: *const c_void,
        phkResult: *mut isize,
        lpdwDisposition: *mut DWORD,
    ) -> i32;
    fn RegSetValueExW(
        hKey: isize,
        lpValueName: *const u16,
        Reserved: DWORD,
        dwType: DWORD,
        lpData: *const u8,
        cbData: DWORD,
    ) -> i32;
    fn RegDeleteValueW(hKey: isize, lpValueName: *const u16) -> i32;
    fn RegCloseKey(hKey: isize) -> i32;
}

pub fn sync_autostart(enabled: bool) -> bool {
    let Ok(exe_path) = std::env::current_exe() else {
        return false;
    };
    let exe_str = exe_path.to_string_lossy();
    // Skip registering dev cargo target binaries if running from debug target
    let cmd_value = format!("\"{}\" --minimized", exe_str);

    let subkey = to_wide("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
    let val_name = to_wide("SignBlock");

    unsafe {
        let mut hkey: isize = 0;
        let mut disp: DWORD = 0;
        let status = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            ptr::null(),
            0,
            KEY_SET_VALUE,
            ptr::null(),
            &mut hkey,
            &mut disp,
        );
        if status != 0 || hkey == 0 {
            return false;
        }

        let ok = if enabled {
            let wide_cmd = to_wide(&cmd_value);
            let byte_len = (wide_cmd.len() * 2) as DWORD;
            RegSetValueExW(
                hkey,
                val_name.as_ptr(),
                0,
                REG_SZ,
                wide_cmd.as_ptr() as *const u8,
                byte_len,
            ) == 0
        } else {
            let res = RegDeleteValueW(hkey, val_name.as_ptr());
            res == 0 || res == 2 // 2 = ERROR_FILE_NOT_FOUND (already removed)
        };

        RegCloseKey(hkey);
        ok
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn from_wide_nul(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_string()
}

pub fn is_admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

pub fn current_pid() -> u32 {
    unsafe { GetCurrentProcessId() }
}

pub fn get_work_area() -> Option<RECT> {
    let mut rect = RECT::default();
    let ok = unsafe {
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut rect as *mut RECT as *mut c_void, 0)
    };
    if ok != 0 && rect.right > rect.left && rect.bottom > rect.top {
        Some(rect)
    } else {
        None
    }
}

pub fn pick_executable_dialog() -> Option<String> {
    // Filter string must contain double-null terminated pairs
    let mut filter: Vec<u16> = Vec::new();
    for part in [
        "Executables & Installers (*.exe; *.msi; *.dll)",
        "*.exe;*.msi;*.dll",
        "All Files (*.*)",
        "*.*",
    ] {
        filter.extend(std::ffi::OsStr::new(part).encode_wide());
        filter.push(0);
    }
    filter.push(0);

    let title = to_wide("Select executable or installer to inspect");
    let mut file_buf = vec![0u16; 1024];

    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as DWORD,
        hwndOwner: 0,
        hInstance: 0,
        lpstrFilter: filter.as_ptr(),
        lpstrCustomFilter: ptr::null_mut(),
        nMaxCustFilter: 0,
        nFilterIndex: 1,
        lpstrFile: file_buf.as_mut_ptr(),
        nMaxFile: file_buf.len() as DWORD,
        lpstrFileTitle: ptr::null_mut(),
        nMaxFileTitle: 0,
        lpstrInitialDir: ptr::null(),
        lpstrTitle: title.as_ptr(),
        Flags: OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR,
        nFileOffset: 0,
        nFileExtension: 0,
        lpstrDefExt: ptr::null(),
        lCustData: 0,
        lpfnHook: 0,
        lpTemplateName: ptr::null(),
        pvReserved: ptr::null_mut(),
        dwReserved: 0,
        FlagsEx: 0,
    };

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok != 0 {
        let s = from_wide_nul(&file_buf);
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

pub fn enumerate_processes() -> Vec<(u32, String)> {
    let mut result = Vec::with_capacity(256);
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == INVALID_HANDLE_VALUE {
            return result;
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as DWORD;

        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let name = from_wide_nul(&entry.szExeFile);
                if entry.th32ProcessID > 4 && !name.is_empty() {
                    result.push((entry.th32ProcessID, name));
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    result
}

pub fn get_process_image_path(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as DWORD;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(h);
        if ok != 0 && size > 0 {
            Some(String::from_utf16_lossy(&buf[..size as usize]))
        } else {
            None
        }
    }
}

pub fn get_process_command_line(pid: u32) -> Option<String> {
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut ret_len: u32 = 0;
        let _ = NtQueryInformationProcess(
            h,
            PROCESS_COMMAND_LINE_INFORMATION,
            ptr::null_mut(),
            0,
            &mut ret_len,
        );
        if ret_len == 0 || ret_len > 65536 {
            CloseHandle(h);
            return None;
        }
        let mut buf = vec![0u8; ret_len as usize + 16];
        let status = NtQueryInformationProcess(
            h,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            &mut ret_len,
        );
        CloseHandle(h);
        if status >= 0 {
            let us = &*(buf.as_ptr() as *const UNICODE_STRING);
            if !us.Buffer.is_null() && us.Length > 0 {
                let slice = std::slice::from_raw_parts(us.Buffer, (us.Length / 2) as usize);
                return Some(String::from_utf16_lossy(slice));
            }
        }
        None
    }
}

pub fn extract_msi_from_cmdline(cmdline: &str) -> Option<String> {
    // Handles both quoted ("C:\path with spaces\MAX.msi") and unquoted C:\path\MAX.msi
    let lower = cmdline.to_lowercase();
    if !lower.contains(".msi") {
        return None;
    }

    let mut in_quotes = false;
    let mut current = String::new();
    for ch in cmdline.chars() {
        if ch == '"' {
            if in_quotes {
                let candidate = current.trim().to_string();
                if candidate.to_lowercase().ends_with(".msi") && Path::new(&candidate).exists() {
                    return Some(candidate);
                }
                current.clear();
            }
            in_quotes = !in_quotes;
        } else if ch.is_whitespace() && !in_quotes {
            let candidate = current.trim().to_string();
            if candidate.to_lowercase().ends_with(".msi") && Path::new(&candidate).exists() {
                return Some(candidate);
            }
            current.clear();
        } else {
            current.push(ch);
        }
    }
    let candidate = current.trim().to_string();
    if candidate.to_lowercase().ends_with(".msi") && Path::new(&candidate).exists() {
        return Some(candidate);
    }
    None
}

pub fn terminate_process(pid: u32) -> bool {
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h.is_null() {
            return false;
        }
        let ok = TerminateProcess(h, 1);
        CloseHandle(h);
        ok != 0
    }
}

fn query_cert_string(
    ctx: *const CERT_CONTEXT,
    name_type: DWORD,
    flags: DWORD,
    mut param: DWORD,
) -> Option<String> {
    unsafe {
        let pv = if name_type == CERT_NAME_RDN_TYPE {
            &mut param as *mut DWORD as *mut c_void
        } else {
            ptr::null_mut()
        };
        let len = CertGetNameStringW(ctx, name_type, flags, pv, ptr::null_mut(), 0);
        if len <= 1 {
            return None;
        }
        let mut buf = vec![0u16; len as usize];
        let actual = CertGetNameStringW(ctx, name_type, flags, pv, buf.as_mut_ptr(), len);
        if actual <= 1 {
            return None;
        }
        let s = from_wide_nul(&buf);
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }
}

fn query_cert_thumbprint(ctx: *const CERT_CONTEXT) -> Option<String> {
    unsafe {
        let mut len: DWORD = 0;
        if CertGetCertificateContextProperty(ctx, CERT_HASH_PROP_ID, ptr::null_mut(), &mut len) == 0
            || len == 0
        {
            return None;
        }
        let mut hash = vec![0u8; len as usize];
        if CertGetCertificateContextProperty(
            ctx,
            CERT_HASH_PROP_ID,
            hash.as_mut_ptr() as *mut c_void,
            &mut len,
        ) == 0
        {
            return None;
        }
        Some(
            hash.iter()
                .map(|b| format!("{:02X}", b))
                .collect::<String>(),
        )
    }
}

pub fn add_cert_to_windows_disallowed_store(der_bytes: &[u8]) -> bool {
    if der_bytes.is_empty() {
        return false;
    }
    unsafe {
        let store_name = to_wide("Disallowed");
        let store = CertOpenSystemStoreW(0, store_name.as_ptr());
        if store.is_null() {
            return false;
        }
        let ok = CertAddEncodedCertificateToStore(
            store,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            der_bytes.as_ptr(),
            der_bytes.len() as DWORD,
            CERT_STORE_ADD_REPLACE_EXISTING,
            ptr::null_mut(),
        );
        CertCloseStore(store, 0);
        ok != 0
    }
}

fn read_pe_version_fields(
    wide_path: &[u16],
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    unsafe {
        let mut handle: DWORD = 0;
        let size = GetFileVersionInfoSizeW(wide_path.as_ptr(), &mut handle);
        if size == 0 {
            return (None, None, None, None);
        }
        let mut data = vec![0u8; size as usize];
        if GetFileVersionInfoW(
            wide_path.as_ptr(),
            0,
            size,
            data.as_mut_ptr() as *mut c_void,
        ) == 0
        {
            return (None, None, None, None);
        }

        let mut prefixes: Vec<String> = Vec::new();
        let trans_query = to_wide("\\VarFileInfo\\Translation");
        let mut lp_trans: *mut c_void = ptr::null_mut();
        let mut cb_trans: u32 = 0;
        if VerQueryValueW(
            data.as_ptr() as *const c_void,
            trans_query.as_ptr(),
            &mut lp_trans,
            &mut cb_trans,
        ) != 0
            && !lp_trans.is_null()
            && cb_trans >= std::mem::size_of::<LANGANDCODEPAGE>() as u32
        {
            let count = (cb_trans as usize) / std::mem::size_of::<LANGANDCODEPAGE>();
            let slice = std::slice::from_raw_parts(lp_trans as *const LANGANDCODEPAGE, count);
            for item in slice {
                prefixes.push(format!("{:04x}{:04x}", item.wLanguage, item.wCodePage));
            }
        }
        for fallback in ["040904b0", "041904b0", "040904e4", "000004b0"] {
            if !prefixes.iter().any(|p| p.eq_ignore_ascii_case(fallback)) {
                prefixes.push(fallback.to_string());
            }
        }

        let lookup = |field: &str| -> Option<String> {
            for prefix in &prefixes {
                let sub = to_wide(&format!("\\StringFileInfo\\{}\\{}", prefix, field));
                let mut val_ptr: *mut c_void = ptr::null_mut();
                let mut val_len: u32 = 0;
                if VerQueryValueW(
                    data.as_ptr() as *const c_void,
                    sub.as_ptr(),
                    &mut val_ptr,
                    &mut val_len,
                ) != 0
                    && !val_ptr.is_null()
                    && val_len > 0
                {
                    let slice = std::slice::from_raw_parts(val_ptr as *const u16, val_len as usize);
                    let s = from_wide_nul(slice);
                    if !s.is_empty() {
                        return Some(s);
                    }
                }
            }
            None
        };

        (
            lookup("CompanyName"),
            lookup("ProductName"),
            lookup("OriginalFilename"),
            lookup("FileDescription"),
        )
    }
}

fn scan_msi_summary_text(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    // Read up to 1 MB of MSI compound document streams to catch Author / Subject / ProductName
    let mut buf = vec![0u8; 1024 * 1024];
    let n = f.read(&mut buf).ok()?;
    buf.truncate(n);

    let mut extracted = String::new();
    // Extract ASCII runs >= 4 chars
    let mut run = String::new();
    for &b in &buf {
        if (0x20..=0x7E).contains(&b) {
            run.push(b as char);
        } else {
            if run.len() >= 4 {
                extracted.push_str(&run);
                extracted.push(' ');
            }
            run.clear();
        }
    }
    // Also decode UTF-16LE chunks for Cyrillic publisher names (e.g. ООО «Коммуникационная платформа»)
    if buf.len() >= 4 {
        let u16_len = buf.len() / 2;
        let mut u16_run: Vec<u16> = Vec::new();
        for i in 0..u16_len {
            let code = u16::from_le_bytes([buf[i * 2], buf[i * 2 + 1]]);
            if (0x0020..=0x007E).contains(&code) || (0x0400..=0x04FF).contains(&code) {
                u16_run.push(code);
            } else {
                if u16_run.len() >= 4 {
                    extracted.push_str(&String::from_utf16_lossy(&u16_run));
                    extracted.push(' ');
                }
                u16_run.clear();
            }
        }
    }

    if extracted.is_empty() {
        None
    } else {
        Some(extracted)
    }
}

pub fn inspect_file(path_str: &str) -> Result<FileInspection, String> {
    let path = Path::new(path_str);
    if !path.exists() {
        return Err(format!("File not found: {}", path_str));
    }

    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| path_str.to_string());

    let wide_path = to_wide(path_str);

    let mut is_signed = false;
    let mut signer_name: Option<String> = None;
    let mut subject: Option<String> = None;
    let mut issuer: Option<String> = None;
    let mut thumbprint: Option<String> = None;
    let mut raw_cert_der: Option<Vec<u8>> = None;

    unsafe {
        let mut encoding: DWORD = 0;
        let mut content_type: DWORD = 0;
        let mut format_type: DWORD = 0;
        let mut store: HCERTSTORE = ptr::null_mut();
        let mut msg: *mut c_void = ptr::null_mut();

        let ok = CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide_path.as_ptr() as *const c_void,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            &mut encoding,
            &mut content_type,
            &mut format_type,
            &mut store,
            &mut msg,
            ptr::null_mut(),
        );

        if ok != 0 && !store.is_null() {
            // Enumerate certificates in embedded PKCS#7 store; find leaf code-signing cert
            // (a leaf cert's simple display name is not simultaneously the issuer of another cert in the bundle)
            let mut certs: Vec<(String, String, String, Option<String>, Vec<u8>)> = Vec::new();
            let mut ctx: *const CERT_CONTEXT = ptr::null();
            loop {
                ctx = CertEnumCertificatesInStore(store, ctx);
                if ctx.is_null() {
                    break;
                }
                let simple =
                    query_cert_string(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, 0).unwrap_or_default();
                let subj = query_cert_string(
                    ctx,
                    CERT_NAME_RDN_TYPE,
                    0,
                    CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG,
                )
                .unwrap_or_else(|| simple.clone());
                let iss =
                    query_cert_string(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, 0)
                        .unwrap_or_default();
                let thumb = query_cert_thumbprint(ctx);
                let der = if !(*ctx).pbCertEncoded.is_null() && (*ctx).cbCertEncoded > 0 {
                    std::slice::from_raw_parts((*ctx).pbCertEncoded, (*ctx).cbCertEncoded as usize)
                        .to_vec()
                } else {
                    Vec::new()
                };
                certs.push((simple, subj, iss, thumb, der));
            }

            if !certs.is_empty() {
                // Leaf signer is the cert whose display name is NOT listed as Issuer of another cert in the chain
                let all_issuers: Vec<String> = certs.iter().map(|c| c.2.to_lowercase()).collect();
                let chosen = certs
                    .iter()
                    .find(|c| !c.0.is_empty() && !all_issuers.contains(&c.0.to_lowercase()))
                    .unwrap_or(&certs[0]);

                is_signed = true;
                if !chosen.0.is_empty() {
                    signer_name = Some(chosen.0.clone());
                }
                if !chosen.1.is_empty() {
                    subject = Some(chosen.1.clone());
                }
                if !chosen.2.is_empty() {
                    issuer = Some(chosen.2.clone());
                }
                thumbprint = chosen.3.clone();
                if !chosen.4.is_empty() {
                    raw_cert_der = Some(chosen.4.clone());
                }
            }
        }

        if !msg.is_null() {
            CryptMsgClose(msg);
        }
        if !store.is_null() {
            CertCloseStore(store, 0);
        }
    }

    let (mut company_name, mut product_name, original_filename, mut file_description) =
        read_pe_version_fields(&wide_path);

    // If MSI package, inspect MSI embedded strings as well
    if file_name.to_lowercase().ends_with(".msi") {
        if let Some(msi_text) = scan_msi_summary_text(path) {
            if file_description.is_none() {
                // Keep a compact slice for matching
                let preview: String = msi_text.chars().take(4096).collect();
                file_description = Some(preview);
            }
            let lower = msi_text.to_lowercase();
            if company_name.is_none() {
                if lower.contains("communication platform")
                    || lower.contains("коммуникационная платформа")
                {
                    company_name = Some("Communication Platform LLC".to_string());
                } else if lower.contains("yandex") {
                    company_name = Some("YANDEX LLC".to_string());
                }
            }
            if product_name.is_none() && lower.contains("communicationplatform.max") {
                product_name = Some("MAX".to_string());
            }
        }
    }

    let suggested_pattern = signer_name
        .clone()
        .or_else(|| company_name.clone())
        .or_else(|| product_name.clone())
        .unwrap_or_else(|| file_name.clone());

    Ok(FileInspection {
        file_path: path_str.to_string(),
        file_name,
        is_signed,
        signer_name,
        subject,
        issuer,
        thumbprint,
        company_name,
        product_name,
        original_filename,
        file_description,
        suggested_pattern,
        raw_cert_der,
    })
}
