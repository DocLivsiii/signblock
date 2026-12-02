#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod models;
mod win32;

use chrono::Local;
use models::{
    builtin_presets, AlertPayload, AppConfig, AppStatusResponse, BlockRule, BlockedEvent,
    FileInspection,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, PhysicalPosition, State, WindowEvent};

struct AppState {
    config: Mutex<AppConfig>,
    config_path: PathBuf,
    alert_generation: AtomicU64,
}

impl AppState {
    fn new() -> Self {
        let config_dir = std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("."))
            .join("SignBlock");
        let _ = fs::create_dir_all(&config_dir);
        let config_path = config_dir.join("config.json");

        let config = if config_path.exists() {
            fs::read_to_string(&config_path)
                .ok()
                .and_then(|s| serde_json::from_str::<AppConfig>(&s).ok())
                .unwrap_or_default()
        } else {
            AppConfig::default()
        };

        Self {
            config: Mutex::new(config),
            config_path,
            alert_generation: AtomicU64::new(0),
        }
    }

    fn save(&self, cfg: &AppConfig) {
        if let Ok(json) = serde_json::to_string_pretty(cfg) {
            let _ = fs::write(&self.config_path, json);
        }
    }
}

fn now_timestamp() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn unique_id() -> String {
    format!(
        "{:x}",
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    )
}

fn show_alert_popup(app: &AppHandle, state: &Arc<AppState>, payload: AlertPayload) {
    if let Some(alert_win) = app.get_webview_window("alert") {
        // Position bottom-right of primary work area
        if let Some(work) = win32::get_work_area() {
            let win_w = 400;
            let win_h = 128;
            let x = (work.right - win_w - 18).max(work.left + 8);
            let y = (work.bottom - win_h - 18).max(work.top + 8);
            let _ = alert_win.set_position(PhysicalPosition::new(x, y));
        }

        let _ = app.emit("alert-payload", &payload);
        let _ = alert_win.show();

        let gen = state.alert_generation.fetch_add(1, Ordering::SeqCst) + 1;
        let app_clone = app.clone();
        let state_clone = Arc::clone(state);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(5500));
            if state_clone.alert_generation.load(Ordering::SeqCst) == gen {
                if let Some(w) = app_clone.get_webview_window("alert") {
                    let _ = w.hide();
                }
            }
        });
    }
}

fn matches_rule(rule: &BlockRule, info: &FileInspection) -> bool {
    if !rule.enabled {
        return false;
    }

    // 1. Check Certificate Signer / Subject / Company metadata
    let mut cert_fields: Vec<String> = Vec::new();
    if let Some(s) = &info.signer_name {
        cert_fields.push(s.to_lowercase());
    }
    if let Some(s) = &info.subject {
        cert_fields.push(s.to_lowercase());
    }
    if let Some(s) = &info.company_name {
        cert_fields.push(s.to_lowercase());
    }
    if let Some(s) = &info.product_name {
        cert_fields.push(s.to_lowercase());
    }
    if info.file_name.to_lowercase().ends_with(".msi") {
        if let Some(desc) = &info.file_description {
            cert_fields.push(desc.to_lowercase());
        }
    }

    for pat in &rule.patterns {
        let p = pat.trim().to_lowercase();
        if p.is_empty() {
            continue;
        }
        let clean = p.trim_matches('*');
        if clean.is_empty() {
            continue;
        }
        if cert_fields.iter().any(|field| field.contains(clean)) {
            return true;
        }
    }

    // 2. Check specific executable / MSI / package identifiers (handles unsigned/revoked binaries like MAX)
    let file_lower = info.file_name.to_lowercase();
    let orig_lower = info
        .original_filename
        .as_deref()
        .unwrap_or("")
        .to_lowercase();
    let prod_lower = info.product_name.as_deref().unwrap_or("").to_lowercase();

    for fpat in &rule.file_patterns {
        let fp = fpat.trim().to_lowercase();
        if fp.is_empty() {
            continue;
        }
        if file_lower == fp || orig_lower == fp {
            return true;
        }
        if !fp.ends_with(".exe") && !fp.ends_with(".msi") && prod_lower == fp {
            return true;
        }
    }

    false
}

fn start_background_guard(app: AppHandle, state: Arc<AppState>) {
    std::thread::spawn(move || {
        let self_pid = win32::current_pid();
        let mut seen_pids: HashSet<u32> = win32::enumerate_processes()
            .into_iter()
            .map(|(pid, _)| pid)
            .collect();
        let mut inspection_cache: HashMap<String, (u64, FileInspection)> = HashMap::new();

        let windows_dir = std::env::var("WINDIR")
            .unwrap_or_else(|_| "C:\\Windows".to_string())
            .to_lowercase();

        loop {
            std::thread::sleep(Duration::from_millis(150));

            let (enabled, rules_snapshot, show_popup, sync_store, lang) = {
                let cfg = match state.config.lock() {
                    Ok(g) => g,
                    Err(_) => continue,
                };
                let active_rules: Vec<BlockRule> =
                    cfg.rules.iter().filter(|r| r.enabled).cloned().collect();
                (
                    cfg.protection_enabled,
                    active_rules,
                    cfg.show_popup_alerts,
                    cfg.sync_disallowed_store,
                    cfg.language.clone(),
                )
            };

            let procs = win32::enumerate_processes();
            let current_pids: HashSet<u32> = procs.iter().map(|(pid, _)| *pid).collect();
            seen_pids.retain(|pid| current_pids.contains(pid));

            if !enabled || rules_snapshot.is_empty() {
                for (pid, _) in procs {
                    seen_pids.insert(pid);
                }
                continue;
            }

            for (pid, exe_name) in procs {
                if pid == self_pid || seen_pids.contains(&pid) {
                    continue;
                }
                seen_pids.insert(pid);

                let is_msiexec = exe_name.eq_ignore_ascii_case("msiexec.exe");
                let target_path = if is_msiexec {
                    win32::get_process_command_line(pid)
                        .and_then(|cmd| win32::extract_msi_from_cmdline(&cmd))
                } else {
                    win32::get_process_image_path(pid)
                };

                let Some(target_path) = target_path else {
                    continue;
                };

                let lower_path = target_path.to_lowercase();
                // Skip trusted Windows OS binaries (except MSI packages opened via msiexec)
                if !is_msiexec && lower_path.starts_with(&windows_dir) {
                    continue;
                }

                let file_size = fs::metadata(&target_path).map(|m| m.len()).unwrap_or(0);
                let info = if let Some((cached_size, cached_info)) =
                    inspection_cache.get(&lower_path)
                {
                    if *cached_size == file_size {
                        cached_info.clone()
                    } else {
                        match win32::inspect_file(&target_path) {
                            Ok(i) => {
                                inspection_cache.insert(lower_path.clone(), (file_size, i.clone()));
                                i
                            }
                            Err(_) => continue,
                        }
                    }
                } else {
                    match win32::inspect_file(&target_path) {
                        Ok(i) => {
                            if inspection_cache.len() > 512 {
                                inspection_cache.clear();
                            }
                            inspection_cache.insert(lower_path.clone(), (file_size, i.clone()));
                            i
                        }
                        Err(_) => continue,
                    }
                };

                if let Some(matched) = rules_snapshot.iter().find(|r| matches_rule(r, &info)) {
                    // Terminate offending installer/application immediately
                    let _ = win32::terminate_process(pid);

                    // Optionally add its X.509 certificate into Windows Disallowed (Untrusted Publishers) store
                    if sync_store {
                        if let Some(der) = &info.raw_cert_der {
                            let _ = win32::add_cert_to_windows_disallowed_store(der);
                        }
                    }

                    let publisher_display = info
                        .signer_name
                        .clone()
                        .or_else(|| info.company_name.clone())
                        .or_else(|| info.product_name.clone())
                        .unwrap_or_else(|| "Unsigned / Unknown Publisher".to_string());

                    let event = BlockedEvent {
                        id: unique_id(),
                        timestamp: now_timestamp(),
                        file_name: info.file_name.clone(),
                        file_path: info.file_path.clone(),
                        matched_rule: matched.label.clone(),
                        publisher: publisher_display.clone(),
                        thumbprint: info.thumbprint.clone(),
                    };

                    if let Ok(mut cfg) = state.config.lock() {
                        if let Some(r) = cfg.rules.iter_mut().find(|r| r.id == matched.id) {
                            r.blocked_count += 1;
                        }
                        cfg.events.insert(0, event);
                        if cfg.events.len() > 100 {
                            cfg.events.truncate(100);
                        }
                        state.save(&cfg);
                        let _ = app.emit("state-updated", &*cfg);
                    }

                    if show_popup {
                        show_alert_popup(
                            &app,
                            &state,
                            AlertPayload {
                                language: lang.clone(),
                                file_name: info.file_name.clone(),
                                publisher: publisher_display,
                                matched_rule: matched.label.clone(),
                                timestamp: now_timestamp(),
                                is_test: false,
                            },
                        );
                    }
                }
            }
        }
    });
}

#[tauri::command]
fn get_app_state(state: State<'_, Arc<AppState>>) -> AppStatusResponse {
    let cfg = state.config.lock().map(|g| g.clone()).unwrap_or_default();
    AppStatusResponse {
        config: cfg,
        is_admin: win32::is_admin(),
        presets: builtin_presets(),
    }
}

#[tauri::command]
fn set_protection_enabled(enabled: bool, state: State<'_, Arc<AppState>>) -> AppConfig {
    let mut cfg = state.config.lock().unwrap();
    cfg.protection_enabled = enabled;
    state.save(&cfg);
    cfg.clone()
}

#[tauri::command]
fn set_language(language: String, state: State<'_, Arc<AppState>>) -> AppConfig {
    let mut cfg = state.config.lock().unwrap();
    cfg.language = if language == "ru" {
        "ru".to_string()
    } else {
        "en".to_string()
    };
    state.save(&cfg);
    cfg.clone()
}

#[tauri::command]
fn set_popup_alerts(enabled: bool, state: State<'_, Arc<AppState>>) -> AppConfig {
    let mut cfg = state.config.lock().unwrap();
    cfg.show_popup_alerts = enabled;
    state.save(&cfg);
    cfg.clone()
}

#[tauri::command]
fn set_minimize_to_tray(enabled: bool, state: State<'_, Arc<AppState>>) -> AppConfig {
    let mut cfg = state.config.lock().unwrap();
    cfg.minimize_to_tray = enabled;
    state.save(&cfg);
    cfg.clone()
}

#[tauri::command]
fn set_autostart(enabled: bool, state: State<'_, Arc<AppState>>) -> AppConfig {
    let _ = win32::sync_autostart(enabled);
    let mut cfg = state.config.lock().unwrap();
    cfg.autostart_enabled = enabled;
    state.save(&cfg);
    cfg.clone()
}

#[tauri::command]
fn add_custom_rule(pattern: String, state: State<'_, Arc<AppState>>) -> Result<AppConfig, String> {
    let trimmed = pattern.trim();
    if trimmed.len() < 2 {
        return Err("Certificate or publisher name must be at least 2 characters.".to_string());
    }

    let mut cfg = state.config.lock().unwrap();
    let lower = trimmed.to_lowercase();

    if cfg
        .rules
        .iter()
        .any(|r| r.label.to_lowercase() == lower || r.patterns.iter().any(|p| p == &lower))
    {
        return Err(
            "This certificate / publisher rule already exists in your blocklist.".to_string(),
        );
    }

    let mut patterns = Vec::new();
    let mut file_patterns = Vec::new();
    if lower.ends_with(".exe") || lower.ends_with(".msi") {
        file_patterns.push(lower.clone());
    } else {
        patterns.push(lower);
    }

    cfg.rules.insert(
        0,
        BlockRule {
            id: unique_id(),
            label: trimmed.to_string(),
            patterns,
            file_patterns,
            preset_key: None,
            enabled: true,
            blocked_count: 0,
            created_at: now_timestamp(),
        },
    );
    state.save(&cfg);
    Ok(cfg.clone())
}

#[tauri::command]
fn toggle_preset(preset_key: String, state: State<'_, Arc<AppState>>) -> Result<AppConfig, String> {
    let presets = builtin_presets();
    let preset = presets
        .into_iter()
        .find(|p| p.key == preset_key)
        .ok_or_else(|| "Unknown preset key".to_string())?;

    let mut cfg = state.config.lock().unwrap();
    if let Some(pos) = cfg
        .rules
        .iter()
        .position(|r| r.preset_key.as_deref() == Some(&preset_key))
    {
        cfg.rules.remove(pos);
    } else {
        cfg.rules.insert(
            0,
            BlockRule {
                id: unique_id(),
                label: preset.label,
                patterns: preset.patterns,
                file_patterns: preset.file_patterns,
                preset_key: Some(preset.key),
                enabled: true,
                blocked_count: 0,
                created_at: now_timestamp(),
            },
        );
    }
    state.save(&cfg);
    Ok(cfg.clone())
}

#[tauri::command]
fn toggle_rule(rule_id: String, enabled: bool, state: State<'_, Arc<AppState>>) -> AppConfig {
    let mut cfg = state.config.lock().unwrap();
    if let Some(rule) = cfg.rules.iter_mut().find(|r| r.id == rule_id) {
        rule.enabled = enabled;
    }
    state.save(&cfg);
    cfg.clone()
}

#[tauri::command]
fn remove_rule(rule_id: String, state: State<'_, Arc<AppState>>) -> AppConfig {
    let mut cfg = state.config.lock().unwrap();
    cfg.rules.retain(|r| r.id != rule_id);
    state.save(&cfg);
    cfg.clone()
}

#[tauri::command]
fn clear_events(state: State<'_, Arc<AppState>>) -> AppConfig {
    let mut cfg = state.config.lock().unwrap();
    cfg.events.clear();
    state.save(&cfg);
    cfg.clone()
}

#[tauri::command]
fn inspect_executable(file_path: String) -> Result<FileInspection, String> {
    win32::inspect_file(&file_path)
}

#[tauri::command]
fn browse_and_inspect() -> Result<Option<FileInspection>, String> {
    if let Some(path) = win32::pick_executable_dialog() {
        let info = win32::inspect_file(&path)?;
        Ok(Some(info))
    } else {
        Ok(None)
    }
}

#[tauri::command]
fn trigger_test_alert(app: AppHandle, state: State<'_, Arc<AppState>>) -> Result<(), String> {
    let lang = state
        .config
        .lock()
        .map(|c| c.language.clone())
        .unwrap_or_else(|_| "en".to_string());

    show_alert_popup(
        &app,
        state.inner(),
        AlertPayload {
            language: lang,
            file_name: "partner_setup_bundle.exe".to_string(),
            publisher: "YANDEX LLC".to_string(),
            matched_rule: "YANDEX LLC".to_string(),
            timestamp: now_timestamp(),
            is_test: true,
        },
    );
    Ok(())
}

#[tauri::command]
fn dismiss_alert(app: AppHandle) -> Result<(), String> {
    if let Some(w) = app.get_webview_window("alert") {
        let _ = w.hide();
    }
    Ok(())
}

fn main() {
    let shared_state = Arc::new(AppState::new());
    // Ensure Windows Run autostart matches config path (updates automatically on install/move)
    if let Ok(cfg) = shared_state.config.lock() {
        if cfg.autostart_enabled {
            let _ = win32::sync_autostart(true);
        }
    }

    let started_minimized = std::env::args().any(|a| a == "--minimized" || a == "-m");
    let guard_state = Arc::clone(&shared_state);
    let close_state = Arc::clone(&shared_state);

    tauri::Builder::default()
        .manage(shared_state)
        .setup(move |app| {
            // Setup System Tray
            let open_item = MenuItem::with_id(app, "open", "Open SignBlock", true, None::<&str>)?;
            let test_item = MenuItem::with_id(app, "test", "Test Alert Popup", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit Completely", true, None::<&str>)?;
            let tray_menu = Menu::with_items(app, &[&open_item, &test_item, &quit_item])?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&tray_menu)
                .tooltip("SignBlock — Certificate Firewall Active")
                .on_menu_event(|app_handle, event| match event.id.as_ref() {
                    "open" => {
                        if let Some(w) = app_handle.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                    "test" => {
                        let st = app_handle.state::<Arc<AppState>>();
                        let lang = st
                            .config
                            .lock()
                            .map(|c| c.language.clone())
                            .unwrap_or_else(|_| "en".to_string());
                        show_alert_popup(
                            app_handle,
                            st.inner(),
                            AlertPayload {
                                language: lang,
                                file_name: "partner_setup_bundle.exe".to_string(),
                                publisher: "YANDEX LLC".to_string(),
                                matched_rule: "YANDEX LLC".to_string(),
                                timestamp: now_timestamp(),
                                is_test: true,
                            },
                        );
                    }
                    "quit" => {
                        app_handle.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app_handle = tray.app_handle();
                        if let Some(w) = app_handle.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let _tray = tray_builder.build(app)?;

            if started_minimized {
                if let Some(main_win) = app.get_webview_window("main") {
                    let _ = main_win.hide();
                }
            }

            start_background_guard(app.handle().clone(), guard_state);
            Ok(())
        })
        .on_window_event(move |window, event| {
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    let minimize = close_state
                        .config
                        .lock()
                        .map(|c| c.minimize_to_tray)
                        .unwrap_or(true);
                    if minimize {
                        api.prevent_close();
                        let _ = window.hide();
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_app_state,
            set_protection_enabled,
            set_language,
            set_popup_alerts,
            set_minimize_to_tray,
            set_autostart,
            add_custom_rule,
            toggle_preset,
            toggle_rule,
            remove_rule,
            clear_events,
            inspect_executable,
            browse_and_inspect,
            trigger_test_alert,
            dismiss_alert,
        ])
        .run(tauri::generate_context!())
        .expect("error while running SignBlock application");
}
