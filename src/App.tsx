import React, { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";
import {
  Shield,
  ShieldCheck,
  ShieldOff,
  Plus,
  FileSearch,
  Check,
  Trash2,
  BellRing,
  Sparkles,
  History,
  Settings2,
  ListFilter,
  AlertTriangle,
  Cpu,
  X,
} from "lucide-react";
import {
  AppConfig,
  AppStatusResponse,
  FileInspection,
  Lang,
  PresetDefinition,
} from "./types";
import { translations } from "./i18n";

type ActiveTab = "rules" | "history" | "settings";

export const App: React.FC = () => {
  const [config, setConfig] = useState<AppConfig>({
    protectionEnabled: true,
    language: "en",
    showPopupAlerts: true,
    syncDisallowedStore: true,
    minimizeToTray: true,
    autostartEnabled: true,
    rules: [],
    events: [],
  });
  const [isAdmin, setIsAdmin] = useState<boolean>(false);
  const [presets, setPresets] = useState<PresetDefinition[]>([]);
  const [inputVal, setInputVal] = useState<string>("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<ActiveTab>("rules");
  const [isDragging, setIsDragging] = useState<boolean>(false);
  const [inspectedFile, setInspectedFile] = useState<FileInspection | null>(null);

  const lang: Lang = config.language === "ru" ? "ru" : "en";
  const t = translations[lang];

  useEffect(() => {
    invoke<AppStatusResponse>("get_app_state")
      .then((res) => {
        setConfig(res.config);
        setIsAdmin(res.isAdmin);
        setPresets(res.presets);
      })
      .catch((err) => setErrorMsg(String(err)));

    const unlistenState = listen<AppConfig>("state-updated", (ev) => {
      setConfig(ev.payload);
    });

    const appWin = getCurrentWebviewWindow();
    const unlistenDrop = appWin.onDragDropEvent((event) => {
      if (event.payload.type === "enter" || event.payload.type === "over") {
        setIsDragging(true);
      } else if (event.payload.type === "leave") {
        setIsDragging(false);
      } else if (event.payload.type === "drop") {
        setIsDragging(false);
        const firstPath = event.payload.paths?.[0];
        if (firstPath) {
          invoke<FileInspection>("inspect_executable", { filePath: firstPath })
            .then((info) => {
              setInspectedFile(info);
              setErrorMsg(null);
            })
            .catch((err) => setErrorMsg(String(err)));
        }
      }
    });

    return () => {
      unlistenState.then((fn) => fn());
      unlistenDrop.then((fn) => fn());
    };
  }, []);

  const handleLanguageSwitch = async (nextLang: Lang) => {
    try {
      const updated = await invoke<AppConfig>("set_language", { language: nextLang });
      setConfig(updated);
    } catch (e) {
      setErrorMsg(String(e));
    }
  };

  const handleToggleProtection = async () => {
    try {
      const updated = await invoke<AppConfig>("set_protection_enabled", {
        enabled: !config.protectionEnabled,
      });
      setConfig(updated);
    } catch (e) {
      setErrorMsg(String(e));
    }
  };

  const handleAddCustom = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const trimmed = inputVal.trim();
    if (!trimmed) return;
    try {
      const updated = await invoke<AppConfig>("add_custom_rule", { pattern: trimmed });
      setConfig(updated);
      setInputVal("");
      setErrorMsg(null);
      setActiveTab("rules");
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleTogglePreset = async (presetKey: string) => {
    try {
      const updated = await invoke<AppConfig>("toggle_preset", { presetKey });
      setConfig(updated);
      setErrorMsg(null);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleToggleRule = async (ruleId: string, enabled: boolean) => {
    try {
      const updated = await invoke<AppConfig>("toggle_rule", { ruleId, enabled });
      setConfig(updated);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleRemoveRule = async (ruleId: string) => {
    try {
      const updated = await invoke<AppConfig>("remove_rule", { ruleId });
      setConfig(updated);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleBrowseInspect = async () => {
    try {
      const res = await invoke<FileInspection | null>("browse_and_inspect");
      if (res) {
        setInspectedFile(res);
        setErrorMsg(null);
      }
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleBlockFromInspector = async () => {
    if (!inspectedFile) return;
    try {
      const updated = await invoke<AppConfig>("add_custom_rule", {
        pattern: inspectedFile.suggestedPattern,
      });
      setConfig(updated);
      setInspectedFile(null);
      setErrorMsg(null);
      setActiveTab("rules");
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleTestAlert = async () => {
    try {
      await invoke("trigger_test_alert");
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleClearHistory = async () => {
    try {
      const updated = await invoke<AppConfig>("clear_events");
      setConfig(updated);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const isPresetActive = (key: string) =>
    config.rules.some((r) => r.presetKey === key);

  return (
    <div className="app-shell">
      {isDragging && (
        <div className="drop-overlay">
          <div className="drop-overlay-box">
            <FileSearch size={42} />
            <h2>{t.dropOverlayTitle}</h2>
          </div>
        </div>
      )}

      {/* Header */}
      <header className="top-header">
        <div className="brand-group">
          <div className={`brand-logo ${config.protectionEnabled ? "active" : "paused"}`}>
            <Shield size={24} />
          </div>
          <div>
            <div className="brand-title-row">
              <h1>{t.appTitle}</h1>
              <span className={`privilege-pill ${isAdmin ? "admin" : "std"}`}>
                {isAdmin ? t.adminBadge : t.standardBadge}
              </span>
            </div>
            <p className="brand-subtitle">{t.appSubtitle}</p>
          </div>
        </div>

        <div className="header-controls">
          <button className="ghost-btn" onClick={handleTestAlert} title={t.testAlertButton}>
            <BellRing size={15} />
            <span>{t.testAlertButton}</span>
          </button>

          <button
            className={`status-toggle-btn ${config.protectionEnabled ? "on" : "off"}`}
            onClick={handleToggleProtection}
          >
            {config.protectionEnabled ? <ShieldCheck size={17} /> : <ShieldOff size={17} />}
            <span>{config.protectionEnabled ? t.protectionActive : t.protectionPaused}</span>
          </button>

          <div className="lang-switcher" role="group" aria-label="Language Switcher">
            <button
              className={lang === "en" ? "active" : ""}
              onClick={() => handleLanguageSwitch("en")}
            >
              EN
            </button>
            <button
              className={lang === "ru" ? "active" : ""}
              onClick={() => handleLanguageSwitch("ru")}
            >
              RU
            </button>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="main-container">
        {/* Input & File Inspector Card */}
        <section className="card input-card">
          <div className="section-label">
            <span>{t.inputSectionTitle}</span>
          </div>
          <form className="input-row" onSubmit={handleAddCustom}>
            <input
              type="text"
              className="cert-input"
              value={inputVal}
              onChange={(e) => setInputVal(e.target.value)}
              placeholder={t.inputPlaceholder}
            />
            <button type="submit" className="primary-btn" disabled={!inputVal.trim()}>
              <Plus size={17} />
              <span>{t.blockButton}</span>
            </button>
            <button type="button" className="secondary-btn" onClick={handleBrowseInspect}>
              <FileSearch size={17} />
              <span>{t.inspectButton}</span>
            </button>
          </form>
          <div className="drop-hint">{t.dropHint}</div>
          {errorMsg && (
            <div className="error-banner">
              <AlertTriangle size={15} />
              <span>{errorMsg}</span>
              <button onClick={() => setErrorMsg(null)}>
                <X size={14} />
              </button>
            </div>
          )}
        </section>

        {/* Opt-in Presets (Variant 2) */}
        <section className="card presets-card">
          <div className="presets-header">
            <div className="section-label">
              <Sparkles size={15} />
              <span>{t.presetsTitle}</span>
            </div>
            <p className="presets-sub">{t.presetsSubtitle}</p>
          </div>
          <div className="presets-grid">
            {presets.map((preset) => {
              const active = isPresetActive(preset.key);
              const desc = lang === "ru" ? preset.subtitleRu : preset.subtitleEn;
              return (
                <button
                  key={preset.key}
                  type="button"
                  className={`preset-chip ${active ? "active" : ""}`}
                  onClick={() => handleTogglePreset(preset.key)}
                  title={desc}
                >
                  <div className="preset-chip-top">
                    <span className="preset-name">{preset.label}</span>
                    <span className={`preset-badge ${active ? "on" : "off"}`}>
                      {active ? (
                        <>
                          <Check size={12} /> {t.presetActive}
                        </>
                      ) : (
                        <>
                          <Plus size={12} /> {t.presetInactive}
                        </>
                      )}
                    </span>
                  </div>
                  <span className="preset-desc">{desc}</span>
                </button>
              );
            })}
          </div>
        </section>

        {/* Tabs Section */}
        <section className="card workspace-card">
          <div className="tabs-bar">
            <div className="tabs-left">
              <button
                className={`tab-btn ${activeTab === "rules" ? "active" : ""}`}
                onClick={() => setActiveTab("rules")}
              >
                <ListFilter size={15} />
                <span>{t.tabRules}</span>
                <span className="tab-counter">{config.rules.length}</span>
              </button>
              <button
                className={`tab-btn ${activeTab === "history" ? "active" : ""}`}
                onClick={() => setActiveTab("history")}
              >
                <History size={15} />
                <span>{t.tabHistory}</span>
                <span className="tab-counter">{config.events.length}</span>
              </button>
              <button
                className={`tab-btn ${activeTab === "settings" ? "active" : ""}`}
                onClick={() => setActiveTab("settings")}
              >
                <Settings2 size={15} />
                <span>{t.tabSettings}</span>
              </button>
            </div>

            {activeTab === "history" && config.events.length > 0 && (
              <button className="text-danger-btn" onClick={handleClearHistory}>
                {t.clearHistory}
              </button>
            )}
          </div>

          <div className="tab-panel">
            {activeTab === "rules" && (
              <>
                {config.rules.length === 0 ? (
                  <div className="empty-state">
                    <Shield size={34} />
                    <h3>{t.emptyRulesTitle}</h3>
                    <p>{t.emptyRulesHint}</p>
                  </div>
                ) : (
                  <div className="rules-list">
                    {config.rules.map((rule) => (
                      <div
                        key={rule.id}
                        className={`rule-row ${rule.enabled ? "" : "disabled"}`}
                      >
                        <label className="switch">
                          <input
                            type="checkbox"
                            checked={rule.enabled}
                            onChange={(e) => handleToggleRule(rule.id, e.target.checked)}
                          />
                          <span className="slider" />
                        </label>

                        <div className="rule-info">
                          <div className="rule-title-line">
                            <span className="rule-label">{rule.label}</span>
                            {rule.blockedCount > 0 && (
                              <span className="hit-pill">
                                {rule.blockedCount} {t.blockedCountLabel}
                              </span>
                            )}
                          </div>
                          <div className="rule-tags">
                            {rule.patterns.slice(0, 3).map((p) => (
                              <span key={p} className="pattern-tag cert">
                                O={p}
                              </span>
                            ))}
                            {rule.filePatterns.slice(0, 3).map((fp) => (
                              <span key={fp} className="pattern-tag file">
                                {fp}
                              </span>
                            ))}
                          </div>
                        </div>

                        <button
                          className="icon-delete-btn"
                          onClick={() => handleRemoveRule(rule.id)}
                          title={t.removeTooltip}
                        >
                          <Trash2 size={16} />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </>
            )}

            {activeTab === "history" && (
              <>
                {config.events.length === 0 ? (
                  <div className="empty-state">
                    <History size={34} />
                    <h3>{t.emptyHistoryTitle}</h3>
                    <p>{t.emptyHistoryHint}</p>
                  </div>
                ) : (
                  <div className="events-list">
                    {config.events.map((ev) => (
                      <div key={ev.id} className="event-row">
                        <div className="event-main">
                          <span className="event-file">{ev.fileName}</span>
                          <span className="event-pub">{ev.publisher}</span>
                        </div>
                        <div className="event-meta">
                          <span className="event-rule-badge">{ev.matchedRule}</span>
                          <span className="event-time">{ev.timestamp}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </>
            )}

            {activeTab === "settings" && (
              <div className="settings-list">
                <div className="setting-item">
                  <div>
                    <h4>{t.settingAutostartTitle}</h4>
                    <p>{t.settingAutostartDesc}</p>
                  </div>
                  <label className="switch">
                    <input
                      type="checkbox"
                      checked={config.autostartEnabled}
                      onChange={async (e) => {
                        const updated = await invoke<AppConfig>("set_autostart", {
                          enabled: e.target.checked,
                        });
                        setConfig(updated);
                      }}
                    />
                    <span className="slider" />
                  </label>
                </div>

                <div className="setting-item">
                  <div>
                    <h4>{t.settingPopupTitle}</h4>
                    <p>{t.settingPopupDesc}</p>
                  </div>
                  <label className="switch">
                    <input
                      type="checkbox"
                      checked={config.showPopupAlerts}
                      onChange={async (e) => {
                        const updated = await invoke<AppConfig>("set_popup_alerts", {
                          enabled: e.target.checked,
                        });
                        setConfig(updated);
                      }}
                    />
                    <span className="slider" />
                  </label>
                </div>

                <div className="setting-item">
                  <div>
                    <h4>{t.settingTrayTitle}</h4>
                    <p>{t.settingTrayDesc}</p>
                  </div>
                  <label className="switch">
                    <input
                      type="checkbox"
                      checked={config.minimizeToTray}
                      onChange={async (e) => {
                        const updated = await invoke<AppConfig>("set_minimize_to_tray", {
                          enabled: e.target.checked,
                        });
                        setConfig(updated);
                      }}
                    />
                    <span className="slider" />
                  </label>
                </div>

                <div className="setting-note">
                  <Cpu size={20} />
                  <div>
                    <h4>{t.settingNativeNoteTitle}</h4>
                    <p>{t.settingNativeNoteDesc}</p>
                  </div>
                </div>
              </div>
            )}
          </div>
        </section>
      </main>

      {/* File Certificate Inspector Modal */}
      {inspectedFile && (
        <div className="modal-backdrop" onClick={() => setInspectedFile(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>{t.inspectorModalTitle}</h3>
              <button className="icon-delete-btn" onClick={() => setInspectedFile(null)}>
                <X size={18} />
              </button>
            </div>

            <div
              className={`sig-status-banner ${inspectedFile.isSigned ? "signed" : "unsigned"}`}
            >
              {inspectedFile.isSigned ? t.inspectorSigned : t.inspectorUnsigned}
            </div>

            <div className="inspector-grid">
              <div className="insp-row">
                <span>File:</span>
                <strong>{inspectedFile.fileName}</strong>
              </div>
              {inspectedFile.signerName && (
                <div className="insp-row">
                  <span>{t.inspectorSigner}:</span>
                  <strong className="accent-text">{inspectedFile.signerName}</strong>
                </div>
              )}
              {inspectedFile.issuer && (
                <div className="insp-row">
                  <span>{t.inspectorIssuer}:</span>
                  <span>{inspectedFile.issuer}</span>
                </div>
              )}
              {inspectedFile.subject && (
                <div className="insp-row">
                  <span>{t.inspectorSubject}:</span>
                  <code className="mono-small">{inspectedFile.subject}</code>
                </div>
              )}
              {inspectedFile.thumbprint && (
                <div className="insp-row">
                  <span>{t.inspectorThumbprint}:</span>
                  <code className="mono-small">{inspectedFile.thumbprint}</code>
                </div>
              )}
              {inspectedFile.companyName && (
                <div className="insp-row">
                  <span>{t.inspectorCompany}:</span>
                  <span>{inspectedFile.companyName}</span>
                </div>
              )}
              {(inspectedFile.productName || inspectedFile.originalFilename) && (
                <div className="insp-row">
                  <span>{t.inspectorProduct}:</span>
                  <span>
                    {[inspectedFile.productName, inspectedFile.originalFilename]
                      .filter(Boolean)
                      .join(" • ")}
                  </span>
                </div>
              )}
            </div>

            <div className="modal-actions">
              <button className="secondary-btn" onClick={() => setInspectedFile(null)}>
                {t.inspectorCloseBtn}
              </button>
              <button className="primary-btn" onClick={handleBlockFromInspector}>
                <Shield size={16} />
                <span>
                  {t.inspectorBlockBtn} ({inspectedFile.suggestedPattern})
                </span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
