import React, { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { ShieldAlert, X } from "lucide-react";
import { AlertPayload, AppStatusResponse, Lang } from "./types";
import { translations } from "./i18n";

export const AlertPopup: React.FC = () => {
  const [payload, setPayload] = useState<AlertPayload>({
    language: "en",
    fileName: "installer.exe",
    publisher: "Blocked Publisher",
    matchedRule: "Certificate Rule",
    timestamp: "",
    isTest: false,
  });

  useEffect(() => {
    invoke<AppStatusResponse>("get_app_state")
      .then((res) => {
        setPayload((prev) => ({ ...prev, language: res.config.language }));
      })
      .catch(() => {});

    const unlisten = listen<AlertPayload>("alert-payload", (event) => {
      setPayload(event.payload);
    });

    return () => {
      unlisten.then((fn) => fn());
    };
  }, []);

  const lang: Lang = payload.language === "ru" ? "ru" : "en";
  const t = translations[lang];

  const handleClose = () => {
    invoke("dismiss_alert").catch(() => {});
  };

  return (
    <div className="alert-popup-root">
      <div className="alert-accent-bar" />
      <div className="alert-popup-body">
        <div className="alert-icon-box">
          <ShieldAlert size={24} />
        </div>
        <div className="alert-content">
          <div className="alert-header-row">
            <span className="alert-title">{t.alertTitle}</span>
            {payload.isTest && <span className="alert-test-pill">{t.alertTestTag}</span>}
          </div>
          <div className="alert-detail-line">
            <span className="alert-muted">{t.alertFileLabel}</span>{" "}
            <strong className="alert-mono">{payload.fileName}</strong>
          </div>
          <div className="alert-detail-line">
            <span className="alert-muted">{t.alertPublisherLabel}</span>{" "}
            <span className="alert-pub">{payload.publisher}</span>
          </div>
        </div>
        <button className="alert-close-btn" onClick={handleClose} aria-label="Close">
          <X size={16} />
        </button>
      </div>
    </div>
  );
};
