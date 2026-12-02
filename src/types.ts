export type Lang = "en" | "ru";

export interface BlockRule {
  id: string;
  label: string;
  patterns: string[];
  filePatterns: string[];
  presetKey: string | null;
  enabled: boolean;
  blockedCount: number;
  createdAt: string;
}

export interface BlockedEvent {
  id: string;
  timestamp: string;
  fileName: string;
  filePath: string;
  matchedRule: string;
  publisher: string;
  thumbprint: string | null;
}

export interface FileInspection {
  filePath: string;
  fileName: string;
  isSigned: boolean;
  signerName: string | null;
  subject: string | null;
  issuer: string | null;
  thumbprint: string | null;
  companyName: string | null;
  productName: string | null;
  originalFilename: string | null;
  fileDescription: string | null;
  suggestedPattern: string;
}

export interface PresetDefinition {
  key: string;
  label: string;
  subtitleEn: string;
  subtitleRu: string;
  patterns: string[];
  filePatterns: string[];
}

export interface AppConfig {
  protectionEnabled: boolean;
  language: Lang;
  showPopupAlerts: boolean;
  syncDisallowedStore: boolean;
  minimizeToTray: boolean;
  autostartEnabled: boolean;
  rules: BlockRule[];
  events: BlockedEvent[];
}

export interface AppStatusResponse {
  config: AppConfig;
  isAdmin: boolean;
  presets: PresetDefinition[];
}

export interface AlertPayload {
  language: Lang;
  fileName: string;
  publisher: string;
  matchedRule: string;
  timestamp: string;
  isTest: boolean;
}
