use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockRule {
    pub id: String,
    pub label: String,
    pub patterns: Vec<String>,
    pub file_patterns: Vec<String>,
    pub preset_key: Option<String>,
    pub enabled: bool,
    pub blocked_count: u64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockedEvent {
    pub id: String,
    pub timestamp: String,
    pub file_name: String,
    pub file_path: String,
    pub matched_rule: String,
    pub publisher: String,
    pub thumbprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileInspection {
    pub file_path: String,
    pub file_name: String,
    pub is_signed: bool,
    pub signer_name: Option<String>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub thumbprint: Option<String>,
    pub company_name: Option<String>,
    pub product_name: Option<String>,
    pub original_filename: Option<String>,
    pub file_description: Option<String>,
    pub suggested_pattern: String,
    #[serde(skip)]
    pub raw_cert_der: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertPayload {
    pub language: String,
    pub file_name: String,
    pub publisher: String,
    pub matched_rule: String,
    pub timestamp: String,
    pub is_test: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppConfig {
    pub protection_enabled: bool,
    pub language: String,
    pub show_popup_alerts: bool,
    pub sync_disallowed_store: bool,
    pub minimize_to_tray: bool,
    #[serde(default = "default_true")]
    pub autostart_enabled: bool,
    pub rules: Vec<BlockRule>,
    pub events: Vec<BlockedEvent>,
}

fn default_true() -> bool {
    true
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            protection_enabled: true,
            language: "en".to_string(), // Starts in English first as requested
            show_popup_alerts: true,
            sync_disallowed_store: true,
            minimize_to_tray: true,
            autostart_enabled: true, // Enabled by default after installation
            rules: Vec::new(), // Variant 2: Clean start, user selects presets or enters custom cert
            events: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppStatusResponse {
    pub config: AppConfig,
    pub is_admin: bool,
    pub presets: Vec<PresetDefinition>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PresetDefinition {
    pub key: String,
    pub label: String,
    pub subtitle_en: String,
    pub subtitle_ru: String,
    pub patterns: Vec<String>,
    pub file_patterns: Vec<String>,
}

pub fn builtin_presets() -> Vec<PresetDefinition> {
    vec![
        PresetDefinition {
            key: "yandex".to_string(),
            label: "YANDEX LLC".to_string(),
            subtitle_en: "Blocks all binaries signed by YANDEX LLC & affiliated desktop installers".to_string(),
            subtitle_ru: "Блокирует все программы с подписью YANDEX LLC и партнерские установщики".to_string(),
            patterns: vec![
                "yandex llc".to_string(),
                "ооо \"яндекс\"".to_string(),
                "ооо яндекс".to_string(),
                "intertech services ag".to_string(),
                "direct cursus".to_string(),
            ],
            file_patterns: vec![
                "yandex.exe".to_string(),
                "yandexsetup.exe".to_string(),
                "yandexpacksetup.exe".to_string(),
                "yandexbrowsersetup.exe".to_string(),
                "yandexdisksetup.exe".to_string(),
            ],
        },
        PresetDefinition {
            key: "max".to_string(),
            label: "MAX Messenger".to_string(),
            subtitle_en: "Communication Platform LLC (MAX desktop app & MSI only — Mail.Ru Mail unaffected)".to_string(),
            subtitle_ru: "ООО «Коммуникационная платформа» (только мессенджер MAX, не затрагивает Почту Mail.Ru)".to_string(),
            patterns: vec![
                "communication platform".to_string(),
                "коммуникационная платформа".to_string(),
                "communicationplatform.max".to_string(),
            ],
            file_patterns: vec![
                "max.exe".to_string(),
                "max.msi".to_string(),
                "maxsetup.exe".to_string(),
            ],
        },
        PresetDefinition {
            key: "mcafee".to_string(),
            label: "McAfee, LLC".to_string(),
            subtitle_en: "Blocks bundled McAfee security installers & web stubs".to_string(),
            subtitle_ru: "Блокирует партнерские установщики McAfee из сторонних программ".to_string(),
            patterns: vec![
                "mcafee, llc".to_string(),
                "mcafee, inc.".to_string(),
                "mcafee llc".to_string(),
            ],
            file_patterns: vec![
                "mcafeestub.exe".to_string(),
                "mcinstall.exe".to_string(),
            ],
        },
        PresetDefinition {
            key: "gendigital".to_string(),
            label: "Gen Digital Inc. (Avast / Norton)".to_string(),
            subtitle_en: "Blocks bundled Avast, AVG, and Norton promotional installers".to_string(),
            subtitle_ru: "Блокирует рекламные установщики Avast, AVG и Norton".to_string(),
            patterns: vec![
                "gen digital inc.".to_string(),
                "avast software".to_string(),
                "avg technologies".to_string(),
                "nortonlifelock".to_string(),
            ],
            file_patterns: vec![
                "avast_free_antivirus_setup.exe".to_string(),
                "avg_antivirus_free_setup.exe".to_string(),
            ],
        },
        PresetDefinition {
            key: "mailru".to_string(),
            label: "Mail.Ru / VK Desktop".to_string(),
            subtitle_en: "Optional: blocks desktop agents & search updaters by Mail.Ru LLC / VK LLC".to_string(),
            subtitle_ru: "Опционально: блокирует десктопные агенты и спутники от Mail.Ru LLC / VK LLC".to_string(),
            patterns: vec![
                "mail.ru llc".to_string(),
                "vk llc".to_string(),
                "ооо \"вк\"".to_string(),
                "ооо мэйл.ру".to_string(),
            ],
            file_patterns: vec![
                "mailruhomesearch.exe".to_string(),
                "guardmailru.exe".to_string(),
                "amigo.exe".to_string(),
                "atomsetup.exe".to_string(),
            ],
        },
    ]
}
