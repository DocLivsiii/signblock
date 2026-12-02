# SignBlock

**Firewall for Software Certificates & Unwanted Bundleware on Windows**  
*Built with Rust + Tauri v2 + React + TypeScript*

Tired of forgotten checkmarks in third-party installers silently dropping unwanted browsers, voice assistants, or promotional messengers onto your desktop? **SignBlock** acts as a lightweight gatekeeper for Windows executables (`.exe`) and installer packages (`.msi`).

### Key Features
- **Block by Certificate Publisher (`O=...` / `CN=...`):** Type any corporate publisher name or drag-and-drop an installer to inspect its X.509 Authenticode signature and block it in one click.
- **PE & MSI Metadata Fallback:** Catches unsigned or revoked `.exe` and `.msi` packages (even launched via `msiexec.exe`) using embedded binary version resources.
- **Opt-In Quick Templates:** Ships with a clean blocklist by default and optional 1-click publisher presets. Websites in your browser remain completely unaffected.
- **Instant Corner Alert:** Displays a compact always-on-top notification (`"Certificate Blocker Triggered"`) whenever an unwanted installer is intercepted.
- **Custom Windows Friendly:** Powered directly by core Win32 APIs (`crypt32.dll`, `version.dll`, `kernel32.dll`) — works even on stripped/custom Windows builds (LTSC, AtlasOS, ReviOS) where Windows Defender, WDAC schemas, or PowerShell modules are removed.
- **Bilingual UI (`EN` / `RU`):** Launches in English with an instant switch to Russian.

### Development & Build
```powershell
npm.cmd install
npm.cmd run tauri dev
# Build standalone Windows executable / installer:
npm.cmd run tauri build
```

> **Tip:** Run SignBlock as **Administrator** if you want it to intercept elevated installers and synchronize blocked certificates into the Windows `Untrusted Publishers` (`Disallowed`) store.

---

## Русское описание

**SignBlock — фейс-контроль цифровых сертификатов и защита вашей Windows от «случайных галочек».**

Забыли снять галочку при установке бесплатной утилиты — и на рабочем столе уже прописались непрошеные браузеры, апдейтеры и мессенджеры? **SignBlock** проверяет цифровую подпись и метаданные запускаемых `.exe` и `.msi` пакетов и мгновенно останавливает нежелательную установку.

### Возможности
- **Блокировка по имени сертификата:** Впишите название организации-издателя вручную или просто перетащите `.exe` / `.msi` файл в окно программы, чтобы автоматически извлечь данные сертификата.
- **Умные опциональные шаблоны:** Программа запускается с чистым списком — вы сами в один клик выбираете нужных издателей из готовых пресетов. Веб-сайты и почта в вашем обычном браузере продолжают спокойно работать.
- **Всплывающее уведомление:** При перехвате запуска в углу экрана появляется аккуратное окошко **«Сработал блокировщик сертификатов»**.
- **Работает на кастомных сборках Windows:** Не зависит от Windows Defender, схем WDAC или PowerShell — использует только базовые системные библиотеки ядра Windows (`crypt32.dll`, `version.dll`).

## License / Лицензия
Licensed under **[PolyForm Noncommercial License 1.0.0](https://polyformproject.org/licenses/noncommercial/1.0.0/)** (`SPDX: PolyForm-Noncommercial-1.0.0`). Source code is open for inspection, learning, and personal non-commercial use; commercial copying or monetization is prohibited. See [LICENSE](./LICENSE).
