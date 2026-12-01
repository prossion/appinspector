# AppInspector

Local-first, static APK analysis desktop application built with Tauri 2, React 19, TypeScript, and Rust.

## Development

Prerequisites: Node.js 20+, Rust stable, platform-specific Tauri dependencies. JADX and Apktool are optional; AppInspector detects and invokes them when available.

```bash
npm install
npm run build
npm run tauri dev
```

APK contents and analysis results are stored under the operating system app-data directory in `workspace/<project-id>/`. AppInspector performs static analysis only and does not modify packages or bypass protections.
