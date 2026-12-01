# AppInspector

AppInspector is a local desktop app for static analysis of Android APK and XAPK files. It helps you inspect package contents, browse decoded files, and compare mobile apps using evidence tied to specific artifacts. The desktop app uses Tauri and Rust with a React and TypeScript frontend.

## Run locally

Use Node.js 22 and a Rust toolchain with Cargo. On macOS, install the Xcode Command Line Tools if your machine lacks them. From the repository root, run:

```sh
npm ci
npm run tauri dev
```

The frontend dev server uses `127.0.0.1:1420`. If that port is occupied, stop the earlier AppInspector dev session before restarting. If Cargo reports a missing generated permission file under a previous checkout path after a move, run `cargo clean --manifest-path src-tauri/Cargo.toml` from the new checkout and try again.

JADX and Apktool are optional. Install them for Java-like output and decoded manifests, resources, and Smali. Ghidra is optional and can be enabled for static Flutter native-code analysis. Check tool availability in **Settings**. Package extraction and inspection can still run without the external decompilers.

## Inspect a package

1. Drop an APK or XAPK onto the dashboard.
2. Open **Overview** for package details and the file browser, or use **Manifest**, **Permissions**, **Networking**, **Flutter**, and **Libraries** for focused inspection.
3. Open **Research** to search decoded text, run preset searches, and review the evidence behind each result.
4. For a comparison report, save your baseline in **Settings → Our App Comparison Baseline**, then use **Research → Export AI Pack** in each competitor project. Review the exported excerpts and profile before sharing. Give the receiving AI agent `comparison-prompt.md` and any supporting evidence files it needs. Append each additional competitor’s `report.md` for a combined comparison.

The workspace and evidence exports are stored locally. Static evidence can suggest SDKs, endpoints, printing protocols, and backend responsibilities. Treat these as observations or hypotheses until corroborated. For example, an embedded URL alone cannot establish when an app contacts it. In a Flutter release, Dart application code is compiled ahead of time. AppInspector can surface native plugin registrations, assets and AOT evidence, while original Dart source is unavailable.

## Planned iOS support

Start with user-supplied IPA files. An iOS project should open in the same desktop workflow, with an iOS-specific inventory and the same research and export entry points.

1. **Import and identify.** Route `.ipa` to an iOS analyzer. Reuse bounded archive extraction and locate the top-level app under `Payload/`. Read binary or XML `Info.plist` and resolve `CFBundleExecutable` within that bundle. Add a platform field, treating saved projects without it as Android.
2. **Inspect bundle metadata.** Record bundle ID, version, build number, minimum iOS version, usage descriptions, URL schemes, embedded frameworks, extensions, and privacy manifests. Read signed entitlements where available. Preserve the source path for each item and distinguish missing data from failed inspection.
3. **Inspect Mach-O files.** Record architecture, linked libraries, and per-slice encryption status. For readable code, collect bounded symbol and string evidence. For encrypted code, keep bundle metadata and resources browseable and mark code analysis unavailable. Run native analysis only on slices whose encryption status has been verified.
4. **Detect Flutter and printing evidence.** Look for `Flutter.framework`, `App.framework`, and Flutter assets. Surface evidence for AirPrint, Bonjour, IPP, PDF processing, SDKs, and cloud integrations with file references. Framework names and strings indicate possible capabilities. Runtime use and backend behavior require separate evidence.
5. **Expose the results.** Add iOS views for Info.plist, entitlements, privacy manifests, frameworks, and extensions. Include platform, artifact version, and analysis limitations in Research and AI Evidence Pack exports.
6. **Add optional decompilation.** Once the metadata workflow works end to end, allow opt-in Ghidra pseudocode for eligible, unencrypted binaries. Process one binary at a time with a capped heap, bounded runtime, and logs written to disk. Report skipped or incomplete work in the project. DRM bypass, patched runtime analysis, and source reconstruction are outside scope.

Validate the IPA workflow with a small owned build, a Flutter build, an encrypted-header fixture, and a malformed archive. Confirm that existing APK/XAPK projects reopen and that a failed or skipped iOS code scan still leaves readable bundle evidence.

## Development checks

```sh
cargo test --manifest-path src-tauri/Cargo.toml
npm run build
```

