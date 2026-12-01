use crate::{
    analysis::{self, tools::tools},
    models::{AiEvidencePackResult, ProgressEvent, Project, ProjectSummary, SearchResult},
    scanners, utils,
};
use chrono::Utc;
use std::{
    fs,
    io::{BufRead, BufReader},
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};
use tauri::{AppHandle, Emitter};

fn emit(app: &AppHandle, id: &str, stage: &str, progress: u8, message: &str) {
    let _ = app.emit(
        "analysis-progress",
        ProgressEvent {
            project_id: id.into(),
            stage: stage.into(),
            progress,
            message: message.into(),
            state: "running".into(),
        },
    );
}
fn project_path(app: &AppHandle, id: &str) -> Result<PathBuf, String> {
    Ok(utils::workspace_root(app)?.join(id))
}

static ANALYSIS_RUNNING: AtomicBool = AtomicBool::new(false);
struct AnalysisGuard;
impl AnalysisGuard {
    fn acquire() -> Result<Self, String> {
        ANALYSIS_RUNNING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self)
            .map_err(|_| "Another package analysis is already running. Wait for it to finish before starting a new one.".into())
    }
}
impl Drop for AnalysisGuard {
    fn drop(&mut self) {
        ANALYSIS_RUNNING.store(false, Ordering::Release);
    }
}

#[tauri::command]
pub async fn analyze_apk(
    app: AppHandle,
    apk_path: String,
    ghidra_enabled: Option<bool>,
) -> Result<Project, String> {
    tauri::async_runtime::spawn_blocking(move || {
        analyze_apk_blocking(app, apk_path, ghidra_enabled)
    })
    .await
    .map_err(|error| format!("Analysis worker failed: {error}"))?
}

fn analyze_apk_blocking(
    app: AppHandle,
    apk_path: String,
    ghidra_enabled: Option<bool>,
) -> Result<Project, String> {
    let _analysis_guard = AnalysisGuard::acquire()?;
    let source = PathBuf::from(&apk_path);
    let extension = source
        .extension()
        .and_then(|x| x.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !matches!(extension.as_str(), "apk" | "xapk") {
        return Err("Only .apk and .xapk files are supported".into());
    }
    if !source.is_file() {
        return Err("APK file does not exist".into());
    }
    let id = uuid::Uuid::new_v4().to_string();
    let root = project_path(&app, &id)?;
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    emit(
        &app,
        &id,
        "copy",
        5,
        "Copying Android package into workspace",
    );
    let archive = root.join(format!("original.{extension}"));
    fs::copy(&source, &archive).map_err(|e| e.to_string())?;
    let apks = if extension == "xapk" {
        let container = root.join("xapk");
        analysis::extract_apk(&archive, &container)?;
        let found: Vec<_> = walkdir::WalkDir::new(&container)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_type().is_file()
                    && e.path()
                        .extension()
                        .and_then(|x| x.to_str())
                        .is_some_and(|x| x.eq_ignore_ascii_case("apk"))
            })
            .map(|e| e.into_path())
            .collect();
        if found.is_empty() {
            return Err("XAPK contains no APK files".into());
        }
        found
    } else {
        vec![archive.clone()]
    };
    let primary = analysis::select_base_apk(&apks).ok_or("Could not identify the base APK")?;
    emit(&app, &id, "metadata", 15, "Indexing package contents");
    let mut index = analysis::index_apk(&primary)?;
    for split in apks.iter().filter(|p| **p != primary) {
        let split_index = analysis::index_apk(split)?;
        let name = split
            .file_name()
            .and_then(|x| x.to_str())
            .unwrap_or("split.apk");
        analysis::merge_index(&mut index, split_index, name);
    }
    index.metadata.size = fs::metadata(&archive).map_err(|e| e.to_string())?.len();
    index.metadata.signature = utils::hash_file(&archive)
        .ok()
        .map(|h| format!("SHA-256 {h}"));
    let framework = analysis::framework::detect(&index.names);
    analysis::hydrate_aapt_metadata(&primary, &mut index.metadata);
    emit(&app, &id, "extract", 28, "Extracting package files");
    if extension == "xapk" {
        for split in &apks {
            let name = split
                .file_stem()
                .and_then(|x| x.to_str())
                .unwrap_or("split");
            analysis::extract_apk(split, &root.join("extracted").join(name))?;
        }
    } else {
        analysis::extract_apk(&primary, &root.join("extracted"))?;
    }
    emit(&app, &id, "tools", 42, "Running available decompilers");
    for tool in tools() {
        if tool.version().is_ok() {
            let input = if tool.name() == "jadx" {
                &archive
            } else {
                &primary
            };
            let _ = tool.run(input, &root);
        }
    }
    if framework.framework == "flutter" {
        analysis::extract_flutter_artifacts(&root);
        let _ = analysis::flutter::scan(&root);
        if ghidra_enabled.unwrap_or(false) {
            emit(
                &app,
                &id,
                "ghidra",
                68,
                "Running optional static Ghidra analysis",
            );
            if let Err(error) = analysis::flutter::run_ghidra(&root) {
                let directory = root.join("analysis/ghidra");
                let _ = fs::create_dir_all(&directory);
                let _=fs::write(directory.join("status.txt"),format!("Ghidra analysis was requested but did not complete.\n\n{error}\n\nNo APK patching or execution was attempted."));
            }
        }
    }
    analysis::hydrate_metadata(&root, &mut index.metadata);
    emit(&app, &id, "scanners", 75, "Scanning extracted evidence");
    let artifacts = analysis::collect_text_artifacts(&root);
    let findings = scanners::run_all(&artifacts);
    let name = source
        .file_stem()
        .and_then(|x| x.to_str())
        .unwrap_or("Android project")
        .to_string();
    let now = Utc::now().to_rfc3339();
    let mut project = Project {
        id: id.clone(),
        name,
        apk_name: source
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into(),
        created_at: now.clone(),
        updated_at: now,
        status: "ready".into(),
        framework: Some(framework.framework.clone()),
        finding_count: findings.len(),
        workspace_path: root.display().to_string(),
        metadata: index.metadata,
        framework_detection: framework,
        findings,
        files: vec![],
    };
    project.files = utils::file_tree(&root);
    fs::write(
        root.join("project.json"),
        serde_json::to_vec_pretty(&project).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    emit(&app, &id, "complete", 100, "Analysis complete");
    Ok(project)
}
#[tauri::command]
pub fn list_projects(app: AppHandle) -> Result<Vec<ProjectSummary>, String> {
    let root = utils::workspace_root(&app)?;
    let mut out = vec![];
    for e in fs::read_dir(root).map_err(|e| e.to_string())?.flatten() {
        let p = e.path().join("project.json");
        if let Ok(bytes) = fs::read(p) {
            if let Ok(summary) = serde_json::from_slice::<ProjectSummary>(&bytes) {
                out.push(summary);
            }
        }
    }
    out.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
    Ok(out)
}
#[tauri::command]
pub fn open_project(app: AppHandle, project_id: String) -> Result<Project, String> {
    let bytes = fs::read(project_path(&app, &project_id)?.join("project.json"))
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}
#[tauri::command]
pub fn delete_project(app: AppHandle, project_id: String) -> Result<(), String> {
    uuid::Uuid::parse_str(&project_id).map_err(|_| "Invalid project identifier".to_string())?;
    let workspace = utils::workspace_root(&app)?;
    let target = workspace.join(&project_id);
    if !target.exists() {
        return Err("Project does not exist".into());
    }
    let canonical_workspace = workspace.canonicalize().map_err(|e| e.to_string())?;
    let canonical_target = target.canonicalize().map_err(|e| e.to_string())?;
    if canonical_target.parent() != Some(canonical_workspace.as_path()) {
        return Err("Refusing to delete a path outside the workspace".into());
    }
    fs::remove_dir_all(canonical_target).map_err(|e| e.to_string())
}
#[tauri::command]
pub fn read_source_file(
    app: AppHandle,
    project_id: String,
    path: String,
) -> Result<String, String> {
    let root = project_path(&app, &project_id)?;
    let full = utils::safe_join(&root, &path)?;
    let extension = full
        .extension()
        .and_then(|x| x.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let allowed = [
        "xml",
        "json",
        "txt",
        "properties",
        "smali",
        "java",
        "kt",
        "gradle",
        "yaml",
        "yml",
        "dart",
        "md",
        "js",
        "ts",
        "html",
        "css",
        "c",
        "log",
    ];
    if !allowed.contains(&extension.as_str()) {
        return Err("Binary artifact: it cannot be opened in the text viewer.".into());
    }
    let data = fs::read(full).map_err(|e| e.to_string())?;
    if data.len() > 5_000_000 {
        return Err("File exceeds 5 MB viewer limit".into());
    }
    String::from_utf8(data).map_err(|_| "Binary file cannot be shown as text".into())
}

#[tauri::command]
pub fn search_project(
    app: AppHandle,
    project_id: String,
    query: String,
) -> Result<Vec<SearchResult>, String> {
    uuid::Uuid::parse_str(&project_id).map_err(|_| "Invalid project identifier".to_string())?;
    let query = query.trim();
    if !(2..=500).contains(&query.len()) {
        return Err("Search must contain between 2 and 500 characters".into());
    }
    let terms: Vec<(String, String)> = query
        .split('|')
        .map(str::trim)
        .filter(|term| term.len() >= 2)
        .take(50)
        .map(|term| (term.to_string(), term.to_lowercase()))
        .collect();
    if terms.is_empty() {
        return Err("Enter at least one search term".into());
    }

    let root = project_path(&app, &project_id)?;
    if !root.is_dir() {
        return Err("Project does not exist".into());
    }
    let allowed = [
        "xml",
        "json",
        "txt",
        "properties",
        "smali",
        "java",
        "kt",
        "gradle",
        "yaml",
        "yml",
        "dart",
        "md",
        "js",
        "ts",
        "html",
        "css",
        "c",
        "log",
    ];
    let mut results = Vec::new();
    for entry in walkdir::WalkDir::new(&root)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_file())
    {
        if results.len() >= 500 || entry.file_name() == "project.json" {
            if results.len() >= 500 {
                break;
            }
            continue;
        }
        let relative = entry
            .path()
            .strip_prefix(&root)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .to_string();
        if relative.starts_with("exports/") {
            continue;
        }
        let extension = entry
            .path()
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !allowed.contains(&extension.as_str())
            || entry
                .metadata()
                .map(|m| m.len() > 5_000_000)
                .unwrap_or(true)
        {
            continue;
        }
        let Ok(file) = fs::File::open(entry.path()) else {
            continue;
        };
        for (index, line) in BufReader::new(file).lines().enumerate() {
            let Ok(line) = line else { continue };
            let lowercase = line.to_lowercase();
            if let Some((original, _)) = terms.iter().find(|(_, term)| lowercase.contains(term)) {
                let excerpt: String = line.trim().chars().take(500).collect();
                results.push(SearchResult {
                    file: relative.clone(),
                    line: index + 1,
                    excerpt,
                    matched: original.clone(),
                });
                if results.len() >= 500 {
                    break;
                }
            }
        }
    }
    Ok(results)
}

fn valuable_evidence(result: &SearchResult) -> bool {
    let file = result.file.to_ascii_lowercase().replace('\\', "/");
    let excerpt = result.excerpt.to_ascii_lowercase();
    !file.contains("meta-inf/")
        && !file.contains("/license")
        && !file.contains("/notice")
        && !file.contains("third_party")
        && !excerpt.contains("copyright (c)")
        && !excerpt.contains("licensed under the")
}

fn write_pack_file(
    directory: &std::path::Path,
    name: &str,
    data: impl AsRef<[u8]>,
    files: &mut Vec<String>,
) -> Result<(), String> {
    fs::write(directory.join(name), data).map_err(|error| error.to_string())?;
    files.push(name.to_string());
    Ok(())
}

#[tauri::command]
pub fn export_ai_evidence_pack(
    app: AppHandle,
    project_id: String,
    profile: serde_json::Value,
) -> Result<AiEvidencePackResult, String> {
    uuid::Uuid::parse_str(&project_id).map_err(|_| "Invalid project identifier".to_string())?;
    if !profile.is_object() {
        return Err("Our App Profile must be a structured object".into());
    }
    let profile_bytes = serde_json::to_vec_pretty(&profile).map_err(|error| error.to_string())?;
    if profile_bytes.len() > 100_000 {
        return Err("Our App Profile exceeds the 100 KB export limit".into());
    }
    let root = project_path(&app, &project_id)?;
    let project_bytes = fs::read(root.join("project.json")).map_err(|error| error.to_string())?;
    let project: Project =
        serde_json::from_slice(&project_bytes).map_err(|error| error.to_string())?;
    let stamp = Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let directory = root
        .join("exports")
        .join(format!("ai-evidence-pack-{stamp}"));
    fs::create_dir_all(directory.join("evidence")).map_err(|error| error.to_string())?;

    let specs = [
        (
            "sdks",
            "SDKs and technologies",
            "GeneratedPluginRegistrant|io.flutter.plugins|firebase|Retrofit|OkHttp|Dio|RevenueCat|Adapty|AppsFlyer|Amplitude|Mixpanel|AdMob|BillingClient",
            "Candidate SDK, framework, analytics, advertising, and monetization identifiers were found.",
        ),
        (
            "networking",
            "Networking and API/cloud integrations",
            "https://|http://|wss://|Retrofit|OkHttpClient|Dio|HttpClient|GraphQL|WebSocket|baseUrl|apiUrl|googleapis|amazonaws|cloudfunctions|supabase",
            "Network clients, hosts, endpoints, protocols, or cloud-service indicators were found.",
        ),
        (
            "backend",
            "Backend and server-side functions",
            "Authorization|Bearer|OAuth|JWT|access_token|refresh_token|upload|download|convert|conversion|compress|OCR|account|session|subscription|remote_config",
            "Authentication, transfer, conversion, account, subscription, or remote-configuration indicators suggest possible backend responsibilities.",
        ),
        (
            "printers",
            "Printer discovery, connection, and printing",
            "ipp://|_ipp._tcp|AirPrint|Bonjour|mDNS|ESC/POS|escpos|ZPL|CPCL|TSPL|BluetoothGatt|PrintJob|duplex|printer|9100|631|515",
            "Printer protocols, discovery mechanisms, connection code, capabilities, or print-job indicators were found.",
        ),
        (
            "documents",
            "Document and image processing",
            "Pdf|document|compress|convert|renderer|scanner|OCR|tflite|Bitmap|ImageDecoder|OpenCV|MLKit|crop|resize|filter",
            "Document conversion, rendering, compression, OCR, scanning, or image-processing indicators were found.",
        ),
        (
            "storage-performance",
            "Storage, caching, and performance",
            "SharedPreferences|SQLite|RoomDatabase|cache|FileProvider|KeyStore|secure_storage|WorkManager|Coroutine|Isolate|background",
            "Local persistence, caching, secure storage, or background-processing indicators were found.",
        ),
        (
            "monetization-ux",
            "Monetization, analytics, feature delivery, and UX",
            "BillingClient|purchase|subscription|RevenueCat|Adapty|paywall|productId|RemoteConfig|feature_flag|experiment|Analytics|logEvent|trackEvent|AdMob|InterstitialAd|RewardedAd",
            "Monetization, analytics, experimentation, advertising, or feature-delivery indicators were found.",
        ),
    ];

    let mut category_values = Vec::new();
    let mut files = Vec::new();
    let mut report = format!(
        "# AI Evidence Pack — {}\n\nGenerated: {}\n\n## Scope and limitations\n\n- Artifact: `{}`\n- Platform analyzed: Android\n- Analysis mode: static extracted and decompiled evidence\n- Framework: {} ({}% confidence)\n- Dynamic behavior: not verified\n- iOS: not analyzed by this artifact\n- Missing evidence never proves a feature is absent. Code may be obfuscated, native, encrypted, downloaded, or server-side.\n\n## Application inventory\n\n- Package: `{}`\n- Version: {} ({})\n- Target SDK: {}\n- DEX files: {}\n- Native libraries: {}\n- Manifest permissions recovered: {}\n\n",
        project.name,
        Utc::now().to_rfc3339(),
        project.apk_name,
        project.framework_detection.framework,
        project.framework_detection.confidence,
        project.metadata.package_name,
        project.metadata.version_name,
        project.metadata.version_code,
        project.metadata.target_sdk,
        project.metadata.dex_count,
        project.metadata.native_libraries,
        project.metadata.permissions.len(),
    );
    let mut excerpts = format!("# Selected evidence excerpts — {}\n\n", project.name);

    for &(id, title, query, found_summary) in &specs {
        let mut evidence = search_project(app.clone(), project_id.clone(), query.to_string())?;
        evidence.retain(valuable_evidence);
        evidence.truncate(100);
        let (status, confidence, summary) = match evidence.len() {
            0 => (
                "unknown",
                0,
                "No high-value readable static evidence was observed. This is not evidence of absence."
                    .to_string(),
            ),
            1..=2 => ("possible", 55, found_summary.to_string()),
            _ => ("inferred", 75, found_summary.to_string()),
        };
        let value = serde_json::json!({
            "id": id,
            "title": title,
            "status": status,
            "confidence": confidence,
            "summary": summary,
            "evidenceCount": evidence.len(),
            "evidence": evidence.clone(),
        });
        report.push_str(&format!(
            "## {title}\n\nStatus: **{status}** · Confidence: **{confidence}%** · Evidence: **{}**\n\n{summary}\n\n",
            evidence.len()
        ));
        excerpts.push_str(&format!("## {title}\n\n"));
        for item in evidence.iter().take(12) {
            let clean = item.excerpt.replace('\r', " ").replace('\n', " ");
            report.push_str(&format!("- `{}`:{} — {}\n", item.file, item.line, clean));
            excerpts.push_str(&format!(
                "### `{}`:{}\n\nMatched: `{}`\n\n```text\n{}\n```\n\n",
                item.file, item.line, item.matched, clean
            ));
        }
        report.push('\n');
        let category_name = format!("{id}.json");
        write_pack_file(
            &directory,
            &category_name,
            serde_json::to_vec_pretty(&value).map_err(|error| error.to_string())?,
            &mut files,
        )?;
        category_values.push(value);
    }

    let application = serde_json::json!({
        "projectId": project.id,
        "name": project.name,
        "artifact": project.apk_name,
        "createdAt": project.created_at,
        "package": project.metadata.package_name,
        "versionName": project.metadata.version_name,
        "versionCode": project.metadata.version_code,
        "minSdk": project.metadata.min_sdk,
        "targetSdk": project.metadata.target_sdk,
        "architectures": project.metadata.architectures,
        "permissions": project.metadata.permissions,
        "dexCount": project.metadata.dex_count,
        "nativeLibraries": project.metadata.native_libraries,
        "frameworkDetection": project.framework_detection,
        "analysisBoundary": "Static evidence only; runtime behavior is not verified"
    });
    let evidence_document = serde_json::json!({
        "schemaVersion": 1,
        "generatedAt": Utc::now().to_rfc3339(),
        "application": application.clone(),
        "categories": category_values,
        "scannerFindings": project.findings,
    });
    let prompt = format!(
        "# AI competitor comparison task\n\nYou are a senior mobile architect and competitive-technology analyst. Compare the competitor evidence below with our application baseline. Use only supplied evidence. Label every conclusion as Observed, Inferred, or Unknown. Missing static evidence is not proof of absence. Preserve file and line citations. Dynamic behavior is unverified unless explicitly supplied.\n\n## Required comparison table\n\n| Competitor | Platform | SDK / Tech | Backend | Printer tech | Interesting solutions | What we can adopt | Effort |\n|---|---|---|---|---|---|---|---|\n\nAfter the table provide: executive summary; per-competitor architecture, backend, networking, printing, documents/performance, monetization and UX analysis; quick wins; medium-term improvements; architectural investments; solutions not worth adopting; risks; and evidence gaps. Effort must be Quick win, Medium, Major architectural change, or Not recommended.\n\n## Our application baseline\n\n```json\n{}\n```\n\n## Competitor evidence report\n\n{}\n\n## Additional competitors\n\nAppend other AppInspector `report.md` files below before asking the AI to produce a multi-competitor comparison.\n",
        String::from_utf8_lossy(&profile_bytes),
        report
    );

    write_pack_file(
        &directory,
        "application.json",
        serde_json::to_vec_pretty(&application).map_err(|error| error.to_string())?,
        &mut files,
    )?;
    write_pack_file(
        &directory,
        "our-app-profile.json",
        &profile_bytes,
        &mut files,
    )?;
    write_pack_file(
        &directory,
        "evidence.json",
        serde_json::to_vec_pretty(&evidence_document).map_err(|error| error.to_string())?,
        &mut files,
    )?;
    write_pack_file(&directory, "report.md", report, &mut files)?;
    write_pack_file(&directory, "comparison-prompt.md", prompt, &mut files)?;
    write_pack_file(
        &directory,
        "evidence/selected-source-excerpts.md",
        excerpts,
        &mut files,
    )?;
    Ok(AiEvidencePackResult {
        path: directory.display().to_string(),
        files,
    })
}

#[tauri::command]
pub fn tool_status() -> std::collections::HashMap<String, String> {
    let mut status: std::collections::HashMap<String, String> = tools()
        .into_iter()
        .map(|t| {
            let name = t.name().into();
            let value = t.version().unwrap_or_else(|_| "Not installed".into());
            (name, value)
        })
        .collect();
    status.insert(
        "ghidra".into(),
        analysis::flutter::ghidra_path()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "Not installed (optional)".into()),
    );
    status.insert(
        "reflutter".into(),
        "Unsupported by static-analysis policy".into(),
    );
    status
}
