pub mod flutter;
pub mod framework;
pub mod tools;

use crate::{models::ApkMetadata, scanners::Artifact};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use walkdir::WalkDir;
use zip::ZipArchive;

pub struct PackageIndex {
    pub names: Vec<String>,
    pub metadata: ApkMetadata,
}

pub fn index_apk(path: &Path) -> Result<PackageIndex, String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    let mut zip = ZipArchive::new(file).map_err(|e| format!("Invalid APK/ZIP: {e}"))?;
    let (mut names, mut architectures) = (vec![], vec![]);
    let (mut dex_count, mut native_libraries) = (0, 0);
    for i in 0..zip.len() {
        let entry = zip.by_index(i).map_err(|e| e.to_string())?;
        let name = entry.name().to_string();
        if name.ends_with(".dex") {
            dex_count += 1;
        }
        if name.ends_with(".so") {
            native_libraries += 1;
            if let Some(abi) = name.strip_prefix("lib/").and_then(|x| x.split('/').next()) {
                if !architectures.iter().any(|x| x == abi) {
                    architectures.push(abi.into());
                }
            }
        }
        names.push(name);
    }
    let size = fs::metadata(path).map_err(|e| e.to_string())?.len();
    let signature = crate::utils::hash_file(path)
        .ok()
        .map(|h| format!("SHA-256 {h}"));
    Ok(PackageIndex {
        names,
        metadata: ApkMetadata {
            package_name: "Unknown (Apktool not installed)".into(),
            version_name: "Unknown".into(),
            version_code: "Unknown".into(),
            min_sdk: "Unknown".into(),
            target_sdk: "Unknown".into(),
            size,
            dex_count,
            architectures,
            permissions: vec![],
            native_libraries,
            signature,
        },
    })
}

/// Safe fallback extraction: no external tool is required to browse packaged files.
pub fn extract_apk(path: &Path, output: &Path) -> Result<(), String> {
    fs::create_dir_all(output).map_err(|e| e.to_string())?;
    let file = File::open(path).map_err(|e| e.to_string())?;
    let mut zip = ZipArchive::new(file).map_err(|e| format!("Invalid APK/ZIP: {e}"))?;
    if zip.len() > 100_000 {
        return Err("Archive contains too many entries".into());
    }
    let mut total_extracted = 0u64;
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(|e| e.to_string())?;
        let Some(relative) = entry.enclosed_name() else {
            continue;
        };
        if entry.size() > 256 * 1024 * 1024 {
            continue;
        }
        total_extracted = total_extracted.saturating_add(entry.size());
        if total_extracted > 4 * 1024 * 1024 * 1024 {
            return Err("Archive expands beyond the 4 GB safety limit".into());
        }
        let destination = output.join(relative);
        if entry.is_dir() {
            fs::create_dir_all(&destination).map_err(|e| e.to_string())?;
            continue;
        }
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut target = File::create(destination).map_err(|e| e.to_string())?;
        std::io::copy(&mut entry, &mut target).map_err(|e| e.to_string())?;
        target.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn merge_index(target: &mut PackageIndex, other: PackageIndex, split_name: &str) {
    target.names.extend(
        other
            .names
            .into_iter()
            .map(|n| format!("{split_name}!/{n}")),
    );
    target.metadata.dex_count += other.metadata.dex_count;
    target.metadata.native_libraries += other.metadata.native_libraries;
    for abi in other.metadata.architectures {
        if !target.metadata.architectures.contains(&abi) {
            target.metadata.architectures.push(abi)
        }
    }
}

pub fn select_base_apk(apks: &[PathBuf]) -> Option<PathBuf> {
    apks.iter()
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("base.apk"))
        })
        .cloned()
        .or_else(|| {
            apks.iter()
                .filter(|p| {
                    let n = p
                        .file_name()
                        .and_then(|x| x.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    !n.starts_with("config.") && !n.contains("split_config")
                })
                .max_by_key(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
                .cloned()
        })
        .or_else(|| apks.first().cloned())
}

pub fn collect_text_artifacts(root: &Path) -> Vec<Artifact> {
    const TEXT: &[&str] = &[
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
        "js",
    ];
    const MAX_FILE_BYTES: u64 = 1_000_000;
    const MAX_TOTAL_BYTES: u64 = 192 * 1024 * 1024;
    const MAX_ARTIFACTS: usize = 25_000;
    let mut artifacts = Vec::new();
    let mut retained_bytes = 0u64;
    for entry in WalkDir::new(root).into_iter().filter_map(Result::ok) {
        if artifacts.len() >= MAX_ARTIFACTS || retained_bytes >= MAX_TOTAL_BYTES {
            break;
        }
        let path = entry.path();
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let size = metadata.len();
        if size == 0
            || size > MAX_FILE_BYTES
            || retained_bytes.saturating_add(size) > MAX_TOTAL_BYTES
        {
            continue;
        }
        let Some(extension) = path.extension().and_then(|value| value.to_str()) else {
            continue;
        };
        if !TEXT.contains(&extension.to_ascii_lowercase().as_str()) {
            continue;
        }
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        let Ok(relative) = path.strip_prefix(root) else {
            continue;
        };
        retained_bytes = retained_bytes.saturating_add(text.len() as u64);
        artifacts.push(Artifact {
            path: relative.to_string_lossy().replace('\\', "/"),
            text,
        });
    }
    artifacts
}

pub fn hydrate_metadata(root: &Path, metadata: &mut ApkMetadata) {
    let Ok(text) = fs::read_to_string(root.join("apktool/AndroidManifest.xml")) else {
        return;
    };
    let capture = |pattern: &str| {
        regex::Regex::new(pattern)
            .ok()?
            .captures(&text)?
            .get(1)
            .map(|m| m.as_str().to_string())
    };
    metadata.package_name =
        capture(r#"\bpackage="([^"]+)""#).unwrap_or_else(|| metadata.package_name.clone());
    metadata.version_name = capture(r#"android:versionName="([^"]+)""#)
        .unwrap_or_else(|| metadata.version_name.clone());
    metadata.version_code = capture(r#"android:versionCode="([^"]+)""#)
        .unwrap_or_else(|| metadata.version_code.clone());
    metadata.min_sdk =
        capture(r#"android:minSdkVersion="([^"]+)""#).unwrap_or_else(|| metadata.min_sdk.clone());
    metadata.target_sdk = capture(r#"android:targetSdkVersion="([^"]+)""#)
        .unwrap_or_else(|| metadata.target_sdk.clone());
    if let Ok(re) = regex::Regex::new(r#"uses-permission[^>]+android:name="([^"]+)""#) {
        metadata.permissions = re
            .captures_iter(&text)
            .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
            .collect();
    }
}

/// Reads package metadata and permissions with Android SDK's `aapt` when present.
/// This keeps essential metadata available without requiring Apktool.
pub fn hydrate_aapt_metadata(apk: &Path, metadata: &mut ApkMetadata) -> bool {
    let Some(aapt) = find_aapt() else {
        return false;
    };
    let Ok(output) = Command::new(aapt)
        .args(["dump", "badging"])
        .arg(apk)
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let capture = |pattern: &str| {
        regex::Regex::new(pattern)
            .ok()?
            .captures(&text)?
            .get(1)
            .map(|m| m.as_str().to_string())
    };
    metadata.package_name =
        capture(r#"package: name='([^']+)'"#).unwrap_or_else(|| metadata.package_name.clone());
    metadata.version_code =
        capture(r#"versionCode='([^']+)'"#).unwrap_or_else(|| metadata.version_code.clone());
    metadata.version_name =
        capture(r#"versionName='([^']*)'"#).unwrap_or_else(|| metadata.version_name.clone());
    metadata.min_sdk =
        capture(r#"sdkVersion:'([^']+)'"#).unwrap_or_else(|| metadata.min_sdk.clone());
    metadata.target_sdk =
        capture(r#"targetSdkVersion:'([^']+)'"#).unwrap_or_else(|| metadata.target_sdk.clone());
    if let Ok(re) = regex::Regex::new(r#"uses-permission(?:-sdk-\d+)?: name='([^']+)'"#) {
        metadata.permissions = re
            .captures_iter(&text)
            .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
            .collect();
        metadata.permissions.sort();
        metadata.permissions.dedup();
    }
    !metadata.package_name.starts_with("Unknown")
}

fn find_aapt() -> Option<PathBuf> {
    if Command::new("aapt").arg("version").output().is_ok() {
        return Some("aapt".into());
    }
    let mut roots = vec![];
    for key in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Some(value) = std::env::var_os(key) {
            roots.push(PathBuf::from(value));
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        roots.push(PathBuf::from(home).join("Library/Android/sdk"));
    }
    for root in roots {
        let build_tools = root.join("build-tools");
        let Ok(entries) = fs::read_dir(build_tools) else {
            continue;
        };
        let mut versions: Vec<_> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
        versions.sort();
        for version in versions.into_iter().rev() {
            let candidate = version.join("aapt");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

pub fn extract_flutter_artifacts(root: &Path) {
    const MAX_STRINGS_BYTES: u64 = 20 * 1024 * 1024;
    let binary = WalkDir::new(root.join("extracted/lib"))
        .into_iter()
        .filter_map(Result::ok)
        .find(|entry| entry.file_type().is_file() && entry.file_name() == "libapp.so")
        .map(|entry| entry.into_path());
    let Some(binary) = binary else { return };
    let analysis = root.join("analysis/flutter");
    if fs::create_dir_all(&analysis).is_err() {
        return;
    }
    let Ok(mut child) = Command::new("/usr/bin/strings")
        .arg(&binary)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    let Some(mut stdout) = child.stdout.take() else {
        return;
    };
    let Ok(mut report) = File::create(analysis.join("libapp.strings.txt")) else {
        return;
    };
    let header = format!("Flutter AOT string evidence\nSource: {}\nThis is extracted evidence, not reconstructed Dart source. Output is capped at 20 MB.\n\n", binary.strip_prefix(root).unwrap_or(&binary).display());
    if report.write_all(header.as_bytes()).is_err() {
        let _ = child.kill();
        return;
    }
    let copied =
        std::io::copy(&mut (&mut stdout).take(MAX_STRINGS_BYTES), &mut report).unwrap_or(0);
    if copied >= MAX_STRINGS_BYTES {
        let _ = child.kill();
    }
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selects_largest_non_configuration_apk_as_base() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("com.example.app.apk");
        let split = temp.path().join("config.arm64_v8a.apk");
        fs::write(&base, vec![0u8; 32]).unwrap();
        fs::write(&split, vec![0u8; 128]).unwrap();
        assert_eq!(select_base_apk(&[split, base.clone()]), Some(base));
    }
    #[test]
    fn explicit_base_apk_has_priority() {
        let paths = vec![PathBuf::from("feature.apk"), PathBuf::from("base.apk")];
        assert_eq!(select_base_apk(&paths), Some(PathBuf::from("base.apk")));
    }
}
