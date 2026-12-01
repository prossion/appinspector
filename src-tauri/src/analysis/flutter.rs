use goblin::{
    elf::{header, section_header},
    Object,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use walkdir::WalkDir;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AotMetadata {
    format: &'static str,
    architecture: String,
    file_size: u64,
    sha256: String,
    is_stripped: bool,
    section_count: usize,
    executable_bytes: u64,
    symbol_count: usize,
    snapshot_symbols: Vec<String>,
    imported_libraries: Vec<String>,
    dart_package_references: Vec<String>,
    channel_candidates: Vec<String>,
    compiler_hints: Vec<String>,
    limitations: Vec<String>,
}

pub fn find_libapp(root: &Path) -> Option<PathBuf> {
    WalkDir::new(root.join("extracted/lib"))
        .into_iter()
        .filter_map(Result::ok)
        .find(|e| e.file_type().is_file() && e.file_name() == "libapp.so")
        .map(|e| e.into_path())
}

pub fn scan(root: &Path) -> Result<PathBuf, String> {
    let binary = find_libapp(root).ok_or("libapp.so not found")?;
    let file_size = fs::metadata(&binary).map_err(|e| e.to_string())?.len();
    if file_size > 512 * 1024 * 1024 {
        return Err("libapp.so exceeds the 512 MB in-process metadata limit; use optional Ghidra analysis instead".into());
    }
    let bytes = fs::read(&binary).map_err(|e| e.to_string())?;
    let Object::Elf(elf) = Object::parse(&bytes).map_err(|e| e.to_string())? else {
        return Err("libapp.so is not ELF".into());
    };
    let architecture = match elf.header.e_machine {
        header::EM_AARCH64 => "ARM64",
        header::EM_ARM => "ARM",
        header::EM_X86_64 => "x86_64",
        header::EM_386 => "x86",
        _ => "Unknown",
    }
    .into();
    let mut symbols = BTreeSet::new();
    for sym in &elf.syms {
        if let Some(name) = elf.strtab.get_at(sym.st_name) {
            if !name.is_empty() {
                symbols.insert(name.to_string());
            }
        }
    }
    for sym in &elf.dynsyms {
        if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
            if !name.is_empty() {
                symbols.insert(name.to_string());
            }
        }
    }
    let snapshot_symbols = symbols
        .iter()
        .filter(|s| {
            let x = s.to_ascii_lowercase();
            x.contains("dart") || x.contains("snapshot") || x.contains("isolate")
        })
        .take(200)
        .cloned()
        .collect();
    let (dart_package_references, channel_candidates, compiler_hints) =
        matching_ascii_evidence(&bytes, 8);
    let executable_bytes = elf
        .section_headers
        .iter()
        .filter(|s| s.sh_flags & u64::from(section_header::SHF_EXECINSTR) != 0)
        .map(|s| s.sh_size)
        .sum();
    let metadata=AotMetadata{format:"ELF",architecture,file_size:bytes.len()as u64,sha256:hex::encode(Sha256::digest(&bytes)),is_stripped:symbols.len()<20,section_count:elf.section_headers.len(),executable_bytes,symbol_count:symbols.len(),snapshot_symbols,imported_libraries:elf.libraries.iter().map(|s|s.to_string()).collect(),dart_package_references,channel_candidates,compiler_hints,limitations:vec!["Static metadata only; the binary is never executed.".into(),"AOT analysis cannot reconstruct original Dart source, comments, or local variable names.".into(),"Missing symbols may indicate a stripped release binary.".into()]};
    let out = root.join("analysis/flutter");
    fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    let path = out.join("aot-metadata.json");
    fs::write(
        &path,
        serde_json::to_vec_pretty(&metadata).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    Ok(path)
}
fn matching_ascii_evidence(bytes: &[u8], min: usize) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut packages = BTreeSet::new();
    let mut channels = BTreeSet::new();
    let mut hints = BTreeSet::new();
    let mut start = 0usize;
    let mut active = false;
    for (index, byte) in bytes.iter().enumerate() {
        if byte.is_ascii_graphic() || *byte == b' ' {
            if !active {
                start = index;
                active = true;
            }
        } else if active {
            record_ascii_candidate(
                &bytes[start..index],
                min,
                &mut packages,
                &mut channels,
                &mut hints,
            );
            active = false;
        }
    }
    if active {
        record_ascii_candidate(
            &bytes[start..],
            min,
            &mut packages,
            &mut channels,
            &mut hints,
        );
    }
    (
        packages.into_iter().collect(),
        channels.into_iter().collect(),
        hints.into_iter().collect(),
    )
}

fn record_ascii_candidate(
    bytes: &[u8],
    min: usize,
    packages: &mut BTreeSet<String>,
    channels: &mut BTreeSet<String>,
    hints: &mut BTreeSet<String>,
) {
    if bytes.len() < min {
        return;
    }
    let value: String = String::from_utf8_lossy(bytes).chars().take(500).collect();
    let lower = value.to_ascii_lowercase();
    if packages.len() < 300 && value.contains("package:") {
        packages.insert(value.clone());
    }
    if channels.len() < 300
        && (lower.contains("methodchannel")
            || lower.contains("eventchannel")
            || lower.contains("basicmessagechannel")
            || lower.contains("flutter/"))
    {
        channels.insert(value.clone());
    }
    if hints.len() < 50
        && (lower.contains("dart vm")
            || lower.contains("dart sdk")
            || lower.contains("flutter engine")
            || lower.contains("precompiled runtime"))
    {
        hints.insert(value);
    }
}

#[cfg(test)]
fn ascii_strings(bytes: &[u8], min: usize) -> Vec<String> {
    let mut out = vec![];
    let mut start = 0;
    let mut active = false;
    for (i, b) in bytes.iter().enumerate() {
        if b.is_ascii_graphic() || *b == b' ' {
            if !active {
                start = i;
                active = true
            }
        } else if active {
            if i - start >= min {
                out.push(String::from_utf8_lossy(&bytes[start..i]).into())
            }
            active = false
        }
    }
    out
}

#[cfg(test)]
fn unique_matching<F: Fn(&str) -> bool>(
    strings: &[String],
    predicate: F,
    limit: usize,
) -> Vec<String> {
    strings
        .iter()
        .filter(|s| predicate(s))
        .map(|s| s.chars().take(500).collect::<String>())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(limit)
        .collect()
}

pub fn ghidra_path() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("GHIDRA_HOME") {
        let p = PathBuf::from(home).join("support/analyzeHeadless");
        if p.is_file() {
            return Some(p);
        }
    }
    for p in [
        "/opt/homebrew/bin/analyzeHeadless",
        "/usr/local/bin/analyzeHeadless",
        "/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless",
        "/usr/local/opt/ghidra/libexec/support/analyzeHeadless",
        "/Applications/Ghidra.app/Contents/Resources/ghidra/support/analyzeHeadless",
    ] {
        let p = PathBuf::from(p);
        if p.is_file() {
            return Some(p);
        }
    }
    if Command::new("analyzeHeadless")
        .arg("-help")
        .output()
        .is_ok()
    {
        Some("analyzeHeadless".into())
    } else {
        None
    }
}

pub fn run_ghidra(root: &Path) -> Result<PathBuf, String> {
    let tool = ghidra_path().ok_or("Ghidra analyzeHeadless is not installed")?;
    let binary = find_libapp(root).ok_or("libapp.so not found")?;
    let out = root.join("analysis/ghidra");
    let scripts = out.join("scripts");
    let project = out.join("project");
    fs::create_dir_all(&scripts).map_err(|e| e.to_string())?;
    fs::create_dir_all(&project).map_err(|e| e.to_string())?;
    fs::write(
        scripts.join("ExportDecompiled.java"),
        include_str!("../../ghidra/ExportDecompiled.java"),
    )
    .map_err(|e| e.to_string())?;
    let export = out.join("libapp.decompiled.c");
    let mut command = Command::new(tool);
    let homebrew_jdk = Path::new("/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home");
    if homebrew_jdk.is_dir() {
        command.env("JAVA_HOME", homebrew_jdk);
    }
    let log = File::create(out.join("ghidra.log")).map_err(|e| e.to_string())?;
    let error_log = log.try_clone().map_err(|e| e.to_string())?;
    let status = command
        .env("GHIDRA_HEADLESS_MAXMEM", "4G")
        .arg(&project)
        .arg("appinspector-libapp")
        .arg("-import")
        .arg(&binary)
        .arg("-overwrite")
        .args(["-analysisTimeoutPerFile", "600", "-scriptPath"])
        .arg(&scripts)
        .args(["-postScript", "ExportDecompiled.java"])
        .arg(&export)
        .arg("-deleteProject")
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(error_log))
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() {
        Ok(export)
    } else {
        Err("Ghidra analysis failed; see analysis/ghidra/ghidra.log".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extracts_ascii_evidence_without_binary_noise() {
        let strings = ascii_strings(
            b"\0short\0package:example_plugin\0flutter/example/channel\0",
            8,
        );
        assert_eq!(
            strings,
            vec!["package:example_plugin", "flutter/example/channel"]
        );
    }
    #[test]
    fn matching_evidence_is_sorted_and_deduplicated() {
        let input = vec!["package:z".into(), "package:a".into(), "package:z".into()];
        assert_eq!(
            unique_matching(&input, |s| s.starts_with("package:"), 10),
            vec!["package:a", "package:z"]
        );
    }
}
