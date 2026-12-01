use crate::models::FileNode;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{BufReader, Read},
    path::{Path, PathBuf},
};

pub fn hash_file(path: &Path) -> Result<String, String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    let mut reader = BufReader::with_capacity(1024 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let read = reader.read(&mut buffer).map_err(|e| e.to_string())?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}
pub fn workspace_root(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    use tauri::Manager;
    let root = app
        .path()
        .app_data_dir()
        .map_err(|e| e.to_string())?
        .join("workspace");
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    Ok(root)
}
pub fn safe_join(root: &Path, relative: &str) -> Result<PathBuf, String> {
    let candidate = root.join(relative);
    let canonical_root = root.canonicalize().map_err(|e| e.to_string())?;
    let canonical = candidate.canonicalize().map_err(|e| e.to_string())?;
    if !canonical.starts_with(canonical_root) {
        return Err("Path escapes project workspace".into());
    }
    Ok(canonical)
}
pub fn file_tree(root: &Path) -> Vec<FileNode> {
    const MAX_TREE_NODES: usize = 100_000;
    fn visit(dir: &Path, base: &Path, remaining: &mut usize) -> Vec<FileNode> {
        let mut out = vec![];
        if let Ok(entries) = fs::read_dir(dir) {
            for e in entries.flatten() {
                if *remaining == 0 {
                    break;
                }
                *remaining -= 1;
                let p = e.path();
                let rel = p
                    .strip_prefix(base)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                let meta = e.metadata().ok();
                let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
                out.push(FileNode {
                    name: e.file_name().to_string_lossy().into(),
                    path: rel,
                    kind: if is_dir { "directory" } else { "file" }.into(),
                    size: meta.as_ref().filter(|m| m.is_file()).map(|m| m.len()),
                    children: is_dir.then(|| visit(&p, base, remaining)),
                });
            }
        }
        out.sort_by_key(|n| (n.kind != "directory", n.name.to_lowercase()));
        out
    }
    let mut remaining = MAX_TREE_NODES;
    visit(root, root, &mut remaining)
}
