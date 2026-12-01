mod analysis;
mod commands;
mod models;
mod scanners;
mod utils;
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .invoke_handler(tauri::generate_handler![
            commands::analyze_apk,
            commands::list_projects,
            commands::open_project,
            commands::delete_project,
            commands::read_source_file,
            commands::search_project,
            commands::export_ai_evidence_pack,
            commands::tool_status
        ])
        .run(tauri::generate_context!())
        .expect("failed to run AppInspector")
}
