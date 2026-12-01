use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    pub file: String,
    pub line: Option<usize>,
    pub excerpt: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub confidence: u8,
    pub evidence: Vec<Evidence>,
    pub category: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameworkDetection {
    pub framework: String,
    pub confidence: u8,
    pub evidence: Vec<Evidence>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApkMetadata {
    pub package_name: String,
    pub version_name: String,
    pub version_code: String,
    pub min_sdk: String,
    pub target_sdk: String,
    pub size: u64,
    pub dex_count: usize,
    pub architectures: Vec<String>,
    pub permissions: Vec<String>,
    pub native_libraries: usize,
    pub signature: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileNode {
    pub name: String,
    pub path: String,
    pub kind: String,
    pub size: Option<u64>,
    pub children: Option<Vec<FileNode>>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Project {
    pub id: String,
    pub name: String,
    pub apk_name: String,
    pub created_at: String,
    pub updated_at: String,
    pub status: String,
    pub framework: Option<String>,
    pub finding_count: usize,
    pub workspace_path: String,
    pub metadata: ApkMetadata,
    pub framework_detection: FrameworkDetection,
    pub findings: Vec<Finding>,
    pub files: Vec<FileNode>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectSummary {
    pub id: String,
    pub name: String,
    pub apk_name: String,
    pub created_at: String,
    pub updated_at: String,
    pub status: String,
    pub framework: Option<String>,
    pub finding_count: usize,
    pub workspace_path: String,
}
impl From<&Project> for ProjectSummary {
    fn from(p: &Project) -> Self {
        Self {
            id: p.id.clone(),
            name: p.name.clone(),
            apk_name: p.apk_name.clone(),
            created_at: p.created_at.clone(),
            updated_at: p.updated_at.clone(),
            status: p.status.clone(),
            framework: p.framework.clone(),
            finding_count: p.finding_count,
            workspace_path: p.workspace_path.clone(),
        }
    }
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgressEvent {
    pub project_id: String,
    pub stage: String,
    pub progress: u8,
    pub message: String,
    pub state: String,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchResult {
    pub file: String,
    pub line: usize,
    pub excerpt: String,
    pub matched: String,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AiEvidencePackResult {
    pub path: String,
    pub files: Vec<String>,
}
