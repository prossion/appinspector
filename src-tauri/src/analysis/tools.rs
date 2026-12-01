use std::{
    fs::File,
    path::Path,
    process::{Command, Stdio},
};
pub trait AnalysisTool: Send + Sync {
    fn name(&self) -> &'static str;
    fn executable(&self) -> &'static str;
    fn output_dir(&self) -> &'static str;
    fn args(&self, apk: &Path, out: &Path) -> Vec<String>;
    fn executable_path(&self) -> std::path::PathBuf {
        let executable = std::path::PathBuf::from(self.executable());
        if Command::new(&executable).arg("--version").output().is_ok() {
            return executable;
        }
        for prefix in ["/opt/homebrew/bin", "/usr/local/bin"] {
            let candidate = std::path::Path::new(prefix).join(self.executable());
            if candidate.is_file() {
                return candidate;
            }
        }
        executable
    }
    fn version(&self) -> Result<String, String> {
        Command::new(self.executable_path())
            .arg("--version")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .map_err(|e| e.to_string())
    }
    fn run(&self, apk: &Path, root: &Path) -> Result<(), String> {
        let out = root.join(self.output_dir());
        std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
        let log = File::create(out.join("analysis.log")).map_err(|e| e.to_string())?;
        let error_log = log.try_clone().map_err(|e| e.to_string())?;
        let mut command = Command::new(self.executable_path());
        command
            .args(self.args(apk, &out))
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(error_log));
        match self.name() {
            // JADX otherwise defaults to 70% of physical RAM and can exhaust even
            // high-memory Macs when another IDE is open.
            "jadx" => {
                command.env("JADX_OPTS", "-Xmx4G -XX:ActiveProcessorCount=2");
            }
            "apktool" => {
                command.env("JAVA_TOOL_OPTIONS", "-Xmx2G -XX:ActiveProcessorCount=2");
            }
            _ => {}
        }
        let status = command.status().map_err(|e| e.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err(format!(
                "{} exited with {status}; see {}/analysis.log",
                self.name(),
                self.output_dir()
            ))
        }
    }
}
pub struct JadxTool;
impl AnalysisTool for JadxTool {
    fn name(&self) -> &'static str {
        "jadx"
    }
    fn executable(&self) -> &'static str {
        "jadx"
    }
    fn output_dir(&self) -> &'static str {
        "jadx"
    }
    fn args(&self, apk: &Path, out: &Path) -> Vec<String> {
        vec![
            "-j".into(),
            "2".into(),
            "-d".into(),
            out.display().to_string(),
            apk.display().to_string(),
        ]
    }
}
pub struct ApktoolTool;
impl AnalysisTool for ApktoolTool {
    fn name(&self) -> &'static str {
        "apktool"
    }
    fn executable(&self) -> &'static str {
        "apktool"
    }
    fn output_dir(&self) -> &'static str {
        "apktool"
    }
    fn args(&self, apk: &Path, out: &Path) -> Vec<String> {
        vec![
            "d".into(),
            "-j".into(),
            "2".into(),
            "-f".into(),
            "-o".into(),
            out.display().to_string(),
            apk.display().to_string(),
        ]
    }
}
pub fn tools() -> Vec<Box<dyn AnalysisTool>> {
    vec![Box::new(JadxTool), Box::new(ApktoolTool)]
}
