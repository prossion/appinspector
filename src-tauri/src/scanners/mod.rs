use crate::models::{Evidence, Finding};
use regex::Regex;
use std::collections::HashSet;
pub trait AnalysisScanner {
    fn scan(&self, artifacts: &[Artifact]) -> Vec<Finding>;
}
pub struct Artifact {
    pub path: String,
    pub text: String,
}
fn finding(
    title: &str,
    description: &str,
    category: &str,
    confidence: u8,
    evidence: Vec<Evidence>,
) -> Finding {
    Finding {
        id: uuid::Uuid::new_v4().to_string(),
        title: title.into(),
        description: description.into(),
        severity: "info".into(),
        confidence,
        evidence,
        category: category.into(),
    }
}
pub struct UrlScanner;
impl AnalysisScanner for UrlScanner {
    fn scan(&self, a: &[Artifact]) -> Vec<Finding> {
        let re = Regex::new(r#"(?i)\b(?:https?|wss?)://[^\s\"'<>]{4,}"#).unwrap();
        let ignored_hosts = [
            "schemas.android.com",
            "www.w3.org",
            "apache.org/licenses",
            "opensource.org/licenses",
            "creativecommons.org/licenses",
        ];
        let mut seen = HashSet::new();
        const MAX_URL_FINDINGS: usize = 2_000;
        let mut results = vec![];
        'artifacts: for artifact in a {
            let path = artifact.path.to_ascii_lowercase();
            if path.contains("/meta-inf/")
                || path.contains("license")
                || path.contains("notice")
                || path.contains("copyright")
            {
                continue;
            }
            for matched in re.find_iter(&artifact.text).take(30) {
                if results.len() >= MAX_URL_FINDINGS {
                    break 'artifacts;
                }
                let url = matched
                    .as_str()
                    .trim_end_matches(|c: char| ".,);]}".contains(c));
                let normalized = url.to_ascii_lowercase();
                if ignored_hosts.iter().any(|host| normalized.contains(host))
                    || !seen.insert(normalized.clone())
                {
                    continue;
                }
                let endpoint_type = if normalized.contains("firebase") {
                    "Storage"
                } else if ["sentry", "crashlytics"]
                    .iter()
                    .any(|x| normalized.contains(x))
                {
                    "Crash"
                } else if ["google-analytics", "mixpanel", "amplitude", "segment"]
                    .iter()
                    .any(|x| normalized.contains(x))
                {
                    "Analytics"
                } else if ["doubleclick", "admob", "adsystem"]
                    .iter()
                    .any(|x| normalized.contains(x))
                {
                    "Ads"
                } else {
                    "Unknown"
                };
                results.push(finding(
                    &format!("{endpoint_type} endpoint"),
                    "A runtime-relevant URL was found in an application artifact.",
                    "networking",
                    if endpoint_type == "Unknown" { 72 } else { 90 },
                    vec![Evidence {
                        file: artifact.path.clone(),
                        line: Some(artifact.text[..matched.start()].matches('\n').count() + 1),
                        excerpt: url.into(),
                    }],
                ));
            }
        }
        results
    }
}
pub struct SdkScanner;
impl AnalysisScanner for SdkScanner {
    fn scan(&self, a: &[Artifact]) -> Vec<Finding> {
        let rules = [
            ("Firebase", "com.google.firebase"),
            ("Sentry", "io.sentry"),
            ("RevenueCat", "com.revenuecat"),
            ("AppsFlyer", "com.appsflyer"),
            ("Stripe", "com.stripe"),
            ("OneSignal", "com.onesignal"),
            ("Amplitude", "com.amplitude"),
        ];
        rules
            .iter()
            .filter_map(|(name, needle)| {
                a.iter().find(|x| x.text.contains(needle)).map(|x| {
                    finding(
                        &format!("{name} SDK"),
                        "Rule-based package signature detected.",
                        "sdk",
                        88,
                        vec![Evidence {
                            file: x.path.clone(),
                            line: None,
                            excerpt: (*needle).into(),
                        }],
                    )
                })
            })
            .collect()
    }
}
pub struct PermissionScanner;
impl AnalysisScanner for PermissionScanner {
    fn scan(&self, a: &[Artifact]) -> Vec<Finding> {
        a.iter()
            .filter(|x| x.path.ends_with("AndroidManifest.xml"))
            .filter_map(|x| {
                x.text.contains("android.permission").then(|| {
                    finding(
                        "Android permissions declared",
                        "The manifest contains Android permission declarations.",
                        "permissions",
                        95,
                        vec![Evidence {
                            file: x.path.clone(),
                            line: None,
                            excerpt: "android.permission".into(),
                        }],
                    )
                })
            })
            .collect()
    }
}
pub struct FlutterPluginScanner;
impl AnalysisScanner for FlutterPluginScanner {
    fn scan(&self, artifacts: &[Artifact]) -> Vec<Finding> {
        let re =
            Regex::new(r#"Error registering plugin ([a-zA-Z0-9_+.-]+),\s*([^\"\\]+)"#).unwrap();
        let mut seen = HashSet::new();
        let mut findings = vec![];
        for artifact in artifacts
            .iter()
            .filter(|a| a.path.contains("GeneratedPluginRegistrant"))
        {
            for capture in re.captures_iter(&artifact.text) {
                let Some(name) = capture.get(1).map(|m| m.as_str()) else {
                    continue;
                };
                if !seen.insert(name.to_string()) {
                    continue;
                }
                let class_name = capture.get(2).map(|m| m.as_str()).unwrap_or("unknown");
                let start = capture.get(0).map(|m| m.start()).unwrap_or(0);
                findings.push(finding(
                    &format!("Flutter plugin: {name}"),
                    "A native Flutter plugin registration was recovered from GeneratedPluginRegistrant.",
                    "flutter_plugin",
                    98,
                    vec![Evidence { file:artifact.path.clone(), line:Some(artifact.text[..start].matches('\n').count()+1), excerpt:class_name.into() }],
                ));
            }
        }
        findings
    }
}
pub struct PrinterScanner;
impl AnalysisScanner for PrinterScanner {
    fn scan(&self, a: &[Artifact]) -> Vec<Finding> {
        let rules = [
            ("IPP printing", &["_ipp._tcp", "port 631", "ipp://"][..]),
            ("Raw socket printing", &["9100", "ESC/POS", "escpos"][..]),
            (
                "Bluetooth printing",
                &["BluetoothGatt", "BLUETOOTH_CONNECT"][..],
            ),
            ("Zebra printing", &["ZPL", "com.zebra.sdk"][..]),
        ];
        rules
            .iter()
            .filter_map(|(name, needles)| {
                let evidence: Vec<_> = a
                    .iter()
                    .flat_map(|x| {
                        needles
                            .iter()
                            .filter(|n| x.text.contains(**n))
                            .map(|n| Evidence {
                                file: x.path.clone(),
                                line: None,
                                excerpt: (*n).to_string(),
                            })
                    })
                    .take(4)
                    .collect();
                (!evidence.is_empty()).then(|| {
                    finding(
                        name,
                        "Printing protocol or vendor evidence detected.",
                        "printing",
                        if evidence.len() > 1 { 90 } else { 65 },
                        evidence,
                    )
                })
            })
            .collect()
    }
}
pub fn run_all(a: &[Artifact]) -> Vec<Finding> {
    [
        Box::new(UrlScanner) as Box<dyn AnalysisScanner>,
        Box::new(SdkScanner),
        Box::new(PermissionScanner),
        Box::new(FlutterPluginScanner),
        Box::new(PrinterScanner),
    ]
    .into_iter()
    .flat_map(|s| s.scan(a))
    .collect()
}
