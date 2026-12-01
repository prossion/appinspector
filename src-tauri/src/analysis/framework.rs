use crate::models::{Evidence, FrameworkDetection};
pub fn detect(names: &[String]) -> FrameworkDetection {
    let rules: [(&str, &[&str]); 6] = [
        ("flutter", &["libflutter.so", "flutter_assets"]),
        (
            "react_native",
            &["libreactnativejni.so", "index.android.bundle"],
        ),
        ("unity", &["libunity.so", "assets/bin/Data"]),
        ("cordova", &["assets/www/cordova.js"]),
        ("xamarin", &["assemblies/", "libmonodroid.so"]),
        ("native_android", &["classes.dex", "AndroidManifest.xml"]),
    ];
    for (framework, markers) in rules {
        let hits: Vec<_> = markers
            .iter()
            .filter_map(|m| {
                names.iter().find(|n| n.contains(m)).map(|n| Evidence {
                    file: n.clone(),
                    line: None,
                    excerpt: format!("Package contains {m}"),
                })
            })
            .collect();
        if !hits.is_empty() {
            let confidence = if framework == "native_android" {
                55
            } else {
                (55 + hits.len() * 20).min(98) as u8
            };
            return FrameworkDetection {
                framework: framework.into(),
                confidence,
                evidence: hits,
            };
        }
    }
    FrameworkDetection {
        framework: "unknown".into(),
        confidence: 20,
        evidence: vec![],
    }
}
