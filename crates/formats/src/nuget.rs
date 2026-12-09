//! NuGet packages (`.nupkg`): the `.nuspec` manifest and an inventory of the ZIP's members with the
//! role each folder convention gives it. Nothing is installed, restored or resolved.

use crate::{FormatError, xml_lite, zip};
use serde::Serialize;

/// Largest manifest read.
const MAX_MANIFEST: u64 = 4 << 20;
/// Most ZIP members listed.
pub const MAX_MEMBERS: usize = 100_000;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Dependency {
    pub id: String,
    /// The version range exactly as written (NuGet interval notation or a bare minimum).
    pub version_range: Option<String>,
    pub include: Option<String>,
    pub exclude: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DependencyGroup {
    /// `None` for dependencies written outside a group (they apply to every framework).
    pub target_framework: Option<String>,
    pub dependencies: Vec<Dependency>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct License {
    /// `expression` or `file` (the `type` attribute), or `url` for the older `licenseUrl` field.
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Repository {
    pub kind: Option<String>,
    pub url: Option<String>,
    pub branch: Option<String>,
    pub commit: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Manifest {
    pub member: String,
    pub id: Option<String>,
    pub version: Option<String>,
    pub title: Option<String>,
    pub authors: Option<String>,
    pub owners: Option<String>,
    pub description: Option<String>,
    pub copyright: Option<String>,
    pub tags: Option<String>,
    pub license: Option<License>,
    pub license_url: Option<String>,
    pub project_url: Option<String>,
    pub repository: Option<Repository>,
    pub require_license_acceptance: Option<bool>,
    pub min_client_version: Option<String>,
    pub dependency_groups: Vec<DependencyGroup>,
    /// `(assembly, target framework)` from `frameworkAssemblies`: .NET Framework GAC references.
    pub framework_assemblies: Vec<(String, Option<String>)>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Member {
    pub name: String,
    pub size: u64,
    pub compressed_size: u64,
    pub encrypted: bool,
    /// What the folder convention says this member is for.
    pub role: &'static str,
    /// The target framework the folder names, as written (`net8.0`, `netstandard2.0`).
    pub target_framework: Option<String>,
    /// For `runtimes/<rid>/...` members.
    pub runtime_identifier: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FrameworkAssemblies {
    pub target_framework: String,
    pub assemblies: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub manifest: Option<Manifest>,
    /// Why the manifest is missing, ambiguous or only partly readable. The inventory is still given.
    pub manifest_issues: Vec<String>,
    pub members: Vec<Member>,
    /// Assemblies under `lib/<tfm>/` and `runtimes/<rid>/lib/<tfm>/`, grouped by framework.
    pub library_assemblies: Vec<FrameworkAssemblies>,
    pub members_truncated: bool,
}

/// Role and framework of a member from its path.
pub fn classify(name: &str) -> (&'static str, Option<String>, Option<String>) {
    let lower = name.to_ascii_lowercase();
    let parts: Vec<&str> = name.split('/').collect();
    let first = lower.split('/').next().unwrap_or("");
    let tfm_of = |i: usize| parts.get(i).filter(|_| parts.len() > i + 1).map(|s| (*s).to_string());
    match first {
        "lib" => ("library", tfm_of(1), None),
        "ref" => ("reference-assembly", tfm_of(1), None),
        "runtimes" => {
            let rid = parts.get(1).filter(|_| parts.len() > 2).map(|s| (*s).to_string());
            match parts.get(2).map(|s| s.to_ascii_lowercase()).as_deref() {
                Some("lib") => ("runtime-library", tfm_of(3), rid),
                Some("native") => ("runtime-native", None, rid),
                _ => ("runtime-other", None, rid),
            }
        }
        "build" => ("msbuild-props-targets", None, None),
        "buildtransitive" => ("msbuild-transitive", None, None),
        "buildmultitargeting" => ("msbuild-multitargeting", None, None),
        "content" => ("content", None, None),
        "contentfiles" => ("content-files", None, None),
        "tools" => ("tools", None, None),
        "analyzers" => ("analyzer", None, None),
        "_rels" | "package" => ("package-metadata", None, None),
        "[content_types].xml" => ("package-metadata", None, None),
        ".signature.p7s" => ("signature", None, None),
        _ if !lower.contains('/') && lower.ends_with(".nuspec") => ("manifest", None, None),
        _ if !lower.contains('/') => ("root-file", None, None),
        _ => ("other", None, None),
    }
}

fn is_assembly(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    l.ends_with(".dll") || l.ends_with(".exe") || l.ends_with(".winmd")
}

fn parse_manifest(member: &str, xml: &str, issues: &mut Vec<String>) -> Option<Manifest> {
    let root = match xml_lite::parse(xml) {
        Ok(r) => r,
        Err(e) => {
            issues.push(format!("{member} isn't well-formed XML: {e}"));
            return None;
        }
    };
    if root.name != "package" {
        issues.push(format!("{member}: the root element is <{}>, not <package>", root.name));
        return None;
    }
    let Some(meta) = root.child("metadata") else {
        issues.push(format!("{member} has no <metadata> element"));
        return None;
    };
    let dep = |d: &xml_lite::Node| {
        d.attr("id").map(|id| Dependency {
            id: id.to_string(),
            version_range: d.attr("version").map(str::to_string),
            include: d.attr("include").map(str::to_string),
            exclude: d.attr("exclude").map(str::to_string),
        })
    };
    let mut groups = Vec::new();
    if let Some(deps) = meta.child("dependencies") {
        let loose: Vec<Dependency> = deps.children_named("dependency").filter_map(dep).collect();
        if !loose.is_empty() {
            groups.push(DependencyGroup { target_framework: None, dependencies: loose });
        }
        for g in deps.children_named("group") {
            groups.push(DependencyGroup {
                target_framework: g.attr("targetFramework").map(str::to_string),
                dependencies: g.children_named("dependency").filter_map(dep).collect(),
            });
        }
    }
    let license = meta
        .child("license")
        .map(|l| License { kind: l.attr("type").unwrap_or("expression").to_string(), value: l.text.trim().to_string() })
        .or_else(|| meta.child_text("licenseUrl").map(|u| License { kind: "url".into(), value: u }));
    let repository = meta.child("repository").map(|r| Repository {
        kind: r.attr("type").map(str::to_string),
        url: r.attr("url").map(str::to_string),
        branch: r.attr("branch").map(str::to_string),
        commit: r.attr("commit").map(str::to_string),
    });
    let mut framework_assemblies = Vec::new();
    if let Some(f) = meta.child("frameworkAssemblies") {
        for a in f.children_named("frameworkAssembly") {
            if let Some(n) = a.attr("assemblyName") {
                framework_assemblies.push((n.to_string(), a.attr("targetFramework").map(str::to_string)));
            }
        }
    }
    let m = Manifest {
        member: member.to_string(),
        id: meta.child_text("id"),
        version: meta.child_text("version"),
        title: meta.child_text("title"),
        authors: meta.child_text("authors"),
        owners: meta.child_text("owners"),
        description: meta.child_text("description"),
        copyright: meta.child_text("copyright"),
        tags: meta.child_text("tags"),
        license_url: meta.child_text("licenseUrl"),
        project_url: meta.child_text("projectUrl"),
        require_license_acceptance: meta.child_text("requireLicenseAcceptance").map(|v| v.eq_ignore_ascii_case("true")),
        min_client_version: meta.attr("minClientVersion").map(str::to_string),
        license,
        repository,
        dependency_groups: groups,
        framework_assemblies,
    };
    for (field, value) in [("id", &m.id), ("version", &m.version), ("authors", &m.authors), ("description", &m.description)] {
        if value.is_none() {
            issues.push(format!("{member} has no <{field}>"));
        }
    }
    Some(m)
}

/// Read a `.nupkg`.
pub fn inspect(data: &[u8]) -> Result<Report, FormatError> {
    if !zip::looks_like_zip(data) {
        return Err(FormatError::Malformed("not a ZIP archive".into()));
    }
    let z = zip::parse(data, MAX_MEMBERS + 1).map_err(|e| FormatError::Malformed(e.to_string()))?;
    let mut members = Vec::new();
    let mut by_tfm: Vec<FrameworkAssemblies> = Vec::new();
    let mut issues = Vec::new();
    let mut manifests: Vec<&zip::ZipEntry> = Vec::new();
    for e in z.entries.iter().filter(|e| !e.is_dir).take(MAX_MEMBERS) {
        let (role, tfm, rid) = classify(&e.name);
        if role == "manifest" {
            manifests.push(e);
        }
        if matches!(role, "library" | "runtime-library") && is_assembly(&e.name) {
            let key = tfm.clone().unwrap_or_else(|| "(no framework folder)".into());
            match by_tfm.iter_mut().find(|g| g.target_framework == key) {
                Some(g) => g.assemblies.push(e.name.clone()),
                None => by_tfm.push(FrameworkAssemblies { target_framework: key, assemblies: vec![e.name.clone()] }),
            }
        }
        members.push(Member {
            name: e.name.clone(),
            size: e.uncompressed_size,
            compressed_size: e.compressed_size,
            encrypted: e.encrypted,
            role,
            target_framework: tfm,
            runtime_identifier: rid,
        });
    }
    let members_truncated = z.entries.iter().filter(|e| !e.is_dir).count() > MAX_MEMBERS;
    let mut manifest = None;
    match manifests.as_slice() {
        [] => issues.push("The package has no .nuspec at its root".into()),
        [one, rest @ ..] => {
            if !rest.is_empty() {
                issues.push(format!("{} .nuspec files sit at the root; reading {}", rest.len() + 1, one.name));
            }
            if one.encrypted {
                issues.push(format!("{} is encrypted and was not read", one.name));
            } else {
                match zip::read_entry(data, one, MAX_MANIFEST) {
                    Ok(bytes) => manifest = parse_manifest(&one.name, &String::from_utf8_lossy(&bytes), &mut issues),
                    Err(e) => issues.push(format!("{} couldn't be read: {e}", one.name)),
                }
            }
        }
    }
    Ok(Report { manifest, manifest_issues: issues, members, library_assemblies: by_tfm, members_truncated })
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_testkit::electron::zip_stored;

    const NUSPEC: &str = r#"<?xml version="1.0"?><package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata minClientVersion="3.3">
<id>Acme.Widgets</id><version>2.1.0-beta</version><authors>Ann, Bo</authors><description>Widgets</description>
<license type="expression">MIT</license><repository type="git" url="https://example.invalid/acme.git" commit="abc"/>
<dependencies><group targetFramework="net8.0"><dependency id="Newtonsoft.Json" version="[13.0.1,)"/></group><group targetFramework="netstandard2.0"/></dependencies>
</metadata></package>"#;

    fn sample() -> Vec<u8> {
        zip_stored(&[
            ("Acme.Widgets.nuspec", NUSPEC.as_bytes()),
            ("lib/net8.0/Acme.Widgets.dll", b"MZ"),
            ("lib/netstandard2.0/Acme.Widgets.dll", b"MZ"),
            ("lib/netstandard2.0/Acme.Widgets.xml", b"<doc/>"),
            ("runtimes/win-x64/native/x.dll", b"MZ"),
            ("build/Acme.targets", b"<Project/>"),
        ])
    }

    #[test]
    fn manifest_fields_and_assemblies_per_framework() {
        let r = inspect(&sample()).unwrap();
        let m = r.manifest.unwrap();
        assert_eq!(m.id.as_deref(), Some("Acme.Widgets"));
        assert_eq!(m.license.unwrap().value, "MIT");
        assert_eq!(m.repository.unwrap().commit.as_deref(), Some("abc"));
        assert_eq!(m.dependency_groups.len(), 2);
        assert_eq!(m.dependency_groups[0].dependencies[0].version_range.as_deref(), Some("[13.0.1,)"));
        assert!(m.dependency_groups[1].dependencies.is_empty());
        assert!(r.manifest_issues.is_empty());
        // One assembly per framework folder; the .xml doc file and the native library are not assemblies of lib/.
        assert_eq!(r.library_assemblies.len(), 2);
        assert!(r.library_assemblies.iter().all(|g| g.assemblies.len() == 1));
        assert!(r.members.iter().any(|m| m.role == "runtime-native" && m.runtime_identifier.as_deref() == Some("win-x64")));
    }

    #[test]
    fn a_missing_or_broken_manifest_keeps_the_inventory() {
        let r = inspect(&zip_stored(&[("lib/net8.0/a.dll", b"MZ")])).unwrap();
        assert!(r.manifest.is_none());
        assert!(!r.manifest_issues.is_empty());
        assert_eq!(r.members.len(), 1);
        let r = inspect(&zip_stored(&[("a.nuspec", b"<package><metadata>"), ("lib/net8.0/a.dll", b"MZ")])).unwrap();
        assert!(r.manifest.is_none());
        assert_eq!(r.members.len(), 2);
        assert!(inspect(b"not a zip").is_err());
    }
}
