//! Package metadata read as written: NuGet packages (`.nuspec` and the folder layout) and Maven or
//! Gradle metadata (`pom.xml`, `pom.properties`, Gradle module JSON, inside JARs too). No package is
//! installed, no dependency resolved and no network used.

use super::native_common::{DEFAULT_LIMIT, page, params_json, spec};
use super::static_input::{self, format_err};
use super::static_report::{Report, finish, lim};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Confidence, Coverage, ToolError};
use craft_anything_formats::{maven, nuget};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub fn specs() -> Vec<ToolSpec> {
    vec![
        spec(
            "formats_nuget_package_show",
            "NuGet package",
            "Read a NuGet package (.nupkg, a ZIP): the .nuspec manifest (id, version, authors, description, licence, repository, dependency groups per target framework with their version ranges, framework assemblies) and an inventory of its members with the role each folder convention gives it (library, reference assembly, runtime-specific, build, content, tools, analyzers). Lists the assemblies under lib/ per target framework. A missing or malformed manifest still returns the inventory, with the reason. Members are paged with offset/limit. Built-in; nothing is installed or restored, and encrypted members are listed, never read.",
            "See what a NuGet package is, what it depends on and which assemblies it ships.",
            Toolset::Formats,
            Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            Requires::Nothing,
            schema_of::<PagedPath>,
            formats_nuget_package_show,
        ),
        spec(
            "formats_maven_metadata_show",
            "Maven and Gradle metadata",
            "Read Maven or Gradle package metadata as written: a pom.xml, a pom.properties, a Gradle module-metadata JSON (.module), or every such member of a JAR (META-INF/maven/**/pom.xml and pom.properties, a root .pom or .module). The kind is decided by content, not file name. A pom gives its coordinates (group, artifact, version, packaging; inherited from the parent entry when absent), parent, properties, modules, licences, and dependencies and dependencyManagement rows (scope, type, classifier, optional, exclusions, BOM imports), with ${property} placeholders replaced only when the document itself defines them; the rest are listed as unknowns. A Gradle module gives its variants, attributes, dependencies, constraints (requires, strictly, prefers, rejects) and files. The parent pom is not read and nothing is resolved. Built-in.",
            "See a library's coordinates and dependencies from its pom or Gradle metadata.",
            Toolset::Formats,
            Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            Requires::Nothing,
            schema_of::<PagedPath>,
            formats_maven_metadata_show,
        ),
    ]
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PagedPath {
    /// Absolute path of the file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    DEFAULT_LIMIT
}

fn formats_nuget_package_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: PagedPath = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), static_input::DEFAULT_MAX_BYTES)?;
    ctx.report(None, format!("Reading {} as a NuGet package", input.name));
    let r = nuget::inspect(&input.bytes).map_err(|e| format_err(e, "a NuGet package (a ZIP)"))?;
    ctx.cancel.check()?;
    let (members, coverage) = page(&r.members, p.offset, p.limit);
    let mut limitations = vec![
        lim("not_resolved", "Dependencies are read as written. No package source is contacted, so versions are ranges, not choices."),
        lim(
            "roles_from_folders",
            "A member's role comes from its folder name (the NuGet layout convention). Nothing checks that a library actually targets the framework its folder names.",
        ),
    ];
    for issue in &r.manifest_issues {
        limitations.push(lim("manifest_issue", issue.clone()));
    }
    if r.members_truncated {
        limitations.push(lim("members_truncated", "The package has more members than the reader's limit; later ones are not listed."));
    }
    if r.members.iter().any(|m| m.encrypted) {
        limitations.push(lim("encrypted_members", "Some members are encrypted. They are listed, never read."));
    }
    let summary = match &r.manifest {
        Some(m) => format!(
            "{} {}: {} dependency group(s), {} member(s) in {} framework folder(s) of assemblies.",
            m.id.as_deref().unwrap_or("(no id)"),
            m.version.as_deref().unwrap_or("(no version)"),
            m.dependency_groups.len(),
            r.members.len(),
            r.library_assemblies.len()
        ),
        None => format!("No readable manifest; {} member(s) listed.", r.members.len()),
    };
    finish(
        ctx,
        "formats_nuget_package_show",
        &input,
        params_json(&p),
        Report {
            result: json!({
                "sha256": input.subject.sha256,
                "manifest": r.manifest,
                "manifest_issues": r.manifest_issues,
                "library_assemblies": r.library_assemblies,
                "total_members": r.members.len(),
                "members": members,
            }),
            summary,
            confidence: if r.manifest.is_some() { Confidence::Observed } else { Confidence::Inferred },
            limitations,
            coverage,
        },
    )
}

fn formats_maven_metadata_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: PagedPath = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), 64 << 20)?;
    ctx.report(None, format!("Reading {} as Maven or Gradle metadata", input.name));
    let (found, problems) = maven::read_all(&input.bytes).map_err(|e| format_err(e, "a pom.xml, pom.properties, Gradle module JSON or a JAR holding them"))?;
    ctx.cancel.check()?;
    if found.is_empty() && !problems.is_empty() {
        return Err(ToolError::unsupported(format!("No metadata member could be read: {}", problems.join("; "))));
    }
    if found.is_empty() {
        return Err(ToolError::unsupported(format!("{} holds no pom.xml, pom.properties or Gradle module metadata", input.name)));
    }
    let (docs, coverage) = page(&found, p.offset, p.limit);
    let mut unknown_count = 0usize;
    let mut dependency_count = 0usize;
    for f in &found {
        match &f.document {
            maven::Document::Pom(pom) => {
                unknown_count += pom.unknowns.len();
                dependency_count += pom.dependencies.len();
            }
            maven::Document::GradleModule(m) => dependency_count += m.variants.iter().map(|v| v.dependencies.len()).sum::<usize>(),
            maven::Document::PomProperties(_) => {}
        }
    }
    let mut limitations = vec![
        lim(
            "not_resolved",
            "Nothing is resolved: no parent pom, BOM or repository is read, so inherited values and ${...} placeholders the document doesn't define stay unknown.",
        ),
        lim(
            "unknowns_listed",
            "Each pom lists what it can't answer under `unknowns`. An absent scope means the file says nothing; Maven's default is compile.",
        ),
    ];
    for pr in &problems {
        limitations.push(lim("member_unreadable", pr.clone()));
    }
    let summary = format!("{} metadata document(s), {dependency_count} dependency row(s), {unknown_count} unknown(s).", found.len());
    finish(
        ctx,
        "formats_maven_metadata_show",
        &input,
        params_json(&p),
        Report {
            result: json!({"sha256": input.subject.sha256, "total_documents": found.len(), "documents": docs, "unreadable": problems}),
            summary,
            confidence: Confidence::Observed,
            limitations,
            coverage: if problems.is_empty() { coverage } else { Coverage { status: craft_anything_evidence::CoverageStatus::Partial, ..coverage } },
        },
    )
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::{call, call_err};
    use crate::Engine;
    use craft_anything_testkit::electron::zip_stored;
    use craft_anything_testkit::temp_file;
    use serde_json::json;

    #[test]
    fn a_nupkg_gives_its_manifest_and_assemblies_per_framework() {
        let e = Engine::new(crate::testing::session());
        let nuspec = r#"<package><metadata><id>Acme.Lib</id><version>1.0.0</version><authors>A</authors><description>d</description>
            <dependencies><group targetFramework="net8.0"><dependency id="Dep" version="1.2"/></group></dependencies></metadata></package>"#;
        let p = temp_file(
            "acme.nupkg",
            &zip_stored(&[("Acme.Lib.nuspec", nuspec.as_bytes()), ("lib/net8.0/Acme.Lib.dll", b"MZ"), ("lib/net48/Acme.Lib.dll", b"MZ")]),
        );
        let v = call(&e, "formats_nuget_package_show", json!({"path": p}));
        assert_eq!(v["result"]["manifest"]["id"], "Acme.Lib");
        assert_eq!(v["result"]["manifest"]["dependency_groups"][0]["dependencies"][0]["id"], "Dep");
        assert_eq!(v["result"]["library_assemblies"].as_array().unwrap().len(), 2);
        assert_eq!(v["result"]["total_members"], 3);
        assert_eq!(v["confidence"], "observed");
        let page = call(&e, "formats_nuget_package_show", json!({"path": p, "offset": 1, "limit": 1}));
        assert_eq!(page["result"]["members"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn a_nupkg_without_a_manifest_still_lists_members_and_says_why() {
        let e = Engine::new(crate::testing::session());
        let p = temp_file("bare.nupkg", &zip_stored(&[("lib/net8.0/a.dll", b"MZ")]));
        let v = call(&e, "formats_nuget_package_show", json!({"path": p}));
        assert!(v["result"]["manifest"].is_null());
        assert_eq!(v["result"]["total_members"], 1);
        assert!(v["limitations"].to_string().contains("manifest_issue"));
        let q = temp_file("plain.txt", b"not a zip");
        call_err(&e, "formats_nuget_package_show", json!({"path": q}));
    }

    #[test]
    fn maven_metadata_is_classified_by_content_and_unknowns_are_listed() {
        let e = Engine::new(crate::testing::session());
        let pom = "<project><groupId>g</groupId><artifactId>a</artifactId><version>${rev}</version></project>";
        let p = temp_file("renamed.txt", pom.as_bytes());
        let v = call(&e, "formats_maven_metadata_show", json!({"path": p}));
        assert_eq!(v["result"]["documents"][0]["document"]["kind"], "pom");
        assert_eq!(v["result"]["documents"][0]["document"]["coordinates"]["artifact_id"], "a");

        let gradle = json!({"formatVersion": "1.1", "component": {"group": "g", "module": "m", "version": "2"}, "variants": []}).to_string();
        let g = temp_file("lib.module", gradle.as_bytes());
        let v = call(&e, "formats_maven_metadata_show", json!({"path": g}));
        assert_eq!(v["result"]["documents"][0]["document"]["kind"], "gradle_module");

        let jar = zip_stored(&[("META-INF/maven/g/a/pom.xml", pom.as_bytes()), ("META-INF/maven/g/a/pom.properties", b"version=1\nartifactId=a\n")]);
        let j = temp_file("a.jar", &jar);
        let v = call(&e, "formats_maven_metadata_show", json!({"path": j}));
        assert_eq!(v["result"]["total_documents"], 2);

        let none = temp_file("empty.jar", &zip_stored(&[("a/B.class", b"x")]));
        call_err(&e, "formats_maven_metadata_show", json!({"path": none}));
    }
}
