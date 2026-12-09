//! Maven and Gradle package metadata: `pom.xml`, `pom.properties` and the Gradle module-metadata
//! JSON (`.module`). Read as written: no parent is fetched, no dependency resolved, no network.
//! A `${property}` that can't be answered from the document itself is listed as an unknown.

use crate::{FormatError, xml_lite, zip};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

const MAX_MEMBER: u64 = 8 << 20;
const MAX_MEMBERS: usize = 200_000;

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Coordinates {
    pub group_id: Option<String>,
    pub artifact_id: Option<String>,
    pub version: Option<String>,
    pub packaging: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Dependency {
    pub group_id: Option<String>,
    pub artifact_id: Option<String>,
    /// As written (may hold `${...}`).
    pub version: Option<String>,
    /// `version` with every placeholder the document answers replaced.
    pub resolved_version: Option<String>,
    /// Maven's default is `compile`; this is only what the file says.
    pub scope: Option<String>,
    pub kind: Option<String>,
    pub classifier: Option<String>,
    pub optional: bool,
    pub exclusions: Vec<String>,
    /// A `scope=import`, `type=pom` entry in dependencyManagement.
    pub bom_import: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Pom {
    pub coordinates: Coordinates,
    pub parent: Option<Coordinates>,
    pub parent_relative_path: Option<String>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub licenses: Vec<String>,
    pub properties: BTreeMap<String, String>,
    pub modules: Vec<String>,
    pub dependencies: Vec<Dependency>,
    pub dependency_management: Vec<Dependency>,
    /// Placeholders (and missing values) the document can't answer.
    pub unknowns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GradleDependency {
    pub group: Option<String>,
    pub module: Option<String>,
    pub requires: Option<String>,
    pub strictly: Option<String>,
    pub prefers: Option<String>,
    pub rejects: Vec<String>,
    pub excludes: Vec<String>,
    pub reason: Option<String>,
    pub constraint: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct GradleVariant {
    pub name: String,
    pub attributes: BTreeMap<String, Value>,
    pub dependencies: Vec<GradleDependency>,
    pub files: Vec<String>,
    /// `available-at`: a variant published as another module.
    pub available_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GradleModule {
    pub format_version: Option<String>,
    pub group: Option<String>,
    pub module: Option<String>,
    pub version: Option<String>,
    pub created_by: Option<String>,
    pub variants: Vec<GradleVariant>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PomProperties {
    pub group_id: Option<String>,
    pub artifact_id: Option<String>,
    pub version: Option<String>,
    pub other: BTreeMap<String, String>,
}

/// One document and what it was.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Document {
    Pom(Box<Pom>),
    GradleModule(Box<GradleModule>),
    PomProperties(PomProperties),
}

/// What was read, and from where.
#[derive(Debug, Clone, Serialize)]
pub struct Found {
    /// Member name inside the archive, or the file's own name.
    pub source: String,
    pub document: Document,
}

fn text(n: &xml_lite::Node, name: &str) -> Option<String> {
    n.child_text(name)
}

fn coords(n: &xml_lite::Node) -> Coordinates {
    Coordinates { group_id: text(n, "groupId"), artifact_id: text(n, "artifactId"), version: text(n, "version"), packaging: text(n, "packaging") }
}

fn substitute(s: &str, props: &BTreeMap<String, String>, unknown: &mut Vec<String>) -> String {
    let mut out = String::new();
    let mut rest = s;
    for _ in 0..16 {
        let Some(p) = rest.find("${") else { break };
        out.push_str(rest.get(..p).unwrap_or(""));
        let after = rest.get(p + 2..).unwrap_or("");
        let Some(end) = after.find('}') else {
            out.push_str("${");
            rest = after;
            continue;
        };
        let key = after.get(..end).unwrap_or("");
        match props.get(key) {
            Some(v) if !v.contains("${") => out.push_str(v),
            _ => {
                if !unknown.iter().any(|u| u == key) {
                    unknown.push(key.to_string());
                }
                out.push_str("${");
                out.push_str(key);
                out.push('}');
            }
        }
        rest = after.get(end + 1..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

fn dependency(d: &xml_lite::Node, props: &BTreeMap<String, String>, unknown: &mut Vec<String>) -> Dependency {
    let version = text(d, "version");
    let resolved_version = version.as_deref().map(|v| substitute(v, props, unknown));
    let scope = text(d, "scope");
    let kind = text(d, "type");
    let exclusions = d
        .child("exclusions")
        .map(|e| {
            e.children_named("exclusion")
                .map(|x| format!("{}:{}", text(x, "groupId").unwrap_or_else(|| "*".into()), text(x, "artifactId").unwrap_or_else(|| "*".into())))
                .collect()
        })
        .unwrap_or_default();
    Dependency {
        group_id: text(d, "groupId"),
        artifact_id: text(d, "artifactId"),
        bom_import: scope.as_deref() == Some("import") && kind.as_deref() == Some("pom"),
        version,
        resolved_version,
        scope,
        kind,
        classifier: text(d, "classifier"),
        optional: text(d, "optional").is_some_and(|o| o.eq_ignore_ascii_case("true")),
        exclusions,
    }
}

/// Read a `pom.xml`.
pub fn parse_pom(xml: &str) -> Result<Pom, FormatError> {
    let root = xml_lite::parse(xml)?;
    if root.name != "project" {
        return Err(FormatError::Unsupported(format!("the XML root is <{}>, not <project>", root.name)));
    }
    let mut coordinates = coords(&root);
    let parent = root.child("parent").map(coords);
    let parent_relative_path = root.child("parent").and_then(|p| p.child("relativePath").map(|r| r.text.trim().to_string()));
    let mut unknowns = Vec::new();
    // Maven lets a module inherit group and version from its parent.
    if coordinates.group_id.is_none() {
        coordinates.group_id = parent.as_ref().and_then(|p| p.group_id.clone());
    }
    if coordinates.version.is_none() {
        coordinates.version = parent.as_ref().and_then(|p| p.version.clone());
    }
    let mut props: BTreeMap<String, String> = BTreeMap::new();
    if let Some(p) = root.child("properties") {
        for c in &p.children {
            props.insert(c.name.clone(), c.text.trim().to_string());
        }
    }
    for (k, v) in [("groupId", &coordinates.group_id), ("artifactId", &coordinates.artifact_id), ("version", &coordinates.version)] {
        if let Some(v) = v {
            props.insert(format!("project.{k}"), v.clone());
            props.insert(k.to_string(), v.clone());
        }
    }
    if let Some(p) = &parent {
        for (k, v) in [("groupId", &p.group_id), ("artifactId", &p.artifact_id), ("version", &p.version)] {
            if let Some(v) = v {
                props.insert(format!("project.parent.{k}"), v.clone());
            }
        }
    }
    let declared: BTreeMap<String, String> =
        root.child("properties").map(|p| p.children.iter().map(|c| (c.name.clone(), c.text.trim().to_string())).collect()).unwrap_or_default();
    let deps = |n: Option<&xml_lite::Node>, unknown: &mut Vec<String>| -> Vec<Dependency> {
        n.map(|d| d.children_named("dependency").map(|x| dependency(x, &props, unknown)).collect()).unwrap_or_default()
    };
    let dependencies = deps(root.child("dependencies"), &mut unknowns);
    let dependency_management = deps(root.child("dependencyManagement").and_then(|d| d.child("dependencies")), &mut unknowns);
    for (what, v) in [("artifactId", &coordinates.artifact_id), ("groupId", &coordinates.group_id), ("version", &coordinates.version)] {
        if v.is_none() {
            unknowns.push(format!("{what} isn't written in this pom or its parent entry"));
        }
    }
    if parent.is_some() {
        unknowns.push("The parent pom isn't read: properties, dependencyManagement and versions it defines are not applied".into());
    }
    let licenses =
        root.child("licenses").map(|l| l.children_named("license").filter_map(|x| text(x, "name").or_else(|| text(x, "url"))).collect()).unwrap_or_default();
    let modules = root.child("modules").map(|m| m.children_named("module").map(|x| x.text.trim().to_string()).collect()).unwrap_or_default();
    Ok(Pom {
        coordinates,
        parent,
        parent_relative_path,
        name: text(&root, "name"),
        description: text(&root, "description"),
        licenses,
        properties: declared,
        modules,
        dependencies,
        dependency_management,
        unknowns,
    })
}

/// Read a `pom.properties` (a Java properties file).
pub fn parse_pom_properties(text: &str) -> PomProperties {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        if let Some((k, v)) = line.split_once(['=', ':']) {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let mut take = |k: &str| map.remove(k);
    PomProperties { group_id: take("groupId"), artifact_id: take("artifactId"), version: take("version"), other: map }
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

/// Read a Gradle module-metadata document.
pub fn parse_gradle_module(json: &Value) -> Result<GradleModule, FormatError> {
    let variants_json = json.get("variants").and_then(Value::as_array);
    if json.get("formatVersion").is_none() && variants_json.is_none() {
        return Err(FormatError::Unsupported("the JSON has neither formatVersion nor variants, so it isn't Gradle module metadata".into()));
    }
    let component = json.get("component");
    let mut variants = Vec::new();
    for v in variants_json.map(Vec::as_slice).unwrap_or(&[]) {
        let mut dependencies = Vec::new();
        for (key, constraint) in [("dependencies", false), ("dependencyConstraints", true)] {
            for d in v.get(key).and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]) {
                let ver = d.get("version");
                let list = |k: &str| -> Vec<String> {
                    ver.and_then(|x| x.get(k))
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                        .unwrap_or_default()
                };
                dependencies.push(GradleDependency {
                    group: s(d, "group"),
                    module: s(d, "module"),
                    requires: ver.and_then(|x| s(x, "requires")),
                    strictly: ver.and_then(|x| s(x, "strictly")),
                    prefers: ver.and_then(|x| s(x, "prefers")),
                    rejects: list("rejects"),
                    excludes: d
                        .get("excludes")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .map(|e| format!("{}:{}", s(e, "group").unwrap_or_else(|| "*".into()), s(e, "module").unwrap_or_else(|| "*".into())))
                                .collect()
                        })
                        .unwrap_or_default(),
                    reason: s(d, "reason"),
                    constraint,
                });
            }
        }
        let attributes = v.get("attributes").and_then(Value::as_object).map(|o| o.iter().map(|(k, x)| (k.clone(), x.clone())).collect()).unwrap_or_default();
        let files = v.get("files").and_then(Value::as_array).map(|a| a.iter().filter_map(|f| s(f, "name")).collect()).unwrap_or_default();
        let available_at = v
            .get("available-at")
            .map(|a| format!("{}:{}:{}", s(a, "group").unwrap_or_default(), s(a, "module").unwrap_or_default(), s(a, "version").unwrap_or_default()));
        variants.push(GradleVariant { name: s(v, "name").unwrap_or_default(), attributes, dependencies, files, available_at });
    }
    Ok(GradleModule {
        format_version: json.get("formatVersion").map(|f| f.as_str().map_or_else(|| f.to_string(), str::to_string)),
        group: component.and_then(|c| s(c, "group")),
        module: component.and_then(|c| s(c, "module")),
        version: component.and_then(|c| s(c, "version")),
        created_by: json.get("createdBy").map(Value::to_string),
        variants,
    })
}

/// Classify one document by its content (not its name) and read it.
pub fn parse_document(bytes: &[u8]) -> Result<Document, FormatError> {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('<') {
        return parse_pom(trimmed).map(|p| Document::Pom(Box::new(p)));
    }
    if trimmed.starts_with('{') {
        let json: Value = serde_json::from_str(trimmed).map_err(|e| FormatError::Malformed(format!("JSON: {e}")))?;
        return parse_gradle_module(&json).map(|m| Document::GradleModule(Box::new(m)));
    }
    let props = parse_pom_properties(trimmed);
    if props.artifact_id.is_some() || props.group_id.is_some() {
        return Ok(Document::PomProperties(props));
    }
    Err(FormatError::Unsupported("the text is not a pom.xml, a pom.properties or Gradle module metadata".into()))
}

fn wanted_member(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    (l.starts_with("meta-inf/maven/") && (l.ends_with("/pom.xml") || l.ends_with("/pom.properties")))
        || (!l.contains('/') && (l.ends_with(".pom") || l.ends_with(".module") || l == "pom.xml"))
}

/// Everything a file holds: one document, or each metadata member of a JAR/ZIP. Members that fail
/// to read are returned in the second list, not dropped silently.
pub fn read_all(data: &[u8]) -> Result<(Vec<Found>, Vec<String>), FormatError> {
    if !zip::looks_like_zip(data) {
        return Ok((vec![Found { source: String::new(), document: parse_document(data)? }], Vec::new()));
    }
    let z = zip::parse(data, MAX_MEMBERS).map_err(|e| FormatError::Malformed(e.to_string()))?;
    let mut found = Vec::new();
    let mut problems = Vec::new();
    for e in z.entries.iter().filter(|e| !e.is_dir && wanted_member(&e.name)) {
        if e.encrypted {
            problems.push(format!("{} is encrypted and was not read", e.name));
            continue;
        }
        match zip::read_entry(data, e, MAX_MEMBER) {
            Ok(b) => match parse_document(&b) {
                Ok(document) => found.push(Found { source: e.name.clone(), document }),
                Err(err) => problems.push(format!("{}: {err}", e.name)),
            },
            Err(err) => problems.push(format!("{}: {err}", e.name)),
        }
    }
    Ok((found, problems))
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_testkit::electron::zip_stored;

    const POM: &str = r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>
<parent><groupId>org.acme</groupId><artifactId>parent</artifactId><version>3</version></parent>
<artifactId>lib</artifactId><properties><junit.version>4.13</junit.version></properties>
<dependencyManagement><dependencies><dependency><groupId>org.acme</groupId><artifactId>bom</artifactId><version>1</version><type>pom</type><scope>import</scope></dependency></dependencies></dependencyManagement>
<dependencies>
<dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>${junit.version}</version><scope>test</scope></dependency>
<dependency><groupId>x</groupId><artifactId>y</artifactId><version>${missing.version}</version><optional>true</optional><exclusions><exclusion><groupId>a</groupId><artifactId>b</artifactId></exclusion></exclusions></dependency>
</dependencies></project>"#;

    #[test]
    fn pom_inherits_coordinates_and_lists_what_it_cannot_resolve() {
        let p = parse_pom(POM).unwrap();
        assert_eq!(p.coordinates.group_id.as_deref(), Some("org.acme"));
        assert_eq!(p.coordinates.version.as_deref(), Some("3"));
        assert_eq!(p.dependencies[0].resolved_version.as_deref(), Some("4.13"));
        assert_eq!(p.dependencies[0].scope.as_deref(), Some("test"));
        assert_eq!(p.dependencies[1].resolved_version.as_deref(), Some("${missing.version}"));
        assert!(p.dependencies[1].optional);
        assert_eq!(p.dependencies[1].exclusions, vec!["a:b"]);
        assert!(p.dependency_management[0].bom_import);
        assert!(p.unknowns.iter().any(|u| u == "missing.version"));
        assert!(!p.unknowns.iter().any(|u| u == "junit.version"));
    }

    #[test]
    fn gradle_module_metadata_variants_and_constraints() {
        let json = serde_json::json!({"formatVersion":"1.1","component":{"group":"g","module":"m","version":"1"},
            "variants":[{"name":"apiElements","attributes":{"org.gradle.usage":"java-api"},
            "dependencies":[{"group":"a","module":"b","version":{"requires":"1.0","strictly":"[1,2)","rejects":["1.5"]}}],
            "dependencyConstraints":[{"group":"c","module":"d","version":{"prefers":"2"},"reason":"why"}],
            "files":[{"name":"m-1.jar"}]}]});
        let m = parse_gradle_module(&json).unwrap();
        assert_eq!(m.variants[0].dependencies.len(), 2);
        assert_eq!(m.variants[0].dependencies[0].rejects, vec!["1.5"]);
        assert!(m.variants[0].dependencies[1].constraint);
        assert!(parse_gradle_module(&serde_json::json!({"a": 1})).is_err());
    }

    #[test]
    fn a_jar_yields_each_metadata_member_and_bad_ones_are_reported() {
        let jar = zip_stored(&[
            ("META-INF/maven/org.acme/lib/pom.xml", POM.as_bytes()),
            ("META-INF/maven/org.acme/lib/pom.properties", b"#x\ngroupId=org.acme\nartifactId=lib\nversion=3\n"),
            ("META-INF/maven/org.acme/bad/pom.xml", b"<project>"),
            ("a/B.class", b"\xca\xfe"),
        ]);
        let (found, problems) = read_all(&jar).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(problems.len(), 1);
        assert!(matches!(&found[1].document, Document::PomProperties(p) if p.version.as_deref() == Some("3")));
        assert!(read_all(b"neither").is_err());
    }
}
