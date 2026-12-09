//! OCI image-layout documents: the `oci-layout` marker, `index.json`, image manifests and image
//! configs, read as JSON written by the Open Container Initiative image-spec. This module only
//! interprets bytes; the tool that owns the folder reads files and hashes blobs. Environment values
//! stay hidden unless asked for, and nothing here unpacks a layer.

use crate::FormatError;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

/// Most descriptors read from one document.
const MAX_DESCRIPTORS: usize = 10_000;
/// Longest history command kept.
const COMMAND_CAP: usize = 300;
const LIST_CAP: usize = 2_000;

/// Media types the image-spec defines (and the Docker v2 spellings registries still serve).
pub const KNOWN_MEDIA_TYPES: &[&str] = &[
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.oci.image.config.v1+json",
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.oci.image.layer.v1.tar+gzip",
    "application/vnd.oci.image.layer.v1.tar+zstd",
    "application/vnd.oci.image.layer.nondistributable.v1.tar",
    "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
    "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd",
    "application/vnd.oci.empty.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.container.image.v1+json",
    "application/vnd.docker.image.rootfs.diff.tar.gzip",
    "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip",
];

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Platform {
    pub architecture: Option<String>,
    pub os: Option<String>,
    pub variant: Option<String>,
    pub os_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Descriptor {
    pub media_type: Option<String>,
    pub digest: Option<String>,
    pub size: Option<u64>,
    pub artifact_type: Option<String>,
    pub platform: Option<Platform>,
    pub annotations: BTreeMap<String, String>,
    /// The descriptor lists remote URLs (a foreign layer); nothing is fetched.
    pub has_urls: bool,
}

/// `(algorithm, hex)` from `sha256:<64 hex>` or `sha512:<128 hex>`, lower-case hex only. This is
/// also what makes a digest safe to turn into a path under `blobs/`.
pub fn split_digest(d: &str) -> Option<(&str, &str)> {
    let (alg, hex) = d.split_once(':')?;
    let want = match alg {
        "sha256" => 64,
        "sha512" => 128,
        _ => return None,
    };
    (hex.len() == want && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).then_some((alg, hex))
}

fn json(bytes: &[u8], what: &str) -> Result<Value, FormatError> {
    serde_json::from_slice(bytes).map_err(|e| FormatError::Malformed(format!("{what} is not valid JSON: {e}")))
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

fn string_map(v: Option<&Value>) -> BTreeMap<String, String> {
    v.and_then(Value::as_object)
        .map(|o| o.iter().take(LIST_CAP).filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string()))).collect())
        .unwrap_or_default()
}

fn descriptor(v: &Value) -> Descriptor {
    Descriptor {
        media_type: s(v, "mediaType"),
        digest: s(v, "digest"),
        size: v.get("size").and_then(Value::as_u64),
        artifact_type: s(v, "artifactType"),
        platform: v.get("platform").map(|p| Platform {
            architecture: s(p, "architecture"),
            os: s(p, "os"),
            variant: s(p, "variant"),
            os_version: s(p, "os.version"),
        }),
        annotations: string_map(v.get("annotations")),
        has_urls: v.get("urls").and_then(Value::as_array).is_some_and(|a| !a.is_empty()),
    }
}

/// The version in an `oci-layout` file.
pub fn parse_layout_version(bytes: &[u8]) -> Result<Option<String>, FormatError> {
    Ok(s(&json(bytes, "oci-layout")?, "imageLayoutVersion"))
}

#[derive(Debug, Clone, Serialize)]
pub struct Index {
    pub schema_version: Option<u64>,
    pub media_type: Option<String>,
    pub manifests: Vec<Descriptor>,
    pub annotations: BTreeMap<String, String>,
}

/// An `index.json` (or a nested image index blob).
pub fn parse_index(bytes: &[u8]) -> Result<Index, FormatError> {
    let v = json(bytes, "the index")?;
    if !v.is_object() {
        return Err(FormatError::Malformed("the index is not a JSON object".into()));
    }
    Ok(Index {
        schema_version: v.get("schemaVersion").and_then(Value::as_u64),
        media_type: s(&v, "mediaType"),
        manifests: v.get("manifests").and_then(Value::as_array).map(|a| a.iter().take(MAX_DESCRIPTORS).map(descriptor).collect()).unwrap_or_default(),
        annotations: string_map(v.get("annotations")),
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct Manifest {
    pub schema_version: Option<u64>,
    pub media_type: Option<String>,
    pub artifact_type: Option<String>,
    pub config: Option<Descriptor>,
    pub layers: Vec<Descriptor>,
    pub annotations: BTreeMap<String, String>,
}

/// An image manifest blob.
pub fn parse_manifest(bytes: &[u8]) -> Result<Manifest, FormatError> {
    let v = json(bytes, "the manifest")?;
    if !v.is_object() {
        return Err(FormatError::Malformed("the manifest is not a JSON object".into()));
    }
    Ok(Manifest {
        schema_version: v.get("schemaVersion").and_then(Value::as_u64),
        media_type: s(&v, "mediaType"),
        artifact_type: s(&v, "artifactType"),
        config: v.get("config").map(descriptor),
        layers: v.get("layers").and_then(Value::as_array).map(|a| a.iter().take(MAX_DESCRIPTORS).map(descriptor).collect()).unwrap_or_default(),
        annotations: string_map(v.get("annotations")),
    })
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EnvVar {
    pub name: String,
    /// Present only when the caller asked for values.
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HistoryEntry {
    pub created: Option<String>,
    pub created_by: Option<String>,
    pub empty_layer: bool,
    pub author: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Config {
    pub architecture: Option<String>,
    pub os: Option<String>,
    pub variant: Option<String>,
    pub created: Option<String>,
    pub author: Option<String>,
    pub user: Option<String>,
    pub env: Vec<EnvVar>,
    pub env_values_hidden: bool,
    pub entrypoint: Option<Vec<String>>,
    pub cmd: Option<Vec<String>>,
    pub working_dir: Option<String>,
    pub exposed_ports: Vec<String>,
    pub volumes: Vec<String>,
    pub labels: BTreeMap<String, String>,
    pub stop_signal: Option<String>,
    pub diff_ids: Vec<String>,
    pub history: Vec<HistoryEntry>,
}

fn name_looks_secret(n: &str) -> bool {
    let l = n.to_ascii_lowercase();
    ["pass", "secret", "token", "key", "auth", "cred", "private"].iter().any(|w| l.contains(w))
}

/// Hide environment-style values in a history command: the value of any `NAME=value` word whose
/// name looks secret, and everything an `ENV` or `ARG` instruction sets.
fn scrub_command(c: &str) -> String {
    let mut out = Vec::new();
    let mut hide_rest = false;
    for word in c.split_whitespace() {
        if hide_rest {
            out.push(match word.split_once('=') {
                Some((k, _)) => format!("{k}=<hidden>"),
                None => "<hidden>".to_string(),
            });
            continue;
        }
        if word == "ENV" || word == "ARG" || word == "export" {
            hide_rest = true;
            out.push(word.to_string());
            continue;
        }
        match word.split_once('=') {
            Some((k, _)) if name_looks_secret(k.trim_start_matches('-')) => out.push(format!("{k}=<hidden>")),
            _ => out.push(word.to_string()),
        }
    }
    let joined = out.join(" ");
    joined.chars().take(COMMAND_CAP).collect()
}

fn string_list(v: Option<&Value>) -> Option<Vec<String>> {
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).take(LIST_CAP).map(str::to_string).collect())
}

fn key_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_object).map(|o| o.keys().take(LIST_CAP).cloned().collect()).unwrap_or_default()
}

/// An image config blob. `include_env_values` keeps environment values and history commands as
/// written; without it values are never copied into the result.
pub fn parse_config(bytes: &[u8], include_env_values: bool) -> Result<Config, FormatError> {
    let v = json(bytes, "the image config")?;
    if !v.is_object() {
        return Err(FormatError::Malformed("the image config is not a JSON object".into()));
    }
    // `config` is the image's own settings; older Docker files also have `container_config`.
    let c = v.get("config").cloned().unwrap_or(Value::Null);
    let env = string_list(c.get("Env"))
        .unwrap_or_default()
        .into_iter()
        .map(|e| match e.split_once('=') {
            Some((n, val)) => EnvVar { name: n.to_string(), value: include_env_values.then(|| val.to_string()) },
            None => EnvVar { name: e, value: None },
        })
        .collect();
    let labels = string_map(c.get("Labels"))
        .into_iter()
        .map(|(k, val)| if !include_env_values && name_looks_secret(&k) { (k, "<hidden>".to_string()) } else { (k, val) })
        .collect();
    let history = v
        .get("history")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(LIST_CAP)
                .map(|h| HistoryEntry {
                    created: s(h, "created"),
                    created_by: s(h, "created_by").map(|c| if include_env_values { c.chars().take(COMMAND_CAP).collect() } else { scrub_command(&c) }),
                    empty_layer: h.get("empty_layer").and_then(Value::as_bool).unwrap_or(false),
                    author: s(h, "author"),
                    comment: s(h, "comment"),
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Config {
        architecture: s(&v, "architecture"),
        os: s(&v, "os"),
        variant: s(&v, "variant"),
        created: s(&v, "created"),
        author: s(&v, "author"),
        user: s(&c, "User"),
        env,
        env_values_hidden: !include_env_values,
        entrypoint: string_list(c.get("Entrypoint")),
        cmd: string_list(c.get("Cmd")),
        working_dir: s(&c, "WorkingDir"),
        exposed_ports: key_list(c.get("ExposedPorts")),
        volumes: key_list(c.get("Volumes")),
        labels,
        stop_signal: s(&c, "StopSignal"),
        diff_ids: string_list(v.get("rootfs").and_then(|r| r.get("diff_ids"))).unwrap_or_default(),
        history,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_are_validated_before_they_can_name_a_path() {
        assert!(split_digest(&format!("sha256:{}", "a".repeat(64))).is_some());
        assert!(split_digest(&format!("sha256:{}", "A".repeat(64))).is_none());
        assert!(split_digest("sha256:../../etc/passwd").is_none());
        assert!(split_digest(&format!("md5:{}", "a".repeat(64))).is_none());
        assert!(split_digest(&format!("sha512:{}", "0".repeat(64))).is_none());
    }

    #[test]
    fn env_values_and_secret_looking_history_are_hidden_unless_asked() {
        let cfg = br#"{"architecture":"arm64","os":"linux","config":{"User":"app","Env":["PATH=/bin","DB_PASSWORD=hunter2"],"Labels":{"api.token":"zzz","maintainer":"a"},
"ExposedPorts":{"80/tcp":{}}},"rootfs":{"diff_ids":["sha256:x"]},"history":[{"created_by":"ENV DB_PASSWORD=hunter2"},{"created_by":"RUN curl --token=abc https://x"}]}"#;
        let hidden = parse_config(cfg, false).unwrap();
        let text = serde_json::to_string(&hidden).unwrap();
        assert!(!text.contains("hunter2") && !text.contains("zzz") && !text.contains("abc"), "{text}");
        assert!(hidden.env.iter().any(|e| e.name == "DB_PASSWORD" && e.value.is_none()));
        assert_eq!(hidden.exposed_ports, vec!["80/tcp".to_string()]);
        let shown = parse_config(cfg, true).unwrap();
        assert!(shown.env.iter().any(|e| e.value.as_deref() == Some("hunter2")));
    }

    #[test]
    fn index_and_manifest_descriptors_keep_platform_and_annotations() {
        let idx = parse_index(br#"{"schemaVersion":2,"manifests":[{"mediaType":"m","digest":"d","size":3,"platform":{"architecture":"amd64","os":"linux"},"annotations":{"k":"v"}}]}"#).unwrap();
        assert_eq!(idx.manifests[0].platform.as_ref().unwrap().architecture.as_deref(), Some("amd64"));
        assert_eq!(idx.manifests[0].annotations["k"], "v");
        assert!(parse_index(b"[]").is_err());
        assert!(parse_manifest(b"nope").is_err());
    }
}
