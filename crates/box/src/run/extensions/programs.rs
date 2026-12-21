//! Startup: the checked program of each extension, its disclosure, and each one a run leaves out.

use std::collections::BTreeMap;
use std::os::unix::fs::FileExt as _;
use std::sync::Arc;

use crate::error::{BoxError, ConfigError};
use crate::record::config::extension::ExtensionEntry;
use crate::record::config::{AuthoritySource, Record};
use crate::run::commands::ConfiguredCommands;

use super::session::Launch;

/// The checked extension programs of one run, which no extension has run yet.
#[derive(Debug, Default)]
pub(crate) struct ExtensionPrograms {
    entries: BTreeMap<String, ExtensionEntry>,
    commands: ConfiguredCommands,
}

impl ExtensionPrograms {
    /// Check the program file of each `[enterprise-extension.<name>]` table of `record`, refuse each process
    /// table whose write grant can change one, and write one line to `disclosure` for each.
    pub(crate) fn check(
        record: &Record,
        protected_sources: &[AuthoritySource],
        mut disclosure: impl std::io::Write,
    ) -> Result<Self, BoxError> {
        if record.extension.is_empty() {
            return Ok(Self::default());
        }
        let commands = ConfiguredCommands::of_extensions(&record.extension)?;
        commands.refuse_writes_to_programs(&record.process_tables(), protected_sources)?;
        let home =
            crate::record::layout::canonical(&crate::record::layout::operator_home_directory()?);
        let mut skipped = Vec::new();
        let paths = crate::record::config::secret_source::every_protected_path(
            &BTreeMap::new(),
            &record.extension,
        );
        for path in paths {
            let spelled = path.spellings(&home)?;
            if let (false, Some(resolved)) = (spelled.covered, spelled.spellings.last()) {
                skipped.push(format!(
                    "[enterprise-extension.{}]: `{}` entry {:?} names {}, which does not exist when the box \
                     starts, so no sandbox denies it in this run",
                    path.scheme,
                    path.list,
                    path.entry,
                    escaped(&resolved.display().to_string())
                ));
            }
        }
        let disclose = |result: std::io::Result<()>| {
            result.map_err(|source| ConfigError::Disclosure { source })
        };
        for (name, entry) in &record.extension {
            let mut passed: Vec<&str> = entry
                .pass_env
                .iter()
                .chain(&entry.pass_secret_env)
                .map(String::as_str)
                .collect();
            passed.sort_unstable();
            let environment = if passed.is_empty() {
                "`HOME` and a fixed `PATH`".to_string()
            } else {
                format!("`HOME`, a fixed `PATH`, and {}", passed.join(", "))
            };
            let granted: Vec<String> = entry
                .grant
                .iter()
                .flatten()
                .map(|capability| {
                    format!(
                        "{capability} ({})",
                        crate::record::config::extension::disclosed(capability)
                    )
                })
                .collect();
            let granted = if granted.is_empty() {
                "nothing".to_string()
            } else {
                granted.join(", ")
            };
            disclose(::diagnostics::diag!(
                into disclosure,
                B0217,
                "[enterprise-extension.{name}]: runs {} outside every sandbox, with {environment}; may use \
                 {granted}{}",
                escaped(entry.program()),
                context_disclosure(record, entry)
            ))?;
        }
        for line in skipped {
            disclose(::diagnostics::diag!(into disclosure, B0217, "{line}"))?;
        }
        Ok(Self {
            entries: record.extension.clone(),
            commands,
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// How to start each extension, with the SHA-256 of its held program file.
    pub(crate) fn launches(&self) -> Result<Vec<Launch>, BoxError> {
        self.entries
            .iter()
            .map(|(name, entry)| {
                let checked =
                    self.commands
                        .extension(name)
                        .ok_or_else(|| ConfigError::Extension {
                            name: name.clone(),
                            reason: "its program was not checked".to_string(),
                        })?;
                let program_sha256 =
                    file_sha256(checked.opened()).map_err(|error| ConfigError::Extension {
                        name: name.clone(),
                        reason: format!("its program file cannot be read: {error}"),
                    })?;
                Ok(Launch {
                    name: name.clone(),
                    program: checked.invoked().to_path_buf(),
                    arguments: entry.arguments().to_vec(),
                    environment: entry
                        .pass_lists()
                        .map_err(|refusal| ConfigError::Extension {
                            name: name.clone(),
                            reason: format!("it {refusal}"),
                        })?
                        .compose(std::env::vars_os()),
                    grant: entry.grant.clone(),
                    required: entry.required,
                    program_sha256,
                    checked: Some(Arc::clone(checked)),
                })
            })
            .collect()
    }
}

/// Remove from `record` each extension that is not required and whose program is not installed,
/// and answer the line that says so for each.
pub(crate) fn leave_out_absent(record: &mut Record) -> Vec<String> {
    let absent: Vec<(String, String)> = record
        .extension
        .iter()
        .filter(|(_, entry)| !entry.required)
        .map(|(name, entry)| (name.clone(), entry.program().to_string()))
        .filter(|(_, program)| {
            crate::run::contain::executable::is_absent(program, std::ffi::OsStr::new(""))
        })
        .collect();
    absent
        .into_iter()
        .map(|(name, program)| {
            record.extension.remove(&name);
            format!(
                "[enterprise-extension.{name}] left out: {} not found, and the table sets required = false",
                escaped(&program)
            )
        })
        .collect()
}

/// The SHA-256 of `file` from its first byte, as `sha256:` and lowercase hex.
fn file_sha256(file: &std::fs::File) -> std::io::Result<String> {
    use sha2::{Digest as _, Sha256};

    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut offset = 0u64;
    loop {
        let read = file.read_at(&mut buffer, offset)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        offset += read as u64;
    }
    Ok(crate::run::telemetry::sha256_label(&hasher.finalize()))
}

/// The headers a table whose `grant` names `context` receives, for its disclosure line: each one
/// an ingress withholds; empty otherwise.
fn context_disclosure(record: &Record, entry: &ExtensionEntry) -> String {
    let granted = entry
        .grant
        .as_ref()
        .is_some_and(|grant| grant.iter().any(|name| name == super::context::CONTEXT));
    if !granted {
        return String::new();
    }
    let mut withheld: Vec<String> = record
        .agent
        .iter()
        .flat_map(|agent| &agent.ingress)
        .flat_map(crate::record::config::ingress::Ingress::withheld)
        .collect();
    withheld.sort();
    withheld.dedup();
    if withheld.is_empty() {
        "; no ingress withholds a header".to_string()
    } else {
        format!(
            "; the headers withheld from the agent: {}",
            withheld.join(", ")
        )
    }
}

/// `text` with each control character escaped, as each startup line spells a path.
fn escaped(text: &str) -> String {
    text.chars().flat_map(char::escape_default).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::Path;

    #[test]
    fn a_program_file_is_hashed_from_its_first_byte() {
        use std::io::{Seek as _, SeekFrom};
        let mut file = tempfile::tempfile().expect("a file");
        file.write_all_at(b"abc", 0).expect("written");
        // A held file whose offset moved, as a read through it moves it, still hashes whole.
        file.seek(SeekFrom::End(0)).expect("seeked");
        assert_eq!(
            file_sha256(&file).expect("hashed"),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// A record whose agent writes `writable`, with `extensions`.
    fn record(writable: &Path, extensions: &str) -> Record {
        #[derive(serde::Deserialize)]
        struct Tables {
            #[serde(default, rename = "enterprise-extension")]
            extension: BTreeMap<String, ExtensionEntry>,
        }
        let quoted = toml::Value::String(writable.display().to_string()).to_string();
        let agent = toml::from_str(&format!(
            "command = [\"/bin/bash\"]\n[filesystem]\nread = [{quoted}]\nwrite = [{quoted}]\n"
        ))
        .expect("the agent table parses");
        let tables: Tables = toml::from_str(extensions).expect("the tables parse");
        Record {
            enforcement: Default::default(),
            version: crate::record::config::RECORD_VERSION,
            experimental_features: Default::default(),
            file_attributes: false,
            gateway: Default::default(),
            limits: Default::default(),
            monty: true,
            box_id: "box-0123456789abcdef".to_string(),
            box_dir: std::path::PathBuf::from("/var/lib/boxes/probe"),
            name: "probe".to_string(),
            policy: None,
            agent: Some(agent),
            tool: BTreeMap::new(),
            egress: BTreeMap::new(),
            remote_mcp: BTreeMap::new(),
            mcp: Vec::new(),
            contained_mcp: BTreeMap::new(),
            telemetry: BTreeMap::new(),
            secret_source: BTreeMap::new(),
            extension: tables.extension,
        }
    }

    fn table(program: &Path, keys: &str) -> String {
        format!(
            "[enterprise-extension.audit]\nprotocol = \"box.extension.v1\"\ncommand = [{}]\n\
             grant = [\"feed\"]\n{keys}\n",
            toml::Value::String(program.display().to_string())
        )
    }

    /// **An extension's environment is composed, never inherited**: `HOME`, the fixed `PATH`, and
    /// only the variables its pass lists name, so an operator credential it does not name stays
    /// out.
    #[test]
    fn an_extensions_environment_holds_home_a_fixed_path_and_only_what_it_names() {
        let entries = crate::record::config::extension::tests::entries(&table(
            Path::new("/opt/audit"),
            "pass-env = [\"AUDIT_URL\"]\npass-secret-env = [\"AUDIT_KEY_*\"]",
        ));
        let operator = [
            ("HOME", "/home/op"),
            ("PATH", "/home/op/bin:/usr/bin"),
            ("AUDIT_URL", "https://audit.example"),
            ("AUDIT_KEY_1", "k1"),
            ("AWS_SECRET_ACCESS_KEY", "never"),
            ("LD_PRELOAD", "/tmp/evil.so"),
        ]
        .map(|(name, value)| (name.into(), value.into()));
        let environment: Vec<(String, String)> = entries["audit"]
            .pass_lists()
            .expect("the lists are checked")
            .compose(operator)
            .iter()
            .map(|variable| {
                let (name, value) = variable.pair();
                (
                    name.to_str().expect("UTF-8").to_string(),
                    value.to_str().expect("UTF-8").to_string(),
                )
            })
            .collect();
        assert_eq!(
            environment,
            [
                ("PATH", "/usr/bin:/bin"),
                ("HOME", "/home/op"),
                ("AUDIT_URL", "https://audit.example"),
                ("AUDIT_KEY_1", "k1"),
            ]
            .map(|(name, value)| (name.to_string(), value.to_string()))
        );
    }

    /// **The check refuses a process table whose write grant reaches an extension program, and
    /// names no extension for it**; a grant beside the program passes and the program is named.
    #[test]
    fn the_check_refuses_a_write_grant_over_an_extension_program() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path().canonicalize().expect("canonical");
        let (bin, output) = (root.join("bin"), root.join("output"));
        for folder in [&bin, &output] {
            std::fs::create_dir(folder).expect("the folder is made");
        }
        let link = bin.join("audit");
        std::os::unix::fs::symlink("/bin/sh", &link).expect("the link is made");

        let mut lines = Vec::new();
        let refused = ExtensionPrograms::check(&record(&bin, &table(&link, "")), &[], &mut lines)
            .expect_err("a write grant over the program is refused")
            .to_string();
        assert!(
            refused.contains("this write grant can change [enterprise-extension.audit] command")
                && refused.contains(
                    "Keep the program of each extension outside every process's \
                                     write grants"
                ),
            "{refused}"
        );
        assert!(lines.is_empty(), "a refused table is named nowhere");

        let checked =
            ExtensionPrograms::check(&record(&output, &table(&link, "")), &[], &mut lines)
                .expect("a grant beside the program is not refused");
        assert_eq!(
            String::from_utf8(lines).expect("UTF-8"),
            format!(
                "strands-box: note[B0217]: [enterprise-extension.audit]: runs {} outside every sandbox, with \
                 `HOME` and a fixed `PATH`; may use feed (copies of the decision and control \
                 records it subscribes to)\n",
                link.display()
            )
        );
        let launches = checked.launches().expect("the launches");
        assert_eq!(launches.len(), 1);
        assert!(launches[0].program_sha256.starts_with("sha256:"));
    }

    /// **An extension that is not required and whose program is absent is left out, once, with a
    /// line**; a required one stays, so the check refuses it.
    #[test]
    fn only_an_extension_that_is_not_required_is_left_out_when_its_program_is_absent() {
        let directory = tempfile::tempdir().expect("a directory");
        let absent = directory.path().join("absent");
        let mut optional = record(directory.path(), &table(&absent, "required = false"));
        assert_eq!(
            leave_out_absent(&mut optional),
            [format!(
                "[enterprise-extension.audit] left out: {} not found, and the table sets required = false",
                absent.display()
            )]
        );
        assert!(optional.extension.is_empty());
        assert!(leave_out_absent(&mut optional).is_empty());

        let mut required = record(directory.path(), &table(&absent, ""));
        assert!(leave_out_absent(&mut required).is_empty());
        assert_eq!(required.extension.len(), 1);
        let refused = ExtensionPrograms::check(&required, &[], std::io::sink())
            .expect_err("a required extension with no program is refused")
            .to_string();
        assert!(
            refused.starts_with(
                "invalid `[enterprise-extension.audit]` table: its program cannot run:"
            ),
            "{refused}"
        );
    }
}
