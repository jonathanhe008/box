//! `box.toml`'s `[enterprise-extension.<name>]` table: the host program that receives copies of a box's records and may add forbid-only policy.
//!
//! | Item | Is |
//! |---|---|
//! | [`ExtensionEntry`] | one `[enterprise-extension.<name>]` table, as the operator writes it |
//! | [`CAPABILITIES`] | each capability name the extension protocol defines |
//! | [`validate`] | the check of every table, before anything is stored |

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// The one protocol a table may name.
pub(crate) const PROTOCOL: &str = "box.extension.v1";

/// Each capability the extension protocol defines, in the order the protocol lists them.
pub(crate) const CAPABILITIES: [&str; 6] =
    ["feed", "policy", "approval", "ingress", "egress", "context"];

/// What a granted capability lets the program do, as the startup line discloses it.
pub(crate) fn disclosed(capability: &str) -> &'static str {
    match capability {
        "feed" => "copies of the decision and control records it subscribes to",
        "policy" => "deny policy it pushes, which stays in force after it stops",
        "approval" => "answers that release the calls an @approve rule holds",
        "ingress" => "copies of each inbound request, its headers included",
        "egress" => "copies of each outbound exchange to the hosts it names",
        "context" => {
            "each inbound header an ingress withholds from the agent, and headers it sets on \
             egress requests"
        }
        _ => "an unknown capability",
    }
}

/// The longest extension name.
const MAXIMUM_NAME: usize = 32;

/// One `[enterprise-extension.<name>]` table, launched as a `[secret-source.<scheme>]` program is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct ExtensionEntry {
    /// The version of the contract between Box and the program.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) protocol: Option<String>,

    /// The program, as an absolute path, then its arguments.
    #[serde(default)]
    pub(crate) command: Vec<String>,

    /// The operator's plain settings that the program receives.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) pass_env: Vec<String>,

    /// The operator's credentials that the program receives.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) pass_secret_env: Vec<String>,

    /// The paths that the program reads, which no grant may reach.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) reads: Vec<String>,

    /// Other paths of the program's own, which no grant may reach.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) deny: Vec<String>,

    /// The capabilities the operator grants, which narrows what the extension requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) grant: Option<Vec<String>>,

    /// Whether a failed start refuses the box.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub(crate) required: bool,
}

fn yes() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

impl ExtensionEntry {
    /// The program path.
    pub(crate) fn program(&self) -> &str {
        self.command.first().map_or("", String::as_str)
    }

    /// The arguments after the program.
    pub(crate) fn arguments(&self) -> &[String] {
        self.command.get(1..).unwrap_or_default()
    }

    /// The checked `pass-env` and `pass-secret-env` lists, by the rules of a secret source's.
    pub(crate) fn pass_lists(
        &self,
    ) -> Result<credentials::PassLists, credentials::PassListRefusal> {
        credentials::PassLists::new(
            self.pass_env.iter().cloned(),
            self.pass_secret_env.iter().cloned(),
        )
    }

    /// A required table that runs `program` with no other key, for a test.
    #[cfg(test)]
    pub(crate) fn running(program: &str) -> Self {
        Self {
            protocol: Some(PROTOCOL.to_string()),
            command: vec![program.to_string()],
            pass_env: Vec::new(),
            pass_secret_env: Vec::new(),
            reads: Vec::new(),
            deny: Vec::new(),
            grant: None,
            required: true,
        }
    }

    /// Whether `pass-secret-env` names the variable `name`.
    pub(crate) fn passes_as_secret(&self, name: &str) -> bool {
        self.pass_lists()
            .is_ok_and(|lists| lists.passes_as_secret(name))
    }
}

/// Check each `[enterprise-extension.<name>]` table: its name, protocol, program, pass lists, protected paths,
/// and each capability it grants.
pub(crate) fn validate(entries: &BTreeMap<String, ExtensionEntry>) -> Result<(), ConfigError> {
    let mut names = entries.keys();
    if let (Some(first), Some(second)) = (names.next(), names.next()) {
        return Err(ConfigError::Extension {
            name: second.clone(),
            reason: format!(
                "a box has one enterprise extension, the organization's authority for its agent, \
                 and `[enterprise-extension.{first}]` is already declared"
            ),
        });
    }
    for (name, entry) in entries {
        if let Some(reason) = refusal(name, entry) {
            return Err(ConfigError::Extension {
                name: name.clone(),
                reason,
            });
        }
    }
    Ok(())
}

/// Why the table `name` is refused, if it is.
fn refusal(name: &str, entry: &ExtensionEntry) -> Option<String> {
    if let Some(reason) = name_refusal(name) {
        return Some(reason);
    }
    match entry.protocol.as_deref() {
        None => {
            return Some(format!(
                "`protocol` is absent; write `protocol = {PROTOCOL:?}`"
            ));
        }
        Some(PROTOCOL) => {}
        Some(other) => {
            return Some(format!(
                "`protocol` names {other:?}, and this box supports only {PROTOCOL:?}"
            ));
        }
    }
    let Some(program) = entry.command.first() else {
        return Some("`command` is absent or empty; name the program as an absolute path".into());
    };
    if !Path::new(program).is_absolute() {
        return Some(format!(
            "`command` names the program {program:?}, which is not an absolute path"
        ));
    }
    if entry.command.iter().any(|word| word.contains('\0')) {
        return Some("`command` holds a NUL character".to_string());
    }
    if let Err(refusal) = entry.pass_lists() {
        return Some(format!("it {refusal}"));
    }
    for (list, paths) in [("reads", &entry.reads), ("deny", &entry.deny)] {
        for path in paths {
            if let Some(advice) = super::secret_source::unprotectable(path) {
                return Some(format!(
                    "`{list}` entry {path:?} is not a path that Box can protect; {advice}"
                ));
            }
        }
    }
    let Some(grant) = &entry.grant else {
        return Some(format!(
            "`grant` is absent; name each capability the program may use, from {}",
            CAPABILITIES.join(", ")
        ));
    };
    grant.iter().find_map(|capability| {
        (!CAPABILITIES.contains(&capability.as_str())).then(|| {
            format!(
                "`grant` names {capability:?}, which is not a capability; a capability is one of \
                 {}",
                CAPABILITIES.join(", ")
            )
        })
    })
}

/// Why `name` cannot name an extension: a lowercase letter, then at most 31 lowercase letters,
/// digits, `_`, or `-`.
fn name_refusal(name: &str) -> Option<String> {
    let mut characters = name.chars();
    let first_is_letter = characters
        .next()
        .is_some_and(|first| first.is_ascii_lowercase());
    let rest_is_plain = characters.all(|character| {
        character.is_ascii_lowercase()
            || character.is_ascii_digit()
            || matches!(character, '_' | '-')
    });
    (!first_is_letter || !rest_is_plain || name.len() > MAXIMUM_NAME).then(|| {
        format!(
            "an extension name is a lowercase letter, then at most {} lowercase letters, digits, \
             `_`, or `-`",
            MAXIMUM_NAME - 1
        )
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fixture {
        #[serde(default, rename = "enterprise-extension")]
        extension: BTreeMap<String, ExtensionEntry>,
    }

    /// The launch keys of a table without its `grant`, for a fixture that tests the others.
    pub(crate) const PROGRAM: &str =
        "protocol = \"box.extension.v1\"\ncommand = [\"/opt/audit/bin/audit\"]\n";

    /// The keys of a table that launches one program granted `feed`.
    pub(crate) const LAUNCH: &str = concat!(
        "protocol = \"box.extension.v1\"\ncommand = [\"/opt/audit/bin/audit\"]\n",
        "grant = [\"feed\"]\n"
    );

    /// The `[enterprise-extension.<name>]` tables of `text`.
    pub(crate) fn entries(text: &str) -> BTreeMap<String, ExtensionEntry> {
        toml::from_str::<Fixture>(text)
            .expect("the test tables parse")
            .extension
    }

    fn refused(text: &str) -> String {
        validate(&entries(text))
            .expect_err("the table is refused")
            .to_string()
    }

    #[test]
    fn each_key_is_read() {
        let entries = entries(
            "[enterprise-extension.audit]\nprotocol = \"box.extension.v1\"\n\
             command = [\"/opt/audit/bin/audit\", \"--json\"]\npass-env = [\"AUDIT_URL\"]\n\
             pass-secret-env = [\"AUDIT_TOKEN\", \"AUDIT_KEY_*\"]\nreads = [\"~/.config/audit\"]\n\
             deny = [\"/var/run/audit\"]\ngrant = [\"feed\"]\nrequired = false\n",
        );
        validate(&entries).expect("the table is valid");
        let entry = &entries["audit"];
        assert_eq!(entry.program(), "/opt/audit/bin/audit");
        assert_eq!(entry.arguments(), ["--json"]);
        let lists = entry.pass_lists().expect("the lists are checked");
        assert!(lists.passes("AUDIT_URL") && !lists.passes_as_secret("AUDIT_URL"));
        assert!(lists.passes_as_secret("AUDIT_KEY_1") && lists.passes("AUDIT_TOKEN"));
        assert!(!lists.passes("HOMEBREW_PREFIX") && !entry.required);
        assert_eq!(entry.grant.as_deref(), Some(&["feed".to_string()][..]));
    }

    #[test]
    fn a_table_without_its_protocol_or_command_is_refused() {
        assert_eq!(
            refused("[enterprise-extension.audit]\ncommand = [\"/opt/audit\"]\n"),
            "invalid `[enterprise-extension.audit]` table: `protocol` is absent; write `protocol = \
             \"box.extension.v1\"`"
        );
        assert_eq!(
            refused(
                "[enterprise-extension.audit]\nprotocol = \"box.extension.v2\"\ncommand = [\"/a\"]\n"
            ),
            "invalid `[enterprise-extension.audit]` table: `protocol` names \"box.extension.v2\", and this \
             box supports only \"box.extension.v1\""
        );
        for command in ["", "command = []\n"] {
            assert_eq!(
                refused(&format!(
                    "[enterprise-extension.audit]\nprotocol = \"box.extension.v1\"\n{command}"
                )),
                "invalid `[enterprise-extension.audit]` table: `command` is absent or empty; name the \
                 program as an absolute path"
            );
        }
        assert_eq!(
            refused(
                "[enterprise-extension.audit]\nprotocol = \"box.extension.v1\"\ncommand = [\"audit\"]\n"
            ),
            "invalid `[enterprise-extension.audit]` table: `command` names the program \"audit\", which is \
             not an absolute path"
        );
    }

    #[test]
    fn a_name_that_is_not_plain_is_refused() {
        for name in [
            "Audit",
            "1audit",
            "_audit",
            "\"au.dit\"",
            "\"a b\"",
            &"a".repeat(33),
        ] {
            assert_eq!(
                refused(&format!("[enterprise-extension.{name}]\n{LAUNCH}")),
                format!(
                    "invalid `[enterprise-extension.{}]` table: an extension name is a lowercase letter, \
                     then at most 31 lowercase letters, digits, `_`, or `-`",
                    name.trim_matches('"')
                ),
                "{name}"
            );
        }
        validate(&entries(&format!(
            "[enterprise-extension.{}]\n{LAUNCH}",
            "a".repeat(32)
        )))
        .expect("32 characters is the longest name");
        validate(&entries(&format!("[enterprise-extension.a-b_9]\n{LAUNCH}")))
            .expect("digits, `_`, and `-` follow a letter");
    }

    /// **No pass list inherits the environment**: `*`, `PATH`, `HOME`, and malformed entries are
    /// refused as a secret source refuses them.
    #[test]
    fn a_pass_list_entry_that_would_inherit_or_has_no_effect_is_refused() {
        for (list, entry, problem) in [
            ("pass-env", "*", "passes the whole environment"),
            (
                "pass-secret-env",
                "PATH",
                "has no effect, because each program gets a fixed `PATH`",
            ),
            (
                "pass-env",
                "HOME",
                "has no effect, because each program gets the operator's `HOME`",
            ),
            ("pass-env", "", "names no variable"),
            (
                "pass-env",
                "A=B",
                "holds `=` or a NUL, and no variable name holds one",
            ),
            (
                "pass-secret-env",
                "A*B",
                "holds `*` before its end, and only a last `*` makes a prefix",
            ),
        ] {
            let named = match entry.split_once('=') {
                Some((start, _)) => format!("an entry that starts with {start:?}"),
                None => format!("the entry {entry:?}"),
            };
            assert_eq!(
                refused(&format!(
                    "[enterprise-extension.audit]\n{LAUNCH}{list} = [{entry:?}]\n"
                )),
                format!(
                    "invalid `[enterprise-extension.audit]` table: it has {named} in `{list}`, which {problem}"
                ),
            );
        }
    }

    /// **A pass-list refusal never echoes what follows `=`**, which can be a credential value, and
    /// a NUL anywhere in the table is refused.
    #[test]
    fn a_refusal_never_echoes_a_value_and_a_nul_is_refused() {
        let refusal = refused(&format!(
            "[enterprise-extension.audit]\n{LAUNCH}pass-secret-env = [\"TOKEN=s3cr3t-value\"]\n"
        ));
        assert!(!refusal.contains("s3cr3t-value"), "{refusal}");
        assert!(
            refusal.contains("an entry that starts with \"TOKEN\""),
            "{refusal}"
        );
        assert!(
            refused(&format!(
                "[enterprise-extension.audit]\n{LAUNCH}pass-env = [\"A\\u0000B\"]\n"
            ))
            .contains("holds `=` or a NUL")
        );
        assert_eq!(
            refused(
                "[enterprise-extension.audit]\nprotocol = \"box.extension.v1\"\n\
                 command = [\"/opt/audit\", \"a\\u0000b\"]\n"
            ),
            "invalid `[enterprise-extension.audit]` table: `command` holds a NUL character"
        );
    }

    #[test]
    fn an_unknown_capability_or_unprotectable_path_is_refused() {
        assert_eq!(
            refused(&format!(
                "[enterprise-extension.audit]\n{PROGRAM}grant = [\"feed\", \"facts\"]\n"
            )),
            format!(
                "invalid `[enterprise-extension.audit]` table: `grant` names \"facts\", which is not a \
                 capability; a capability is one of {}",
                CAPABILITIES.join(", ")
            )
        );
        assert_eq!(
            refused(&format!(
                "[enterprise-extension.audit]\n{LAUNCH}reads = [\"etc/audit\"]\n"
            )),
            "invalid `[enterprise-extension.audit]` table: `reads` entry \"etc/audit\" is not a path that \
             Box can protect; write an absolute path, or one that begins with `~/`"
        );
    }

    /// **A box has one enterprise extension**: a second table is refused at load, naming both.
    #[test]
    fn a_second_table_is_refused() {
        assert_eq!(
            refused(&format!(
                "[enterprise-extension.audit]\n{LAUNCH}[enterprise-extension.second]\n{LAUNCH}"
            )),
            "invalid `[enterprise-extension.second]` table: a box has one enterprise extension, the \
             organization's authority for its agent, and `[enterprise-extension.audit]` is already declared"
        );
    }

    /// **`grant` is required**, so no table grants every capability by leaving it out.
    #[test]
    fn a_table_without_grant_is_refused() {
        assert_eq!(
            refused(&format!("[enterprise-extension.audit]\n{PROGRAM}")),
            format!(
                "invalid `[enterprise-extension.audit]` table: `grant` is absent; name each capability the \
                 program may use, from {}",
                CAPABILITIES.join(", ")
            )
        );
    }

    #[test]
    fn an_unknown_key_is_a_parse_error() {
        for key in ["env = { A = \"1\" }", "inherit_env = false"] {
            let error =
                toml::from_str::<Fixture>(&format!("[enterprise-extension.audit]\n{key}\n"))
                    .expect_err("the table takes the secret-source launch keys");
            assert!(
                error.message().contains(
                    "expected one of `protocol`, `command`, `pass-env`, `pass-secret-env`, \
                     `reads`, `deny`, `grant`, `required`"
                ),
                "{error}"
            );
        }
    }

    #[test]
    fn a_stored_table_keeps_each_key_and_omits_each_default() {
        let entries = entries(&format!(
            "[enterprise-extension.audit]\n{PROGRAM}pass-env = [\"AUDIT_URL\"]\ngrant = [\"feed\"]\n"
        ));
        let stored = toml::to_string(&entries["audit"]).expect("the table serializes");
        assert_eq!(
            stored,
            "protocol = \"box.extension.v1\"\ncommand = [\"/opt/audit/bin/audit\"]\n\
             pass-env = [\"AUDIT_URL\"]\ngrant = [\"feed\"]\n"
        );
        assert_eq!(
            toml::from_str::<ExtensionEntry>(&stored).expect("the stored table parses"),
            entries["audit"]
        );
    }
}
