//! `[gateway]`: settings that apply to every request through the box's egress gateway.

use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// The box-wide egress gateway settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Gateway {
    /// The hosts whose plain `http://` request to port 80 the gateway decides and sends as
    /// `https://` on port 443.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) upgrade_http: Vec<String>,
    /// The Smithy 2.0 JSON AST models whose services declare per-operation actions, read when the
    /// box starts, before its workload, each on the routes it names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) smithy_models: Vec<SmithyModel>,
}

/// One `[gateway] smithy_models` entry: a model, and the `[egress.<route>]` entries whose
/// destinations its operations are identified on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SmithyModel {
    /// The model's absolute path.
    pub(crate) path: PathBuf,
    /// The `[egress.<route>]` names; a request to another destination is never one of its
    /// operations.
    pub(crate) routes: Vec<String>,
}

impl Gateway {
    pub(super) fn is_default(&self) -> bool {
        self.upgrade_http.is_empty() && self.smithy_models.is_empty()
    }

    /// Refuse an `upgrade_http` entry that is not one host name, and a `smithy_models` entry whose
    /// path is not absolute or that names no route.
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        for model in &self.smithy_models {
            if !model.path.is_absolute() {
                return Err(ConfigError::Contract {
                    reason: format!(
                        "`[gateway] smithy_models` entry {:?} is not an absolute path; write the \
                         model's full path, such as \"/etc/box/orders.smithy.json\"",
                        model.path.display().to_string()
                    ),
                });
            }
            if model.routes.is_empty() {
                return Err(ConfigError::Contract {
                    reason: format!(
                        "`[gateway] smithy_models` entry {:?} names no route; list the \
                         `[egress.<route>]` entries its service is reached on, such as \
                         routes = [\"orders\"]",
                        model.path.display().to_string()
                    ),
                });
            }
        }
        for entry in &self.upgrade_http {
            if let Some(reason) = not_a_host_name(entry) {
                return Err(ConfigError::Contract {
                    reason: format!(
                        "`[gateway] upgrade_http` entry {entry:?} is not a host name: {reason}; \
                         write a host name alone, such as \"static.rust-lang.org\""
                    ),
                });
            }
        }
        Ok(())
    }
}

impl Gateway {
    /// Refuse a model route that names no `[egress.<route>]` entry, and a route a model covers
    /// whose envelope declares no `input` member, since its typed body would be nothing.
    pub(super) fn validate_routes(
        &self,
        egress: &std::collections::BTreeMap<String, super::egress::EgressEntry>,
    ) -> Result<(), ConfigError> {
        for model in &self.smithy_models {
            for route in &model.routes {
                let Some(entry) = egress.get(route) else {
                    return Err(ConfigError::Contract {
                        reason: format!(
                            "`[gateway] smithy_models` entry {:?} names route {route:?}, which \
                             is no `[egress.<route>]` entry; name the route its service is \
                             reached on",
                            model.path.display().to_string()
                        ),
                    });
                };
                if entry
                    .envelope
                    .as_ref()
                    .is_some_and(|envelope| envelope.input.is_none())
                {
                    return Err(ConfigError::Contract {
                        reason: format!(
                            "`[egress.{route}.envelope]` declares no `input` member, and \
                             `[gateway] smithy_models` entry {:?} types the route's operations; \
                             name the member that holds the input",
                            model.path.display().to_string()
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    /// Each route a model covers.
    pub(crate) fn model_routes(&self) -> std::collections::BTreeSet<&str> {
        self.smithy_models
            .iter()
            .flat_map(|model| model.routes.iter().map(String::as_str))
            .collect()
    }
}

/// Why `entry` is not a host name the gateway can upgrade, or `None` when it is one.
fn not_a_host_name(entry: &str) -> Option<&'static str> {
    if entry.contains("://") {
        return Some("it names a scheme");
    }
    if entry.contains('*') {
        return Some("it is a wildcard");
    }
    let bare = entry
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(entry);
    if bare.parse::<IpAddr>().is_ok() {
        return Some("it is an IP address");
    }
    if entry.contains(':') {
        return Some("it names a port");
    }
    if entry.contains('/') {
        return Some("it names a path");
    }
    let host = egress_gateway::normalize_host(entry);
    if !host.is_empty()
        && (host.parse::<IpAddr>().is_ok()
            || host
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'.'))
    {
        return Some("it is an IP address");
    }
    super::unbindable_host_name(entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gateway(entries: &[&str]) -> Gateway {
        Gateway {
            upgrade_http: entries.iter().map(|entry| entry.to_string()).collect(),
            smithy_models: Vec::new(),
        }
    }

    #[test]
    fn a_smithy_model_is_named_by_an_absolute_path_and_its_routes() {
        let model = |path: &str, routes: &[&str]| SmithyModel {
            path: PathBuf::from(path),
            routes: routes.iter().map(|route| route.to_string()).collect(),
        };
        let mut models = gateway(&[]);
        assert!(models.is_default());
        models.smithy_models = vec![model("/etc/box/orders.smithy.json", &["orders"])];
        assert!(models.validate().is_ok());
        assert!(!models.is_default(), "a declared model is stored");
        models.smithy_models = vec![model("orders.smithy.json", &["orders"])];
        let error = models.validate().expect_err("a relative path").to_string();
        assert!(error.contains("`[gateway] smithy_models`"), "{error}");
        assert!(error.contains("not an absolute path"), "{error}");
        models.smithy_models = vec![model("/etc/box/orders.smithy.json", &[])];
        let error = models.validate().expect_err("no route").to_string();
        assert!(error.contains("names no route"), "{error}");
        let parsed: Gateway = toml::from_str(
            "smithy_models = [{ path = \"/etc/box/orders.smithy.json\", routes = [\"orders\"] }]",
        )
        .expect("the table form parses");
        assert_eq!(
            parsed.smithy_models,
            [model("/etc/box/orders.smithy.json", &["orders"])]
        );
        for refused in [
            "smithy_models = [\"/etc/box/orders.smithy.json\"]",
            "smithy_models = [{ path = \"/etc/box/orders.smithy.json\" }]",
        ] {
            assert!(toml::from_str::<Gateway>(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_host_name_is_accepted() {
        for entry in [
            "static.rust-lang.org",
            "Static.Rust-Lang.Org",
            "static.rust-lang.org.",
            "localhost",
            "my_host.internal",
        ] {
            assert!(gateway(&[entry]).validate().is_ok(), "{entry:?}");
        }
        assert!(gateway(&[]).validate().is_ok());
        assert!(gateway(&[]).is_default());
    }

    #[test]
    fn an_entry_that_is_not_a_host_name_is_refused_with_its_reason() {
        for (entry, reason) in [
            ("http://static.rust-lang.org", "it names a scheme"),
            ("https://static.rust-lang.org", "it names a scheme"),
            ("static.rust-lang.org:80", "it names a port"),
            ("static.rust-lang.org:443", "it names a port"),
            ("*.rust-lang.org", "it is a wildcard"),
            ("*", "it is a wildcard"),
            ("127.0.0.1", "it is an IP address"),
            ("::1", "it is an IP address"),
            ("[::1]", "it is an IP address"),
            ("2001:db8::1", "it is an IP address"),
            ("10.0.0", "it is an IP address"),
            ("static.rust-lang.org/dist", "it names a path"),
            ("", "it is empty"),
            ("...", "it is empty"),
            ("static rust", "a character other than"),
            ("bücher.example", "a character other than"),
            ("static..rust-lang.org", "an empty label"),
            ("0x7f.1", "ends in a number"),
            ("static.rust-lang.0x10", "ends in a number"),
            (
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.rust-lang.org",
                "longer than DNS allows",
            ),
        ] {
            let error = gateway(&["static.rust-lang.org", entry])
                .validate()
                .expect_err(entry)
                .to_string();
            assert!(error.contains(reason), "{entry:?}: {error}");
            assert!(error.contains("`[gateway] upgrade_http`"), "{error}");
        }
    }
}
