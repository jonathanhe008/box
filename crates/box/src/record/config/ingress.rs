//! `box.toml`'s `[[agent.ingress]]` list: where callers reach the agent.

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// One `[[agent.ingress]]` entry: the box listens on `listen`, and relays each connection to the
/// agent's `workload_port`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ingress {
    /// The address the box binds in its own network, such as `"0.0.0.0:8080"`.
    pub(crate) listen: String,
    /// The port the agent listens on in its own network.
    pub(crate) workload_port: u16,
    /// How the relay reads what it carries: `tcp` relays bytes alone, and `http` also reads each
    /// HTTP/1.1 request, which opens an invocation.
    #[serde(default, skip_serializing_if = "Protocol::is_tcp")]
    pub(crate) protocol: Protocol,
    /// The request headers the box removes from each request head before the agent reads it, and
    /// hands to the extensions granted `context`; HTTP mode only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) withhold: Vec<String>,
}

/// The most headers one `withhold` list names.
const MAX_WITHHELD: usize = 16;

/// How one `[[agent.ingress]]` relay reads its connections.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Protocol {
    /// Bytes alone.
    #[default]
    Tcp,
    /// HTTP/1.1, read as it is relayed: each request gets a box-authored invocation id.
    Http,
}

impl Protocol {
    fn is_tcp(&self) -> bool {
        *self == Self::Tcp
    }
}

/// The most entries one `[[agent.ingress]]` list may hold.
pub(crate) const MAX_LISTENERS: usize = 5;

/// Refuse a list no run could honor: each entry, and the rules that span entries.
pub(crate) fn validate_all(entries: &[Ingress], owner: &str) -> Result<(), ConfigError> {
    let refuse = |reason: String| refusal(owner, reason);
    if entries.len() > MAX_LISTENERS {
        return Err(refuse(format!(
            "{} entries declared; an agent may declare at most {MAX_LISTENERS}",
            entries.len()
        )));
    }
    for entry in entries {
        entry.validate(owner)?;
    }
    for (index, entry) in entries.iter().enumerate() {
        let listen = entry.listen_port();
        for other in &entries[index + 1..] {
            if listen.is_some() && listen == other.listen_port() {
                return Err(refuse(format!(
                    "two entries listen on port {}; each entry needs its own `listen` port",
                    listen.unwrap_or_default()
                )));
            }
            if entry.workload_port == other.workload_port {
                return Err(refuse(format!(
                    "two entries relay to `workload_port` {}; each entry needs its own port",
                    entry.workload_port
                )));
            }
        }
        if cfg!(target_os = "macos")
            && let Some(port) = listen
            && let Some(other) = entries
                .iter()
                .find(|other| other.workload_port == port && !std::ptr::eq(*other, entry))
        {
            return Err(refuse(format!(
                "`listen` port {port} is also the `workload_port` of the entry listening on {:?}; \
                 on macOS the agent shares the host's network, so the box and the agent cannot \
                 listen on one port",
                other.listen
            )));
        }
    }
    Ok(())
}

/// A refusal of an `[[agent.ingress]]` list or entry, naming the table `owner` that declares it.
fn refusal(owner: &str, reason: String) -> ConfigError {
    ConfigError::Process {
        table: format!("[{}.ingress]]", owner.trim_end_matches(']')),
        reason,
    }
}

impl Ingress {
    /// The address the box binds, or `None` when `listen` is not an IP address and port.
    pub(crate) fn listen_address(&self) -> Option<std::net::SocketAddr> {
        self.listen.parse().ok()
    }

    /// The port the box binds, or `None` when `listen` is not an IP address and port.
    fn listen_port(&self) -> Option<u16> {
        self.listen_address().map(|address| address.port())
    }

    /// Refuse an `ingress` no run could honor, naming the table `owner` that declares it.
    pub(crate) fn validate(&self, owner: &str) -> Result<(), ConfigError> {
        let refuse = |reason: String| refusal(owner, reason);
        match self.listen_address() {
            None => {
                return Err(refuse(format!(
                    "`listen` {:?} is not an IP address and port, such as \"0.0.0.0:8080\"",
                    self.listen
                )));
            }
            Some(address) if address.port() == 0 => {
                return Err(refuse("the `listen` port must not be 0".into()));
            }
            Some(_) => {}
        }
        if self.workload_port == 0 {
            return Err(refuse("`workload_port` must not be 0".into()));
        }
        if cfg!(target_os = "macos") && self.listen_port() == Some(self.workload_port) {
            return Err(refuse(format!(
                "`listen` and `workload_port` are both {}; on macOS the agent shares the host's \
                 network, so the box and the agent cannot listen on one port",
                self.workload_port
            )));
        }
        self.validate_withhold().map_err(refuse)
    }

    /// The headers this entry withholds, in lowercase.
    pub(crate) fn withheld(&self) -> Vec<String> {
        self.withhold
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect()
    }

    /// Refuse a `withhold` list no relay could honor.
    fn validate_withhold(&self) -> Result<(), String> {
        if self.withhold.is_empty() {
            return Ok(());
        }
        if self.protocol != Protocol::Http {
            return Err(
                "`withhold` needs `protocol = \"http\"`: only an HTTP relay reads the request \
                 heads it removes headers from"
                    .into(),
            );
        }
        if self.withhold.len() > MAX_WITHHELD {
            return Err(format!(
                "`withhold` names {} headers; at most {MAX_WITHHELD}",
                self.withhold.len()
            ));
        }
        let mut seen: Vec<String> = Vec::with_capacity(self.withhold.len());
        for name in &self.withhold {
            if !::ingress::is_header_name(name) {
                return Err(format!(
                    "`withhold` names {name:?}, which is not an HTTP header name of 1 to 128 bytes"
                ));
            }
            let lowercase = name.to_ascii_lowercase();
            if !::ingress::may_withhold(&lowercase) {
                return Err(format!(
                    "`withhold` names `{lowercase}`, which frames or routes the request, so the \
                     agent must read it"
                ));
            }
            if seen.contains(&lowercase) {
                return Err(format!("`withhold` names `{lowercase}` twice"));
            }
            seen.push(lowercase);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Ingress, MAX_LISTENERS, MAX_WITHHELD, validate_all};

    fn ingress(listen: &str, workload_port: u16) -> Ingress {
        Ingress {
            listen: listen.into(),
            workload_port,
            protocol: super::Protocol::Tcp,
            withhold: Vec::new(),
        }
    }

    fn withholding(protocol: super::Protocol, names: &[&str]) -> Ingress {
        Ingress {
            protocol,
            withhold: names.iter().map(|name| (*name).to_string()).collect(),
            ..ingress("0.0.0.0:8080", 8081)
        }
    }

    /// **A withhold list needs HTTP mode**, names header tokens once each in any case, never a
    /// header that frames or routes the request, and at most 16; it is stored as written and read
    /// in lowercase, and an entry without one stores no key.
    #[test]
    fn a_withhold_list_is_http_only_and_refuses_framing_headers() {
        use super::Protocol::{Http, Tcp};
        let accepted = withholding(Http, &["Txn-Token", "x-other"]);
        accepted.validate("[agent]").expect("accepted");
        assert_eq!(accepted.withheld(), ["txn-token", "x-other"]);
        let refused = |entry: Ingress, expected: &str| {
            let reason = refusal(&entry);
            assert!(reason.contains(expected), "{reason}");
            assert!(reason.contains("[[agent.ingress]]"), "{reason}");
        };
        refused(
            withholding(Tcp, &["txn-token"]),
            "needs `protocol = \"http\"`",
        );
        for framing in ["Host", "content-length", "Transfer-Encoding", "CONNECTION"] {
            refused(
                withholding(Http, &[framing]),
                "frames or routes the request",
            );
        }
        for bad in ["", "x bad", "x:y", "x\r\ny"] {
            refused(withholding(Http, &[bad]), "not an HTTP header name");
        }
        refused(withholding(Http, &["x-a", "X-A"]), "names `x-a` twice");
        let many: Vec<String> = (0..=MAX_WITHHELD)
            .map(|index| format!("x-{index}"))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        refused(withholding(Http, &many), "at most 16");
        withholding(Http, &many[..MAX_WITHHELD])
            .validate("[agent]")
            .expect("16 are accepted");
        assert!(
            !toml::to_string(&ingress("0.0.0.0:8080", 8081))
                .expect("stored")
                .contains("withhold")
        );
        let parsed: Ingress = toml::from_str(
            "listen = \"0.0.0.0:8080\"\nworkload_port = 8081\nprotocol = \"http\"\n\
             withhold = [\"Txn-Token\"]\n",
        )
        .expect("parses");
        assert_eq!(parsed.withhold, ["Txn-Token"]);
    }

    #[test]
    fn the_protocol_is_tcp_unless_it_says_http_and_a_tcp_entry_stores_no_key() {
        let parse = |protocol: &str| {
            toml::from_str::<Ingress>(&format!(
                "listen = \"0.0.0.0:8080\"\nworkload_port = 8081\n{protocol}"
            ))
        };
        let tcp = parse("").expect("no key");
        assert_eq!(tcp.protocol, super::Protocol::Tcp);
        assert_eq!(
            parse("protocol = \"tcp\"\n").expect("tcp").protocol,
            super::Protocol::Tcp
        );
        let http = parse("protocol = \"http\"\n").expect("http");
        assert_eq!(http.protocol, super::Protocol::Http);
        for refused in [
            "protocol = \"HTTP\"\n",
            "protocol = \"h2\"\n",
            "protocol = 1\n",
        ] {
            assert!(parse(refused).is_err(), "{refused:?}");
        }
        assert!(
            !toml::to_string(&tcp).expect("stored").contains("protocol"),
            "a record with a tcp entry reads as before"
        );
        assert!(
            toml::to_string(&http)
                .expect("stored")
                .contains("protocol = \"http\"")
        );
    }

    fn refusal(ingress: &Ingress) -> String {
        ingress
            .validate("[agent]")
            .expect_err("the ingress must be refused")
            .to_string()
    }

    #[test]
    fn a_refusal_names_the_ingress_table() {
        assert!(refusal(&ingress("0.0.0.0:0", 8081)).contains("[[agent.ingress]]"));
    }

    #[test]
    fn a_listen_value_that_is_not_an_address_and_port_is_refused() {
        for listen in ["localhost:8080", "0.0.0.0", "8080", ""] {
            assert!(
                refusal(&ingress(listen, 8081)).contains("is not an IP address and port"),
                "{listen:?} must be refused"
            );
        }
    }

    #[test]
    fn a_zero_port_is_refused() {
        assert!(refusal(&ingress("0.0.0.0:0", 8081)).contains("`listen` port"));
        assert!(refusal(&ingress("0.0.0.0:8080", 0)).contains("`workload_port`"));
    }

    #[test]
    fn a_listen_port_and_a_different_workload_port_are_accepted() {
        ingress("127.0.0.1:8080", 8081)
            .validate("[agent]")
            .expect("the ingress is accepted");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn one_port_for_listen_and_workload_port_is_refused_on_macos() {
        assert!(refusal(&ingress("127.0.0.1:8080", 8080)).contains("cannot listen on one port"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn one_port_for_listen_and_workload_port_is_accepted_on_linux() {
        ingress("0.0.0.0:8080", 8080)
            .validate("[agent]")
            .expect("the agent's port is in its own network");
    }

    fn list_refusal(entries: &[Ingress]) -> String {
        validate_all(entries, "[agent]")
            .expect_err("the list must be refused")
            .to_string()
    }

    #[test]
    fn several_entries_on_distinct_ports_are_accepted() {
        let entries = [
            ingress("0.0.0.0:8080", 18080),
            ingress("0.0.0.0:8000", 18000),
            ingress("0.0.0.0:9000", 19000),
        ];
        validate_all(&entries, "[agent]").expect("three listeners on their own ports are accepted");
    }

    #[test]
    fn more_entries_than_the_limit_are_refused() {
        let entries: Vec<Ingress> = (0..=MAX_LISTENERS as u16)
            .map(|index| ingress(&format!("0.0.0.0:{}", 8080 + index), 18080 + index))
            .collect();
        assert!(list_refusal(&entries).contains("at most 5"));
        validate_all(&entries[..MAX_LISTENERS], "[agent]").expect("five listeners are accepted");
    }

    #[test]
    fn two_entries_on_one_listen_port_are_refused() {
        let entries = [
            ingress("0.0.0.0:8080", 18080),
            ingress("127.0.0.1:8080", 18081),
        ];
        assert!(list_refusal(&entries).contains("own `listen` port"));
    }

    #[test]
    fn two_entries_on_one_workload_port_are_refused() {
        let entries = [
            ingress("0.0.0.0:8080", 18080),
            ingress("0.0.0.0:8081", 18080),
        ];
        assert!(list_refusal(&entries).contains("own port"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_listen_port_that_is_another_entrys_workload_port_is_refused_on_macos() {
        let entries = [ingress("0.0.0.0:8000", 8080), ingress("0.0.0.0:8080", 8000)];
        assert!(list_refusal(&entries).contains("cannot listen on one port"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn each_port_mapped_to_itself_is_accepted_on_linux() {
        let entries = [ingress("0.0.0.0:8080", 8080), ingress("0.0.0.0:8000", 8000)];
        validate_all(&entries, "[agent]").expect("the agent's ports are in its own network");
    }

    #[test]
    fn an_unknown_key_is_refused() {
        let parsed = toml::from_str::<Ingress>(
            "listen = \"0.0.0.0:8080\"\nworkload_port = 8081\nport = 1\n",
        );
        assert!(
            parsed.is_err(),
            "deny_unknown_fields must reject an unknown key"
        );
    }
}
