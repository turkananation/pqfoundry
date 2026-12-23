//! Command grammar shared by the interactive prompt and `--script` input.
//!
//! ```text
//! create t=2 n=3 [max-rejections=0] [serial=NAME] [epoch=1]
//! begin
//! submit FILE
//! paste signer=<hex> role=<role> decision=<approve|reject> attestation=<hex>
//! finalize confirm
//! execute <digest-prefix>
//! reject confirm
//! verify
//! export [FILE]
//! help
//! ```
//!
//! `finalize`, `execute`, and `reject` are irreversible or terminal, so the
//! grammar itself demands the explicit `confirm` token or the typed digest
//! prefix. The interactive keys fill these in for the operator.

/// One parsed console command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Command {
    /// Create a draft ceremony.
    Create {
        /// Required approvals.
        threshold: u8,
        /// Eligible custodians.
        total: u8,
        /// Rejection budget.
        max_rejections: u8,
        /// Custody label folded into the transcript.
        serial: String,
        /// Monotonic epoch folded into the transcript.
        epoch: u32,
    },
    /// Move draft to collecting.
    Begin,
    /// Submit every approval record in a file.
    Submit {
        /// File path.
        path: String,
    },
    /// Submit one pasted approval record.
    Paste {
        /// One key=value record.
        record: String,
    },
    /// Evaluate quorum and policy.
    Finalize {
        /// Explicit confirmation token.
        confirm: bool,
    },
    /// Execute an approved ceremony.
    Execute {
        /// Hex prefix of the ceremony digest.
        prefix: String,
    },
    /// Mark the ceremony rejected.
    Reject {
        /// Explicit confirmation token.
        confirm: bool,
    },
    /// Recompute the audit chain.
    Verify,
    /// Write the custody record.
    Export {
        /// Destination; `None` uses the configured path.
        path: Option<String>,
    },
    /// Open the help overlay.
    Help,
}

/// Parses one command line.
///
/// # Errors
///
/// Returns a message naming the command or option that is wrong.
pub fn parse(line: &str) -> Result<Command, String> {
    let line = line.trim();
    if line.is_empty() {
        return Err("empty command".to_owned());
    }
    let (verb, rest) = line.split_once(' ').unwrap_or((line, ""));
    let rest = rest.trim();
    match verb {
        "create" => parse_create(rest),
        "begin" => no_arguments(rest, Command::Begin),
        "submit" if !rest.is_empty() => Ok(Command::Submit {
            path: rest.to_owned(),
        }),
        "submit" => Err("submit needs a file path".to_owned()),
        "paste" if !rest.is_empty() => Ok(Command::Paste {
            record: rest.to_owned(),
        }),
        "paste" => Err("paste needs an approval record".to_owned()),
        "finalize" => Ok(Command::Finalize {
            confirm: confirmation(rest, "finalize")?,
        }),
        "execute" => Ok(Command::Execute {
            prefix: rest.to_owned(),
        }),
        "reject" => Ok(Command::Reject {
            confirm: confirmation(rest, "reject")?,
        }),
        "verify" => no_arguments(rest, Command::Verify),
        "export" => Ok(Command::Export {
            path: (!rest.is_empty()).then(|| rest.to_owned()),
        }),
        "help" => no_arguments(rest, Command::Help),
        other => Err(format!("unknown command {other}")),
    }
}

fn no_arguments(rest: &str, command: Command) -> Result<Command, String> {
    if rest.is_empty() {
        Ok(command)
    } else {
        Err(format!("unexpected arguments: {rest}"))
    }
}

fn confirmation(rest: &str, verb: &str) -> Result<bool, String> {
    match rest {
        "" => Ok(false),
        "confirm" => Ok(true),
        other => Err(format!(
            "{verb} takes only `confirm`, not {other} (this action is irreversible)"
        )),
    }
}

fn parse_create(rest: &str) -> Result<Command, String> {
    let defaults = crate::ceremony::CeremonySpec::default();
    let mut threshold = defaults.threshold;
    let mut total = defaults.total;
    let mut max_rejections = defaults.max_rejections;
    let mut serial = defaults.serial;
    let mut epoch = defaults.epoch;
    for token in rest.split_whitespace() {
        let (key, value) = token
            .split_once('=')
            .ok_or_else(|| format!("create option {token} must be key=value"))?;
        match key {
            "t" => threshold = number(value, "t")?,
            "n" => total = number(value, "n")?,
            "max-rejections" => max_rejections = number(value, "max-rejections")?,
            "epoch" => epoch = number(value, "epoch")?,
            "serial" if !value.is_empty() => serial = value.to_owned(),
            "serial" => return Err("serial needs a value".to_owned()),
            other => return Err(format!("unknown create option {other}")),
        }
    }
    Ok(Command::Create {
        threshold,
        total,
        max_rejections,
        serial,
        epoch,
    })
}

fn number<T: std::str::FromStr>(value: &str, field: &str) -> Result<T, String> {
    value
        .parse()
        .map_err(|_| format!("{field} must be a number, got {value}"))
}
