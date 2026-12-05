//! Settings from a TOML file, layered under flags and environment variables.
//!
//! clap defines every setting once: its flag, its environment variable, its
//! default, and its help heading, which names the file section it lives in.
//! The file's values become the settings' defaults, so the order is flags,
//! then environment variables, then the file, then the built-in defaults.
//! Secret settings (`hide_env_values`) also read `<VAR>_FILE`, between the
//! variable and the file.

use std::{
    collections::{BTreeMap, HashMap},
    ffi::OsString,
    fmt::Write as _,
    path::{Path, PathBuf},
};

use anyhow::{Context, bail};
use clap::{Arg, ArgMatches, Command, CommandFactory, FromArgMatches, parser::ValueSource};

use crate::secret::SecretRef;

/// How a binary's settings map to file sections.
pub struct Layout {
    /// The variable that names the file, like `CARRACK_CONFIG`.
    pub env: &'static str,
    /// The first section takes settings without a heading.
    pub sections: &'static [Section],
}

/// A file section: the settings under one clap help heading. A setting's
/// key is its field name less the first matching prefix.
pub struct Section {
    pub name: &'static str,
    pub heading: &'static str,
    pub prefixes: &'static [&'static str],
}

/// Where a default came from, when not the built-in one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    File,
    /// A secret's `<VAR>_FILE` variable.
    EnvFile(String),
}

/// What parsing found besides the settings themselves.
#[derive(Debug)]
pub struct Loaded {
    pub file: Option<PathBuf>,
    /// The command with the file's values as defaults.
    pub command: Command,
    pub matches: ArgMatches,
    /// Settings whose default came from the file or a `_FILE` variable, by id.
    pub origins: HashMap<String, Origin>,
}

impl Layout {
    /// The section and key of an argument, or `None` for arguments that are
    /// not settings (help, version, the config file itself, positionals).
    pub fn key(&self, arg: &Arg) -> Option<(&Section, String)> {
        let id = arg.get_id().as_str();
        if arg.get_long().is_none() || matches!(id, "config" | "help" | "version") || arg.is_global_set() {
            return None;
        }
        let section = arg
            .get_help_heading()
            .and_then(|heading| self.sections.iter().find(|s| s.heading == heading))
            .unwrap_or(&self.sections[0]);
        let key = section.prefixes.iter().find_map(|p| id.strip_prefix(p)).unwrap_or(id);
        Some((section, key.to_owned()))
    }

    /// Parses `args` into `T` with the file named by `--config` or the
    /// layout's variable; exits on errors, like clap's `parse`.
    pub fn parse<T: CommandFactory + FromArgMatches>(&self) -> (T, Loaded) {
        match self.try_parse(std::env::args_os()) {
            Ok(parsed) => parsed,
            Err(err) => match err.downcast::<clap::Error>() {
                Ok(err) => err.exit(),
                Err(err) => {
                    eprintln!("error: {err:#}");
                    std::process::exit(2);
                }
            },
        }
    }

    pub fn try_parse<T: CommandFactory + FromArgMatches>(
        &self,
        args: impl IntoIterator<Item = impl Into<OsString>>,
    ) -> anyhow::Result<(T, Loaded)> {
        let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
        let file =
            config_path(&args).or_else(|| std::env::var_os(self.env).filter(|v| !v.is_empty()).map(PathBuf::from));
        let table = match &file {
            Some(path) => read_table(path)?,
            None => toml::Table::new(),
        };
        let mut origins = HashMap::new();
        let mut known = Vec::new();
        let command = self.apply(T::command(), &table, &mut origins, &mut known)?;
        self.check_keys(&table, &known, file.as_deref())?;
        let matches = command.clone().try_get_matches_from(&args)?;
        let parsed = T::from_arg_matches(&matches)?;
        Ok((parsed, Loaded { file, command, matches, origins }))
    }

    fn apply(
        &self,
        mut command: Command,
        table: &toml::Table,
        origins: &mut HashMap<String, Origin>,
        known: &mut Vec<(String, String)>,
    ) -> anyhow::Result<Command> {
        let mut defaults = Vec::new();
        for arg in command.get_arguments() {
            let Some((section, key)) = self.key(arg) else { continue };
            known.push((section.name.to_owned(), key.clone()));
            let id = arg.get_id().to_string();
            let env = arg.get_env().and_then(|e| e.to_str()).map(str::to_owned);
            if arg.is_hide_env_values_set()
                && let Some(env) = &env
                && std::env::var_os(env).is_none()
                && let Some(path) = std::env::var_os(format!("{env}_FILE")).filter(|p| !p.is_empty())
            {
                defaults.push((id.clone(), vec![format!("file:{}", path.to_string_lossy())]));
                origins.insert(id, Origin::EnvFile(format!("{env}_FILE")));
                continue;
            }
            let Some(value) = table.get(section.name).and_then(|s| s.as_table()).and_then(|s| s.get(&key)) else {
                continue;
            };
            let values = toml_values(value, arg.get_value_delimiter())
                .with_context(|| format!("[{}] {key} in the config file", section.name))?;
            defaults.push((id.clone(), values));
            origins.insert(id, Origin::File);
        }
        let mut defaults: HashMap<String, Vec<String>> = defaults.into_iter().collect();
        // A value from the file or a _FILE variable satisfies a required
        // setting, which clap would otherwise refuse before seeing defaults.
        command = command.mut_args(|arg| match defaults.remove(arg.get_id().as_str()) {
            Some(values) => arg.default_values(values).required(false),
            None => arg,
        });
        let names: Vec<String> = command.get_subcommands().map(|s| s.get_name().to_owned()).collect();
        for name in names {
            let mut result = Ok(());
            command = command.mut_subcommand(&name, |sub| match self.apply(sub.clone(), table, origins, known) {
                Ok(sub) => sub,
                Err(err) => {
                    result = Err(err);
                    sub
                }
            });
            result?;
        }
        Ok(command)
    }

    fn check_keys(&self, table: &toml::Table, known: &[(String, String)], file: Option<&Path>) -> anyhow::Result<()> {
        let file = file.map(|f| f.display().to_string()).unwrap_or_default();
        for (section, entries) in table {
            if !self.sections.iter().any(|s| s.name == section) {
                let sections: Vec<&str> = self.sections.iter().map(|s| s.name).collect();
                bail!("{file}: unknown section [{section}]; sections are {}", sections.join(", "));
            }
            let Some(entries) = entries.as_table() else {
                bail!("{file}: {section} must be a [section]");
            };
            for key in entries.keys() {
                if !known.iter().any(|(s, k)| s == section && k == key) {
                    bail!("{file}: unknown setting {key} in [{section}]");
                }
            }
        }
        Ok(())
    }

    /// The settings a command resolved to, as TOML with each value's origin.
    /// Secrets show where they are read from, never their value.
    pub fn describe(&self, command: &Command, matches: &ArgMatches, origins: &HashMap<String, Origin>) -> String {
        let mut sections: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        for arg in command.get_arguments() {
            let Some((section, key)) = self.key(arg) else { continue };
            let index = self.sections.iter().position(|s| s.name == section.name).unwrap_or(0);
            let id = arg.get_id().as_str();
            let Some(raw) = matches.get_raw(id) else { continue };
            let raw: Vec<String> = raw.map(|v| v.to_string_lossy().into_owned()).collect();
            let shown: Vec<String> = if arg.is_hide_env_values_set() {
                raw.iter()
                    .map(|v| toml_string(&v.parse::<SecretRef>().map(|r| r.describe()).unwrap_or_default()))
                    .collect()
            } else {
                raw.iter().map(|v| toml_scalar(v)).collect()
            };
            let value = match (
                arg.get_num_args().is_some_and(|n| n.max_values() > 1) || arg.get_value_delimiter().is_some(),
                shown.as_slice(),
            ) {
                (false, [one]) => one.clone(),
                (_, many) => format!("[{}]", many.join(", ")),
            };
            let env = arg.get_env().map(|e| e.to_string_lossy().into_owned()).unwrap_or_default();
            let origin = match matches.value_source(id) {
                Some(ValueSource::CommandLine) => format!("--{}", arg.get_long().unwrap_or(id)),
                Some(ValueSource::EnvVariable) => env,
                _ => match origins.get(id) {
                    Some(Origin::File) => "config file".to_owned(),
                    Some(Origin::EnvFile(var)) => var.clone(),
                    None => "default".to_owned(),
                },
            };
            sections.entry(index).or_default().push(format!("{key} = {value}  # {origin}"));
        }
        let mut out = String::new();
        for (index, lines) in sections {
            let _ = writeln!(out, "[{}]", self.sections[index].name);
            for line in lines {
                let _ = writeln!(out, "{line}");
            }
            out.push('\n');
        }
        out
    }

    /// A Markdown reference of every setting of `command`, by section.
    pub fn reference(&self, command: &Command) -> String {
        let mut out = String::new();
        for section in self.sections {
            let args: Vec<(&Arg, String)> = command
                .get_arguments()
                .filter_map(|arg| self.key(arg).filter(|(s, _)| s.name == section.name).map(|(_, key)| (arg, key)))
                .collect();
            if args.is_empty() {
                continue;
            }
            let _ = writeln!(out, "### `[{}]`\n", section.name);
            let _ = writeln!(out, "| Key | Environment | Default | Description |");
            let _ = writeln!(out, "| --- | --- | --- | --- |");
            for (arg, key) in args {
                let env = arg.get_env().map(|e| e.to_string_lossy().into_owned());
                let defaults: Vec<String> =
                    arg.get_default_values().iter().map(|v| v.to_string_lossy().into_owned()).collect();
                let default = if defaults.is_empty() { String::new() } else { format!("`{}`", defaults.join(",")) };
                let help = arg.get_long_help().or(arg.get_help()).map(|h| h.to_string()).unwrap_or_default();
                let mut description = help.split_whitespace().collect::<Vec<_>>().join(" ").replace('|', "\\|");
                if !description.is_empty() && !description.ends_with('.') {
                    description.push('.');
                }
                if arg.is_hide_env_values_set() {
                    let file = env.as_deref().map(|e| format!(", or `{e}_FILE`")).unwrap_or_default();
                    let _ = write!(description, " Secret: takes `file:` and `env:` references{file}.");
                }
                let env = env.map(|e| format!("`{e}`")).unwrap_or_default();
                let _ = writeln!(out, "| `{key}` | {env} | {default} | {} |", description.trim());
            }
            out.push('\n');
        }
        out
    }
}

/// Checks that the Markdown file at `path` holds `reference` between
/// `<!-- BEGIN {name} reference -->` and `<!-- END {name} reference -->`, or
/// with `CARRACK_UPDATE_DOCS` set, writes it there. For a test that keeps a
/// generated reference current.
pub fn check_reference(path: &str, name: &str, reference: &str) {
    let (begin, end) = (format!("<!-- BEGIN {name} reference -->\n"), format!("<!-- END {name} reference -->"));
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("reading {path}: {e}"));
    let start = text.find(&begin).unwrap_or_else(|| panic!("{path} has no {begin:?}")) + begin.len();
    let stop = text[start..].find(&end).unwrap_or_else(|| panic!("{path} has no {end:?}")) + start;
    let expected = format!("\n{reference}");
    if text[start..stop] == expected {
        return;
    }
    if std::env::var_os("CARRACK_UPDATE_DOCS").is_some() {
        std::fs::write(path, format!("{}{expected}{}", &text[..start], &text[stop..])).unwrap();
        return;
    }
    panic!("{path} is out of date with the settings; run CARRACK_UPDATE_DOCS=1 cargo test to regenerate it");
}

/// The value of `--config` in `args`, read the way clap reads it.
fn config_path(args: &[OsString]) -> Option<PathBuf> {
    let mut args = args.iter().skip(1);
    while let Some(arg) = args.next() {
        let arg = arg.to_string_lossy();
        if arg == "--" {
            return None;
        }
        if arg == "--config" {
            return args.next().map(PathBuf::from);
        }
        if let Some(path) = arg.strip_prefix("--config=") {
            return Some(PathBuf::from(path));
        }
    }
    None
}

fn read_table(path: &Path) -> anyhow::Result<toml::Table> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading the config file {}", path.display()))?;
    text.parse::<toml::Table>().with_context(|| format!("parsing the config file {}", path.display()))
}

fn toml_values(value: &toml::Value, delimiter: Option<char>) -> anyhow::Result<Vec<String>> {
    let scalar = |value: &toml::Value| -> anyhow::Result<String> {
        Ok(match value {
            toml::Value::String(s) => s.clone(),
            toml::Value::Integer(i) => i.to_string(),
            toml::Value::Float(f) => f.to_string(),
            toml::Value::Boolean(b) => b.to_string(),
            other => bail!("expected a string, number, or boolean, not {}", other.type_str()),
        })
    };
    match value {
        toml::Value::Array(items) => {
            if delimiter.is_none() && items.len() > 1 {
                bail!("takes one value, not a list");
            }
            items.iter().map(scalar).collect()
        }
        value => {
            let text = scalar(value)?;
            Ok(match delimiter {
                Some(d) => text.split(d).map(str::to_owned).collect(),
                None => vec![text],
            })
        }
    }
}

fn toml_string(s: &str) -> String {
    toml::Value::String(s.to_owned()).to_string()
}

fn toml_scalar(s: &str) -> String {
    if s == "true" || s == "false" || s.parse::<i64>().is_ok() { s.to_owned() } else { toml_string(s) }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    const LAYOUT: Layout = Layout {
        env: "CARRACK_TEST_CONFIG_FILE",
        sections: &[
            Section { name: "server", heading: "Server", prefixes: &[] },
            Section { name: "gc", heading: "GC", prefixes: &["gc_"] },
        ],
    };

    #[derive(Parser, Debug)]
    struct Test {
        #[arg(long, global = true)]
        config: Option<PathBuf>,
        #[arg(long, help_heading = "Server", env = "CARRACK_TEST_P_LISTEN", default_value = "default")]
        listen: String,
        #[arg(long, help_heading = "Server", env = "CARRACK_TEST_P_PORT", default_value_t = 1)]
        port: u16,
        #[arg(long, help_heading = "Server", env = "CARRACK_TEST_P_ORIGINS", value_delimiter = ',')]
        origins: Vec<String>,
        #[arg(long, help_heading = "Server", env = "CARRACK_TEST_P_SECRET", hide_env_values = true)]
        secret: Option<SecretRef>,
        #[arg(long, help_heading = "GC", env = "CARRACK_TEST_P_GC_INTERVAL", default_value = "1h")]
        gc_interval: String,
        #[arg(long, help_heading = "GC", env = "CARRACK_TEST_P_GC_ON", default_value_t = false, action = clap::ArgAction::Set)]
        gc_on: bool,
    }

    fn file(text: &str) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("carrack.toml");
        std::fs::write(&path, text).unwrap();
        let path = path.to_str().unwrap().to_owned();
        (dir, path)
    }

    fn parse(args: &[&str]) -> anyhow::Result<(Test, Loaded)> {
        LAYOUT.try_parse::<Test>(std::iter::once("test").chain(args.iter().copied()))
    }

    // Environment variables are process-wide, so everything that sets them
    // runs in this one test, each with its own names.
    #[test]
    fn flags_then_env_then_secret_files_then_the_file_then_defaults() {
        let (_dir, path) = file(
            r#"
[server]
listen = "from-file"
port = 7
origins = ["a", "b"]
secret = "file-literal"
[gc]
interval = "2h"
on = true
"#,
        );
        let (test, _) = parse(&["--config", &path]).unwrap();
        assert_eq!(test.listen, "from-file");
        assert_eq!(test.port, 7);
        assert_eq!(test.origins, ["a", "b"]);
        assert_eq!(test.secret, Some(SecretRef::Literal("file-literal".into())));
        assert_eq!(test.gc_interval, "2h");
        assert!(test.gc_on);

        let (test, _) = parse(&[]).unwrap();
        assert_eq!((test.listen.as_str(), test.port, test.gc_interval.as_str()), ("default", 1, "1h"));

        // SAFETY: no other test reads or writes these variables.
        unsafe {
            std::env::set_var("CARRACK_TEST_P_LISTEN", "from-env");
            std::env::set_var("CARRACK_TEST_P_SECRET_FILE", "/run/secrets/x");
            std::env::set_var("CARRACK_TEST_CONFIG_FILE", &path);
        }
        let (test, loaded) = parse(&["--port", "9"]).unwrap();
        assert_eq!(test.listen, "from-env");
        assert_eq!(test.port, 9);
        assert_eq!(test.gc_interval, "2h");
        assert_eq!(test.secret, Some(SecretRef::File("/run/secrets/x".into())));
        assert_eq!(loaded.file.as_deref(), Some(Path::new(&path)));
        let described = LAYOUT.describe(&loaded.command, &loaded.matches, &loaded.origins);
        assert!(described.contains("listen = \"from-env\"  # CARRACK_TEST_P_LISTEN"), "{described}");
        assert!(described.contains("port = 9  # --port"), "{described}");
        assert!(described.contains("secret = \"file:/run/secrets/x\"  # CARRACK_TEST_P_SECRET_FILE"), "{described}");
        assert!(described.contains("[gc]\ninterval = \"2h\"  # config file"), "{described}");

        // The variable itself beats its _FILE form, and is never printed.
        unsafe { std::env::set_var("CARRACK_TEST_P_SECRET", "hunter2") };
        let (test, loaded) = parse(&["--listen=from-flag"]).unwrap();
        assert_eq!(test.listen, "from-flag");
        assert_eq!(test.secret, Some(SecretRef::Literal("hunter2".into())));
        let described = LAYOUT.describe(&loaded.command, &loaded.matches, &loaded.origins);
        assert!(!described.contains("hunter2"), "{described}");
        assert!(described.contains("secret = \"<redacted>\"  # CARRACK_TEST_P_SECRET"), "{described}");
        unsafe {
            for var in [
                "CARRACK_TEST_P_LISTEN",
                "CARRACK_TEST_P_SECRET",
                "CARRACK_TEST_P_SECRET_FILE",
                "CARRACK_TEST_CONFIG_FILE",
            ] {
                std::env::remove_var(var);
            }
        }
    }

    #[derive(Parser, Debug)]
    struct Required {
        #[arg(long, global = true)]
        config: Option<PathBuf>,
        #[arg(long, help_heading = "Server", env = "CARRACK_TEST_R_URL")]
        url: String,
        #[arg(long, help_heading = "Server", env = "CARRACK_TEST_R_SECRET", hide_env_values = true)]
        secret: SecretRef,
    }

    fn parse_required(args: &[&str]) -> anyhow::Result<Required> {
        // Its own config variable: the test above sets LAYOUT's while this one runs.
        let layout = Layout { env: "CARRACK_TEST_R_CONFIG_FILE", sections: LAYOUT.sections };
        Ok(layout.try_parse::<Required>(std::iter::once("test").chain(args.iter().copied()))?.0)
    }

    #[test]
    fn the_file_and_secret_files_satisfy_required_settings() {
        let err = parse_required(&[]).unwrap_err();
        assert_eq!(
            err.downcast_ref::<clap::Error>().map(|e| e.kind()),
            Some(clap::error::ErrorKind::MissingRequiredArgument)
        );

        let (_dir, path) = file("[server]\nurl = \"from-file\"\nsecret = \"file-literal\"\n");
        let test = parse_required(&["--config", &path]).unwrap();
        assert_eq!(test.url, "from-file");
        assert_eq!(test.secret, SecretRef::Literal("file-literal".into()));

        // SAFETY: no other test reads or writes this variable.
        unsafe { std::env::set_var("CARRACK_TEST_R_SECRET_FILE", "/run/secrets/r") };
        let test = parse_required(&["--url", "from-flag"]);
        unsafe { std::env::remove_var("CARRACK_TEST_R_SECRET_FILE") };
        let test = test.unwrap();
        assert_eq!(test.url, "from-flag");
        assert_eq!(test.secret, SecretRef::File("/run/secrets/r".into()));
    }

    #[test]
    fn refuses_unknown_and_malformed_settings() {
        let (_dir, path) = file("[gc]\nintervall = \"1h\"\n");
        let err = parse(&["--config", &path]).unwrap_err().to_string();
        assert!(err.contains("unknown setting intervall in [gc]"), "{err}");
        let (_dir, path) = file("[network]\nlisten = \"x\"\n");
        assert!(parse(&["--config", &path]).unwrap_err().to_string().contains("unknown section [network]"));
        let (_dir, path) = file("[server]\nport = \"many\"\n");
        let err = parse(&[&format!("--config={path}")]).unwrap_err();
        assert!(err.downcast_ref::<clap::Error>().is_some(), "{err}");
        let (_dir, path) = file("[server]\nport = [1, 2]\n");
        assert!(parse(&["--config", &path]).unwrap_err().to_string().contains("[server] port"));
        let (_dir, path) = file("[server\n");
        assert!(parse(&["--config", &path]).unwrap_err().to_string().contains("parsing the config file"));
        assert!(parse(&["--config", "/nonexistent/carrack.toml"]).is_err());
    }

    #[test]
    fn references_name_every_setting_once() {
        let reference = LAYOUT.reference(&Test::command());
        assert!(reference.contains("### `[gc]`"));
        assert!(reference.contains("| `interval` | `CARRACK_TEST_P_GC_INTERVAL` | `1h` |"), "{reference}");
        assert!(reference.contains("`CARRACK_TEST_P_SECRET_FILE`"), "{reference}");
        assert!(!reference.contains("| `config` |"));
    }
}
