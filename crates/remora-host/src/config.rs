//! Optional `host.toml` configuration parser, validator, and serializer for
//! Remora Host (zero external dependencies).

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// File name inside the host data directory.
pub const CONFIG_FILE_NAME: &str = "host.toml";
/// Maximum accepted `host.toml` file size in bytes (64 KiB).
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;
/// Minimum allowed capture/display scale factor.
pub const MIN_SCALE: f64 = 0.5;
/// Maximum allowed capture/display scale factor.
pub const MAX_SCALE: f64 = 4.0;

/// Bitmap compression strategy configured in `host.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CompressionMode {
    /// Use Planar RLE when supported by the client and smaller than raw 32 bpp.
    #[default]
    Auto,
    /// Prefer Planar RLE compression.
    Planar,
    /// Send uncompressed 32 bpp bitmaps only.
    None,
}

impl CompressionMode {
    /// Returns the canonical `host.toml` string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            CompressionMode::Auto => "auto",
            CompressionMode::Planar => "planar",
            CompressionMode::None => "none",
        }
    }
}

impl fmt::Display for CompressionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CompressionMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auto" => Ok(CompressionMode::Auto),
            "planar" => Ok(CompressionMode::Planar),
            "none" => Ok(CompressionMode::None),
            other => Err(format!(
                "invalid compression mode {other:?}; expected \"auto\", \"planar\", or \"none\""
            )),
        }
    }
}

/// Parse, validation, or I/O error for `host.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub line: Option<usize>,
    pub message: String,
}

impl ConfigError {
    fn at(line: usize, message: impl Into<String>) -> Self {
        Self {
            line: Some(line),
            message: message.into(),
        }
    }

    fn global(message: impl Into<String>) -> Self {
        Self {
            line: None,
            message: message.into(),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(n) => write!(f, "{CONFIG_FILE_NAME} line {n}: {}", self.message),
            None => write!(f, "{CONFIG_FILE_NAME}: {}", self.message),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Persistent configuration stored in `host.toml`.
#[derive(Debug, Clone, PartialEq)]
pub struct HostFileConfig {
    /// Local IP address or interface address to bind.
    pub bind: String,
    /// TCP port to listen on (must be `> 0`).
    pub port: u16,
    /// Display/capture scale factor (`0.5..=4.0`).
    pub scale: f64,
    /// Bitmap compression preference.
    pub compression: CompressionMode,
    /// Whether clipboard sharing starts enabled (defaults to `false`).
    pub clipboard: bool,
    /// Whether cursor shape updates are sent (defaults to `true`).
    pub cursor: bool,
    /// Idle disconnect timeout in seconds (`0` disables idle timeout).
    pub idle_timeout_secs: u64,
}

impl Default for HostFileConfig {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0".to_string(),
            port: 3390,
            scale: 1.0,
            compression: CompressionMode::Auto,
            clipboard: false,
            cursor: true,
            idle_timeout_secs: 0,
        }
    }
}

/// Returns the default `host.toml` path inside `data_dir`.
pub fn config_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CONFIG_FILE_NAME)
}

impl HostFileConfig {
    /// Validates all fields against protocol and safety bounds.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_bind(&self.bind).map_err(ConfigError::global)?;
        if self.port == 0 {
            return Err(ConfigError::global("port must be between 1 and 65535"));
        }
        if !self.scale.is_finite() || !(MIN_SCALE..=MAX_SCALE).contains(&self.scale) {
            return Err(ConfigError::global(format!(
                "scale {} must be finite and within {MIN_SCALE}..={MAX_SCALE}",
                self.scale
            )));
        }
        Ok(())
    }

    /// Parses and validates a `host.toml` document.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        if input.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::global(format!(
                "config exceeds {MAX_CONFIG_BYTES} byte limit ({} bytes)",
                input.len()
            )));
        }
        let input = input.strip_prefix('\u{FEFF}').unwrap_or(input);
        let mut cfg = Self::default();
        let mut seen_mask: u8 = 0;

        for (idx, raw_line) in input.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.starts_with('[') {
                return Err(ConfigError::at(
                    line_no,
                    "TOML table headers are not supported",
                ));
            }
            let Some((raw_key, raw_rhs)) = trimmed.split_once('=') else {
                return Err(ConfigError::at(line_no, "expected `key = value`"));
            };
            let key = raw_key.trim();
            let bit = key_bit(key)
                .ok_or_else(|| ConfigError::at(line_no, format!("unknown config key {key:?}")))?;
            if seen_mask & bit != 0 {
                return Err(ConfigError::at(line_no, format!("duplicate key {key:?}")));
            }
            seen_mask |= bit;

            let (val, quoted) = parse_value(raw_rhs, line_no, key)?;
            match key {
                "bind" => {
                    validate_bind(&val).map_err(|m| ConfigError::at(line_no, m))?;
                    cfg.bind = val;
                }
                "port" => {
                    if quoted {
                        return Err(ConfigError::at(line_no, "port must be an integer"));
                    }
                    let port: u16 = val
                        .parse()
                        .map_err(|_| ConfigError::at(line_no, format!("invalid port {val:?}")))?;
                    if port == 0 {
                        return Err(ConfigError::at(line_no, "port must be between 1 and 65535"));
                    }
                    cfg.port = port;
                }
                "scale" => {
                    if quoted {
                        return Err(ConfigError::at(line_no, "scale must be a number"));
                    }
                    let scale: f64 = val
                        .parse()
                        .map_err(|_| ConfigError::at(line_no, format!("invalid scale {val:?}")))?;
                    if !scale.is_finite() || !(MIN_SCALE..=MAX_SCALE).contains(&scale) {
                        return Err(ConfigError::at(
                            line_no,
                            format!(
                                "scale {scale} must be finite and within {MIN_SCALE}..={MAX_SCALE}"
                            ),
                        ));
                    }
                    cfg.scale = scale;
                }
                "compression" => {
                    cfg.compression = val.parse().map_err(|m| ConfigError::at(line_no, m))?;
                }
                "clipboard" => {
                    if quoted {
                        return Err(ConfigError::at(line_no, "clipboard must be a boolean"));
                    }
                    cfg.clipboard = parse_bool(&val, line_no, "clipboard")?;
                }
                "cursor" => {
                    if quoted {
                        return Err(ConfigError::at(line_no, "cursor must be a boolean"));
                    }
                    cfg.cursor = parse_bool(&val, line_no, "cursor")?;
                }
                "idle_timeout_secs" => {
                    if quoted {
                        return Err(ConfigError::at(
                            line_no,
                            "idle_timeout_secs must be an integer",
                        ));
                    }
                    cfg.idle_timeout_secs = val.parse().map_err(|_| {
                        ConfigError::at(line_no, format!("invalid idle_timeout_secs {val:?}"))
                    })?;
                }
                _ => unreachable!("key_bit matched all valid keys"),
            }
        }

        cfg.validate()?;
        Ok(cfg)
    }

    /// Serializes this configuration as a pure-LF `host.toml` string after
    /// validating all fields.
    pub fn to_toml_string(&self) -> Result<String, ConfigError> {
        self.validate()?;
        let bind_escaped = escape_basic_string(&self.bind);
        let scale_str = {
            let s = format!("{}", self.scale);
            if s.contains('.') || s.contains('e') || s.contains('E') {
                s
            } else {
                format!("{s}.0")
            }
        };
        Ok(format!(
            "# Remora Host configuration\n\n\
             bind = \"{bind_escaped}\"\n\
             port = {}\n\
             scale = {scale_str}\n\
             compression = \"{}\"\n\
             clipboard = {}\n\
             cursor = {}\n\
             idle_timeout_secs = {}\n",
            self.port,
            self.compression.as_str(),
            self.clipboard,
            self.cursor,
            self.idle_timeout_secs
        ))
    }

    /// Reads and parses `host.toml` from `path`.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let meta = std::fs::metadata(path)
            .map_err(|e| ConfigError::global(format!("cannot read {}: {e}", path.display())))?;
        if meta.len() > MAX_CONFIG_BYTES as u64 {
            return Err(ConfigError::global(format!(
                "{} exceeds {MAX_CONFIG_BYTES} byte limit ({} bytes)",
                path.display(),
                meta.len()
            )));
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::global(format!("cannot read {}: {e}", path.display())))?;
        Self::from_toml_str(&text)
    }

    /// Loads `host.toml` from `path`, returning [`HostFileConfig::default`] if
    /// the file does not exist.
    pub fn load_or_default(path: &Path) -> Result<Self, ConfigError> {
        match Self::load(path) {
            Ok(cfg) => Ok(cfg),
            Err(_) if !path.exists() => Ok(Self::default()),
            Err(e) => {
                // Propagate I/O or parse errors except NotFound.
                match std::fs::metadata(path) {
                    Err(io_err) if io_err.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
                    _ => Err(e),
                }
            }
        }
    }

    /// Validates and writes this configuration to `path`.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let content = self.to_toml_string()?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                ConfigError::global(format!("cannot create {}: {e}", parent.display()))
            })?;
        }
        std::fs::write(path, content.as_bytes())
            .map_err(|e| ConfigError::global(format!("cannot write {}: {e}", path.display())))
    }
}

fn key_bit(key: &str) -> Option<u8> {
    match key {
        "bind" => Some(1 << 0),
        "port" => Some(1 << 1),
        "scale" => Some(1 << 2),
        "compression" => Some(1 << 3),
        "clipboard" => Some(1 << 4),
        "cursor" => Some(1 << 5),
        "idle_timeout_secs" => Some(1 << 6),
        _ => None,
    }
}

fn validate_bind(bind: &str) -> Result<(), String> {
    if bind.trim().is_empty() {
        return Err("bind address must not be empty".to_string());
    }
    if bind.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "bind address {bind:?} contains whitespace or control characters"
        ));
    }
    Ok(())
}

fn parse_bool(val: &str, line_no: usize, key: &str) -> Result<bool, ConfigError> {
    match val {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(ConfigError::at(
            line_no,
            format!("invalid boolean {other:?} for {key:?}; expected true or false"),
        )),
    }
}

fn parse_value(raw_rhs: &str, line_no: usize, key: &str) -> Result<(String, bool), ConfigError> {
    let s = raw_rhs.trim_start();
    if let Some(after_open) = s.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = after_open.char_indices();
        let mut end_idx = None;
        while let Some((idx, ch)) = chars.next() {
            match ch {
                '"' => {
                    end_idx = Some(idx);
                    break;
                }
                '\\' => {
                    let Some((_, esc)) = chars.next() else {
                        return Err(ConfigError::at(
                            line_no,
                            "unterminated escape in quoted string",
                        ));
                    };
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        other => {
                            return Err(ConfigError::at(
                                line_no,
                                format!("unsupported escape sequence `\\{other}`"),
                            ));
                        }
                    }
                }
                other => out.push(other),
            }
        }
        let Some(end) = end_idx else {
            return Err(ConfigError::at(
                line_no,
                "unterminated double-quoted string",
            ));
        };
        let rest = after_open[end + 1..].trim();
        if !rest.is_empty() && !rest.starts_with('#') {
            return Err(ConfigError::at(
                line_no,
                "unexpected trailing characters after quoted string",
            ));
        }
        return Ok((out, true));
    }
    if let Some(after_open) = s.strip_prefix('\'') {
        let Some(end) = after_open.find('\'') else {
            return Err(ConfigError::at(
                line_no,
                "unterminated single-quoted string",
            ));
        };
        let literal = &after_open[..end];
        let rest = after_open[end + 1..].trim();
        if !rest.is_empty() && !rest.starts_with('#') {
            return Err(ConfigError::at(
                line_no,
                "unexpected trailing characters after quoted string",
            ));
        }
        return Ok((literal.to_string(), true));
    }

    let val = s.split('#').next().unwrap_or("").trim();
    if val.is_empty() {
        return Err(ConfigError::at(
            line_no,
            format!("missing value for {key:?}"),
        ));
    }
    if val.contains('"') || val.contains('\'') {
        return Err(ConfigError::at(
            line_no,
            "unexpected quote in unquoted value",
        ));
    }
    Ok((val.to_string(), false))
}

fn escape_basic_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_and_safe() {
        let cfg = HostFileConfig::default();
        assert_eq!(cfg.bind, "0.0.0.0");
        assert_eq!(cfg.port, 3390);
        assert_eq!(cfg.scale, 1.0);
        assert_eq!(cfg.compression, CompressionMode::Auto);
        assert!(!cfg.clipboard);
        assert!(cfg.cursor);
        assert_eq!(cfg.idle_timeout_secs, 0);
        assert!(cfg.validate().is_ok());

        let empty = HostFileConfig::from_toml_str("").unwrap();
        assert_eq!(empty, cfg);
    }

    #[test]
    fn full_roundtrip_all_fields() {
        let cfg = HostFileConfig {
            bind: "127.0.0.1".to_string(),
            port: 4433,
            scale: 1.75,
            compression: CompressionMode::Planar,
            clipboard: true,
            cursor: false,
            idle_timeout_secs: 900,
        };
        let toml = cfg.to_toml_string().unwrap();
        assert!(!toml.contains('\r'), "serialized config must use pure LF");
        assert_eq!(HostFileConfig::from_toml_str(&toml).unwrap(), cfg);

        let cfg_none = HostFileConfig {
            bind: "::1".to_string(),
            compression: CompressionMode::None,
            scale: 0.5,
            ..HostFileConfig::default()
        };
        let toml_none = cfg_none.to_toml_string().unwrap();
        assert_eq!(HostFileConfig::from_toml_str(&toml_none).unwrap(), cfg_none);
    }

    #[test]
    fn comments_whitespace_bom_crlf_and_quoted_unquoted() {
        let raw = "\u{FEFF}# Header comment\r\n\
            \r\n\
            bind = 127.0.0.1 # unquoted bind\r\n\
            port = 3389   # standard port\r\n\
            scale = 2.5\r\n\
            compression = planar\r\n\
            clipboard = true # enabled\r\n\
            cursor = false\r\n\
            idle_timeout_secs = 120\r\n";
        let cfg = HostFileConfig::from_toml_str(raw).unwrap();
        assert_eq!(cfg.bind, "127.0.0.1");
        assert_eq!(cfg.port, 3389);
        assert_eq!(cfg.scale, 2.5);
        assert_eq!(cfg.compression, CompressionMode::Planar);
        assert!(cfg.clipboard);
        assert!(!cfg.cursor);
        assert_eq!(cfg.idle_timeout_secs, 120);

        let single_quoted = "bind = '::'\ncompression = 'none'\n";
        let cfg2 = HostFileConfig::from_toml_str(single_quoted).unwrap();
        assert_eq!(cfg2.bind, "::");
        assert_eq!(cfg2.compression, CompressionMode::None);
    }

    #[test]
    fn invalid_values_report_exact_line_numbers() {
        let cases = [
            ("# ok\nport = 0\n", 2),
            ("port = 70000\n", 1),
            ("port = -1\n", 1),
            ("port = \"3390\"\n", 1),
            ("\n\nscale = 0.49\n", 3),
            ("scale = 4.01\n", 1),
            ("scale = nan\n", 1),
            ("scale = inf\n", 1),
            ("scale = -inf\n", 1),
            ("scale = \"1.0\"\n", 1),
            ("compression = \"lz4\"\n", 1),
            ("bind = \"\"\n", 1),
            ("bind = \"   \"\n", 1),
            ("bind = \"0.0.0.0 1\"\n", 1),
            ("clipboard = yes\n", 1),
            ("clipboard = \"true\"\n", 1),
            ("cursor = 1\n", 1),
            ("idle_timeout_secs = -5\n", 1),
        ];
        for (input, expected_line) in cases {
            let err = HostFileConfig::from_toml_str(input).unwrap_err();
            assert_eq!(
                err.line,
                Some(expected_line),
                "input: {input:?}, err: {err}"
            );
            assert!(err.to_string().contains(&format!("line {expected_line}")));
        }

        let bad_scale = HostFileConfig {
            scale: f64::NAN,
            ..HostFileConfig::default()
        };
        assert!(bad_scale.validate().is_err());
        assert!(bad_scale.to_toml_string().is_err());
    }

    #[test]
    fn invalid_syntax_and_duplicates_report_line_numbers() {
        let syntax_cases = [
            ("bind\n", 1),
            ("unknown_key = 1\n", 1),
            ("port = 3390\nport = 3391\n", 2),
            ("[host]\nbind = \"0.0.0.0\"\n", 1),
            ("bind = \"unterminated\n", 1),
            ("bind = 'unterminated\n", 1),
            ("bind = \"bad\\q\"\n", 1),
            ("bind = \"0.0.0.0\" trailing\n", 1),
            ("bind = '0.0.0.0' trailing\n", 1),
            ("port = # empty\n", 1),
            ("bind = 0.0.0.0\"x\n", 1),
        ];
        for (input, expected_line) in syntax_cases {
            let err = HostFileConfig::from_toml_str(input).unwrap_err();
            assert_eq!(
                err.line,
                Some(expected_line),
                "input: {input:?}, err: {err}"
            );
        }

        let oversized = "#".repeat(MAX_CONFIG_BYTES + 1);
        assert_eq!(
            HostFileConfig::from_toml_str(&oversized).unwrap_err().line,
            None
        );
    }

    #[test]
    fn load_or_default_and_save_roundtrip() {
        let dir = std::env::temp_dir().join(format!("remora-host-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = config_path(&dir);

        assert_eq!(
            HostFileConfig::load_or_default(&path).unwrap(),
            HostFileConfig::default()
        );

        let cfg = HostFileConfig {
            bind: "127.0.0.1".to_string(),
            port: 3391,
            scale: 1.5,
            compression: CompressionMode::Planar,
            clipboard: true,
            cursor: true,
            idle_timeout_secs: 60,
        };
        cfg.save(&path).unwrap();
        assert_eq!(HostFileConfig::load(&path).unwrap(), cfg);
        assert_eq!(HostFileConfig::load_or_default(&path).unwrap(), cfg);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
