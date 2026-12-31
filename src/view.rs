// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
//! Skin-agnostic view models, incremental [`Delta`]s, [`apply`] and [`diff`].
//!
//! The data worker owns the normalized store and projects it into a
//! [`ViewModel`] for the current selection. It sends one
//! [`crate::DataEvent::Snapshot`] and then [`crate::DataEvent::Patch`]es
//! produced by [`diff`]; the UI keeps a mirror up to date with [`apply`].

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::dto::{
    AuthSessionDto, CdRunDto, IngressRouteDto, IngressUpstreamDto, ModelRunnerConnectionDto,
    ModelRunnerStatusDto, PlatformSnapshotDto, RoleActivationDto, RoleSpecDto,
    SubsystemHealthSummary, SubsystemId, TlsHealthDto, UserProfileDto,
    POLICY_SYSTEM_UNREDACTED_READ,
};
use crate::m12::{
    AccessibilityPrefs, CadDfmScorecard, ConformalStageInterval, MediaProvenanceBadge,
    PrefetchStatus, QoeScorecard,
};
use crate::model::{
    Area, AuthReasonCode, DialogModel, RepoId, RoleLeaseView, SkipReason, SubmoduleId,
    DEFAULT_MAX_ACTIVE_ROLES_HEADER_CHARS,
};

/// Mask private LAN and documentation IPv4 addresses:
/// - RFC 1918 private IPv4 subnets (Class A, Class B, and Class C)
/// - RFC 5737: 192.0.2.0/24 (TEST-NET-1)
///
/// Masks octet 3 with `###` (e.g. `192.0.2.42` -> `192.0.###.42`).
fn mask_private_ipv4(s: &mut String) {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut replacements = Vec::new();

    while i < len {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'/') {
            while i < len && bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            continue;
        }

        let start = i;
        let mut octets = [0u32; 4];
        let mut oct_lens = [0usize; 4];
        let mut valid = true;

        for (oct_idx, oct_slot) in octets.iter_mut().enumerate() {
            let mut val = 0u32;
            let mut count = 0;
            while i < len && bytes[i].is_ascii_digit() && count < 3 {
                val = val * 10 + (bytes[i] - b'0') as u32;
                count += 1;
                i += 1;
            }
            if count == 0 || val > 255 {
                valid = false;
                break;
            }
            *oct_slot = val;
            oct_lens[oct_idx] = count;

            if oct_idx < 3 {
                if i < len && bytes[i] == b'.' {
                    i += 1;
                } else {
                    valid = false;
                    break;
                }
            }
        }

        if valid && (i == len || !bytes[i].is_ascii_alphanumeric()) {
            let o1 = octets[0];
            let o2 = octets[1];
            let is_match = (o1 == 10)
                || (o1 == 172 && (16..=31).contains(&o2))
                || (o1 == 192 && o2 == 168)
                || (o1 == 192 && o2 == 0);

            if is_match {
                let o3_start = start + oct_lens[0] + 1 + oct_lens[1] + 1;
                let o3_end = o3_start + oct_lens[2];
                replacements.push((o3_start, o3_end));
            }
        }
    }

    for (start, end) in replacements.into_iter().rev() {
        s.replace_range(start..end, "###");
    }
}

const CREDENTIAL_KV_KEYS: &[&str] = &[
    "authorization",
    "x-api-key",
    "set-cookie",
    "cookie",
    "access_token",
    "refresh_token",
    "id_token",
    "invite_token",
    "session_token",
    "auth_token",
    "csrf_token",
    "bearer_token",
    "token",
    "client_secret",
    "webhook_secret",
    "secret",
    "password",
    "passwd",
    "pwd",
    "api_key",
    "apikey",
    "private_key",
];

const PREFIXED_TOKEN_RULES: &[(&str, usize)] = &[
    ("github_pat_", 4),
    ("ghp_", 4),
    ("gho_", 4),
    ("ghu_", 4),
    ("ghs_", 4),
    ("ghr_", 4),
    ("inv_", 6),
];

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_token_value_byte(b: u8) -> bool {
    !b.is_ascii_whitespace() && !matches!(b, b'&' | b';' | b',' | b'"' | b'\'' | b')' | b']' | b'>')
}

fn is_kv_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0
        || matches!(
            bytes[idx - 1],
            b' ' | b'\t'
                | b'\r'
                | b'\n'
                | b'?'
                | b'&'
                | b';'
                | b','
                | b'('
                | b'['
                | b'{'
                | b'"'
                | b'\''
        )
}

fn starts_with_ignore_ascii_case(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.len() >= prefix.len() && haystack[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn scrub_pem_private_keys(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(begin_idx) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..begin_idx]);
        let after_begin = &rest[begin_idx..];
        if let Some(hdr_end_rel) = after_begin.find("PRIVATE KEY-----") {
            let hdr_end = hdr_end_rel + "PRIVATE KEY-----".len();
            let tail = &after_begin[hdr_end..];
            if let Some(end_idx) = tail.find("-----END ") {
                let after_end = &tail[end_idx..];
                if let Some(end_hdr_rel) = after_end.find("-----") {
                    let close_rel = end_hdr_rel + "-----".len();
                    let remaining = &after_end[close_rel..];
                    let body_close = remaining
                        .find("-----")
                        .map_or(close_rel, |p| close_rel + p + "-----".len());
                    out.push_str("[REDACTED_PRIVATE_KEY]");
                    rest = &after_end[body_close..];
                    continue;
                }
            }
            out.push_str("[REDACTED_PRIVATE_KEY]");
            rest = &after_begin[hdr_end..];
        } else {
            out.push_str("-----BEGIN ");
            rest = &rest[begin_idx + "-----BEGIN ".len()..];
        }
    }
    out.push_str(rest);
    out
}

fn scrub_url_userinfo(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(scheme_sep) = rest.find("://") {
        let auth_start = scheme_sep + 3;
        out.push_str(&rest[..auth_start]);
        let after_scheme = &rest[auth_start..];
        let auth_end = after_scheme
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '?' | '#'))
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];
        if let Some(at_idx) = authority.rfind('@') {
            let userinfo = &authority[..at_idx];
            if userinfo.contains(':') {
                out.push_str("[REDACTED]");
                out.push_str(&authority[at_idx..]);
            } else {
                out.push_str(authority);
            }
        } else {
            out.push_str(authority);
        }
        rest = &after_scheme[auth_end..];
    }
    out.push_str(rest);
    out
}

fn scrub_auth_schemes(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut copied_until = 0usize;

    while i < bytes.len() {
        let boundary = i == 0 || (!is_ident_byte(bytes[i - 1]) && bytes[i - 1] != b'-');
        if boundary {
            let matched = if starts_with_ignore_ascii_case(&bytes[i..], b"bearer") {
                Some(6usize)
            } else if starts_with_ignore_ascii_case(&bytes[i..], b"basic") {
                Some(5usize)
            } else {
                None
            };
            if let Some(kw_len) = matched {
                let mut pos = i + kw_len;
                let mut spaces = 0usize;
                while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
                    pos += 1;
                    spaces += 1;
                }
                if spaces > 0 && pos < bytes.len() && is_token_value_byte(bytes[pos]) {
                    let val_start = pos;
                    while pos < bytes.len() && is_token_value_byte(bytes[pos]) {
                        pos += 1;
                    }
                    if &bytes[val_start..pos] != b"[REDACTED]" {
                        out.push_str(&raw[copied_until..val_start]);
                        out.push_str("[REDACTED]");
                        copied_until = pos;
                    }
                    i = pos;
                    continue;
                }
            }
        }
        i += 1;
    }

    out.push_str(&raw[copied_until..]);
    out
}

fn scrub_kv_credentials(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut copied_until = 0usize;

    while i < bytes.len() {
        if !is_kv_boundary_before(bytes, i) {
            i += 1;
            continue;
        }
        let Some(&key) = CREDENTIAL_KV_KEYS
            .iter()
            .find(|k| starts_with_ignore_ascii_case(&bytes[i..], k.as_bytes()))
        else {
            i += 1;
            continue;
        };

        let mut pos = i + key.len();
        if i > 0
            && matches!(bytes[i - 1], b'"' | b'\'')
            && pos < bytes.len()
            && bytes[pos] == bytes[i - 1]
        {
            pos += 1;
        }
        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        if pos >= bytes.len() || !matches!(bytes[pos], b'=' | b':') {
            i += 1;
            continue;
        }
        pos += 1;
        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }

        let quote = if matches!(bytes[pos], b'"' | b'\'') {
            let q = bytes[pos];
            pos += 1;
            Some(q)
        } else {
            None
        };

        // `Authorization: Bearer [REDACTED]` already scrubbed by `scrub_auth_schemes`.
        if starts_with_ignore_ascii_case(&bytes[pos..], b"bearer ")
            || starts_with_ignore_ascii_case(&bytes[pos..], b"basic ")
        {
            i = pos;
            continue;
        }

        let val_start = pos;
        if let Some(q) = quote {
            while pos < bytes.len() && bytes[pos] != q && !matches!(bytes[pos], b'\r' | b'\n') {
                pos += 1;
            }
        } else {
            while pos < bytes.len() && is_token_value_byte(bytes[pos]) {
                pos += 1;
            }
        }

        if pos > val_start && &bytes[val_start..pos] != b"[REDACTED]" {
            out.push_str(&raw[copied_until..val_start]);
            out.push_str("[REDACTED]");
            copied_until = pos;
        }
        i = pos;
    }

    out.push_str(&raw[copied_until..]);
    out
}

fn scrub_prefixed_tokens(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut copied_until = 0usize;

    while i < bytes.len() {
        let boundary = i == 0 || !is_ident_byte(bytes[i - 1]);
        if boundary {
            if let Some(&(prefix, min_tail)) = PREFIXED_TOKEN_RULES
                .iter()
                .find(|(p, _)| bytes[i..].starts_with(p.as_bytes()))
            {
                let mut pos = i + prefix.len();
                while pos < bytes.len() && (is_ident_byte(bytes[pos]) || bytes[pos] == b'-') {
                    pos += 1;
                }
                if pos - (i + prefix.len()) >= min_tail {
                    out.push_str(&raw[copied_until..i]);
                    out.push_str("[REDACTED]");
                    copied_until = pos;
                    i = pos;
                    continue;
                }
            }
        }
        i += 1;
    }

    out.push_str(&raw[copied_until..]);
    out
}

/// Unconditionally scrub credentials, bearer/invite/PAT tokens, URL passwords,
/// and PEM private-key blocks from diagnostic log text.
///
/// This runs even when a session holds `*:unredacted.read`, which only unmasks
/// non-secret infrastructure paths, hostnames, private IPs, and query URIs.
#[must_use]
pub fn scrub_log_credentials(raw: &str) -> String {
    let step1 = scrub_pem_private_keys(raw);
    let step2 = scrub_url_userinfo(&step1);
    let step3 = scrub_auth_schemes(&step2);
    let step4 = scrub_kv_credentials(&step3);
    scrub_prefixed_tokens(&step4)
}

/// Sanitize a log message for public display:
/// - Unconditionally scrubs credentials, tokens, and private keys;
/// - Partially masks private LAN and documentation IPv4 addresses (`<net>.<subnet>.<host>` -> `<net>.###.<host>`);
/// - Redacts internal domain suffixes (`.internal.local`, `.local`, `.internal`, `.lan`);
/// - Applies optional host mappings from `MU_REDACT_HOSTNAMES` (when running on native platforms);
/// - Truncates deep filesystem paths (`/a/b/c/seg1/seg2` -> `.../seg1/seg2`).
#[must_use]
pub fn sanitize_public_log(raw: &str) -> String {
    let mut s = scrub_log_credentials(raw);

    #[cfg(not(target_arch = "wasm32"))]
    if let Ok(mappings) = std::env::var("MU_REDACT_HOSTNAMES") {
        for mapping in mappings.split(',') {
            if let Some((from, to)) = mapping.split_once('=') {
                s = s.replace(from.trim(), to.trim());
            } else if let Some((from, to)) = mapping.split_once(':') {
                s = s.replace(from.trim(), to.trim());
            }
        }
    }

    s = s
        .replace(".internal.local", "")
        .replace(".local", "")
        .replace(".internal", "")
        .replace(".lan", "");

    mask_private_ipv4(&mut s);

    // Truncate deep absolute paths with >= 3 leading segments to `.../seg1/seg2`.
    let mut out = String::with_capacity(s.len());
    for token in s.split_inclusive(' ') {
        let trimmed = token.trim_end_matches(' ');
        let trail = &token[trimmed.len()..];
        let (lead_punct, core_tok) = match trimmed.chars().next() {
            Some(c @ ('(' | '[' | '"' | '\'')) => {
                (&trimmed[..c.len_utf8()], &trimmed[c.len_utf8()..])
            }
            _ => ("", trimmed),
        };
        let (core_path, tail_punct) = match core_tok.chars().last() {
            Some(c @ (')' | ']' | '"' | '\'' | ',' | ';')) => {
                let idx = core_tok.len() - c.len_utf8();
                (&core_tok[..idx], &core_tok[idx..])
            }
            _ => (core_tok, ""),
        };
        if core_path.starts_with('/') && core_path.matches('/').count() >= 3 {
            let parts: Vec<&str> = core_path.split('/').filter(|p| !p.is_empty()).collect();
            if parts.len() >= 3 {
                out.push_str(&format!(
                    "{lead_punct}.../{}/{}{tail_punct}{trail}",
                    parts[parts.len() - 2],
                    parts[parts.len() - 1]
                ));
                continue;
            }
        }
        out.push_str(token);
    }
    out
}

/// Format a log line for UI rendering: preserves raw non-secret paths, hostnames,
/// and private IPs when `unredacted` is `true`, otherwise delegates to
/// [`sanitize_public_log`]. Credential/token scrubbing is applied unconditionally.
#[must_use]
pub fn format_public_or_unredacted_log(raw: &str, unredacted: bool) -> String {
    if unredacted {
        scrub_log_credentials(raw)
    } else {
        sanitize_public_log(raw)
    }
}

/// Policy-gated log formatter evaluated against [`AuthSessionDto`].
///
/// Unmasks non-secret infrastructure paths, hosts, and private IPs only when
/// `session.has_unredacted_read(subsystem_policy)` is `true`, while preserving
/// credential/token scrubbing unconditionally.
#[must_use]
pub fn format_log_for_session(
    raw: &str,
    session: &AuthSessionDto,
    subsystem_policy: &str,
) -> String {
    format_public_or_unredacted_log(raw, session.has_unredacted_read(subsystem_policy))
}

/// Policy-gated log formatter evaluated against [`AuthState`].
#[must_use]
pub fn format_log_for_auth(raw: &str, auth: &AuthState, subsystem_policy: &str) -> String {
    format_public_or_unredacted_log(raw, auth.has_unredacted_read(subsystem_policy))
}

/// Default maximum number of sanitized build log lines retained per CI job.
pub const DEFAULT_MAX_JOB_LOG_LINES: usize = 10_000;

/// Semantic color tone extracted from ANSI SGR codes (never raw HTML).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogTone {
    #[default]
    Default,
    Info,
    Success,
    Warn,
    Error,
    Muted,
    Accent,
}

impl LogTone {
    /// CSS modifier class for HTML rendering.
    #[must_use]
    pub const fn css_class(self) -> &'static str {
        match self {
            Self::Default => "mu-log-tone-default",
            Self::Info => "mu-log-tone-info",
            Self::Success => "mu-log-tone-success",
            Self::Warn => "mu-log-tone-warn",
            Self::Error => "mu-log-tone-error",
            Self::Muted => "mu-log-tone-muted",
            Self::Accent => "mu-log-tone-accent",
        }
    }
}

/// Sanitized build log line paired with its extracted semantic ANSI [`LogTone`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StyledLogLine {
    pub text: String,
    #[serde(default)]
    pub tone: LogTone,
}

fn sgr_code_to_tone(params: &str, current: LogTone) -> LogTone {
    let mut nums = params
        .split(';')
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<u16>().ok());
    let mut next = current;
    let mut any = false;
    while let Some(code) = nums.next() {
        any = true;
        match code {
            0 => next = LogTone::Default,
            2 | 30 | 90 => next = LogTone::Muted,
            31 | 91 => next = LogTone::Error,
            32 | 92 => next = LogTone::Success,
            33 | 93 => next = LogTone::Warn,
            34 | 94 | 36 | 96 => next = LogTone::Info,
            35 | 95 => next = LogTone::Accent,
            39 => next = LogTone::Default,
            38 => match nums.next() {
                Some(5) => {
                    if let Some(n) = nums.next() {
                        next = match n {
                            0 | 8 | 232..=248 => LogTone::Muted,
                            1 | 9 | 124 | 160 | 196..=198 | 203 => LogTone::Error,
                            2 | 10 | 28..=49 | 70..=85 | 112..=121 => LogTone::Success,
                            3 | 11 | 136 | 172 | 178..=180 | 208..=229 => LogTone::Warn,
                            4 | 6 | 12 | 14 | 25..=27 | 63..=69 | 111 | 123 => LogTone::Info,
                            5 | 13 | 125..=177 | 199..=207 => LogTone::Accent,
                            _ => LogTone::Default,
                        };
                    }
                }
                Some(2) => {
                    let r = nums.next().unwrap_or(0);
                    let g = nums.next().unwrap_or(0);
                    let b = nums.next().unwrap_or(0);
                    if r > g.saturating_add(40) && r > b.saturating_add(40) {
                        next = LogTone::Error;
                    } else if g > r.saturating_add(30) && g > b.saturating_add(30) {
                        next = LogTone::Success;
                    } else if r > 150 && g > 120 && b < 110 {
                        next = LogTone::Warn;
                    } else if b > r.saturating_add(30) || (g > 120 && b > 120) {
                        next = LogTone::Info;
                    } else if r > 140 && b > 140 {
                        next = LogTone::Accent;
                    } else if r.max(g).max(b) < 120 {
                        next = LogTone::Muted;
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    if !any {
        LogTone::Default
    } else {
        next
    }
}

fn is_bare_sgr_sequence(params: &str) -> bool {
    if params.is_empty() || params.len() > 24 {
        return false;
    }
    if !params.bytes().all(|b| b.is_ascii_digit() || b == b';') {
        return false;
    }
    params.split(';').all(|part| {
        matches!(
            part.parse::<u16>().ok(),
            Some(0..=9 | 22..=29 | 30..=39 | 40..=49 | 90..=97 | 100..=107 | 232..=255)
        )
    })
}

fn tone_priority(tone: LogTone) -> u8 {
    match tone {
        LogTone::Error => 5,
        LogTone::Warn => 4,
        LogTone::Success => 3,
        LogTone::Accent => 2,
        LogTone::Info => 1,
        LogTone::Muted => 0,
        LogTone::Default => 0,
    }
}

fn infer_log_tone(text: &str, sgr_tone: LogTone) -> LogTone {
    if sgr_tone != LogTone::Default {
        return sgr_tone;
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("error[")
        || lower.starts_with("error:")
        || lower.contains("failed")
        || lower.contains("panicked")
    {
        LogTone::Error
    } else if lower.starts_with("warning:") || lower.contains("[warn]") || lower.contains("warn ") {
        LogTone::Warn
    } else if lower.starts_with("test result: ok")
        || lower.contains("passed")
        || lower.contains("finished")
    {
        LogTone::Success
    } else {
        LogTone::Default
    }
}

/// Parse ANSI SGR escape sequences (`\x1b[...m` and bare `[1m`/`[33m` forms)
/// into semantic [`LogTone`] values while stripping all escape/control bytes
/// and applying [`format_public_or_unredacted_log`] to every non-empty line.
/// Returns the last `max_lines` entries.
#[must_use]
pub fn format_ansi_log_styled_lines(
    raw: &str,
    max_lines: usize,
    unredacted: bool,
) -> Vec<StyledLogLine> {
    let mut lines = Vec::new();
    let mut active_tone = LogTone::Default;
    for raw_line in raw.lines() {
        let mut stripped = String::with_capacity(raw_line.len());
        let mut line_tone = active_tone;
        let mut chars = raw_line.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\x1b' {
                if chars.peek() == Some(&'[') {
                    let _ = chars.next();
                    let mut params = String::new();
                    let mut final_byte = '\0';
                    while let Some(&c) = chars.peek() {
                        let _ = chars.next();
                        if ('@'..='~').contains(&c) {
                            final_byte = c;
                            break;
                        }
                        if params.len() < 32 {
                            params.push(c);
                        }
                    }
                    if final_byte == 'm' {
                        active_tone = sgr_code_to_tone(&params, active_tone);
                        if active_tone != LogTone::Default
                            && (line_tone == LogTone::Default
                                || tone_priority(active_tone) > tone_priority(line_tone))
                        {
                            line_tone = active_tone;
                        }
                    }
                }
            } else if ch == '[' {
                let look = chars.clone();
                let mut params = String::new();
                let mut matched_sgr = false;
                for c in look {
                    if c == 'm' {
                        matched_sgr = is_bare_sgr_sequence(&params);
                        break;
                    }
                    if !(c.is_ascii_digit() || c == ';') || params.len() >= 24 {
                        break;
                    }
                    params.push(c);
                }
                if matched_sgr {
                    for _ in 0..=params.len() {
                        let _ = chars.next();
                    }
                    active_tone = sgr_code_to_tone(&params, active_tone);
                    if active_tone != LogTone::Default
                        && (line_tone == LogTone::Default
                            || tone_priority(active_tone) > tone_priority(line_tone))
                    {
                        line_tone = active_tone;
                    }
                } else {
                    stripped.push(ch);
                }
            } else if !ch.is_control() || ch == '\t' {
                stripped.push(ch);
            }
        }
        let trimmed = stripped.trim();
        if !trimmed.is_empty() {
            let text = format_public_or_unredacted_log(trimmed, unredacted);
            let tone = infer_log_tone(&text, line_tone);
            lines.push(StyledLogLine { text, tone });
        }
    }
    if lines.len() > max_lines {
        let drop_n = lines.len() - max_lines;
        lines.drain(0..drop_n);
    }
    lines
}

/// Strip ANSI CSI escape codes (`\x1b[...m`) from a raw build log, apply
/// [`format_public_or_unredacted_log`] to every non-empty line, and return the
/// last `max_lines` lines.
#[must_use]
pub fn format_ansi_log_lines(raw: &str, max_lines: usize, unredacted: bool) -> Vec<String> {
    format_ansi_log_styled_lines(raw, max_lines, unredacted)
        .into_iter()
        .map(|l| l.text)
        .collect()
}

/// Strip ANSI CSI escape codes (`\x1b[...m`) from a raw build log, apply
/// [`sanitize_public_log`] to every non-empty line, and return the last
/// `max_lines` lines.
#[must_use]
pub fn sanitize_ansi_log_lines(raw: &str, max_lines: usize) -> Vec<String> {
    format_ansi_log_lines(raw, max_lines, false)
}

/// Policy-gated multi-line ANSI log formatter evaluated against [`AuthSessionDto`].
#[must_use]
pub fn format_ansi_log_lines_for_session(
    raw: &str,
    max_lines: usize,
    session: &AuthSessionDto,
    subsystem_policy: &str,
) -> Vec<String> {
    format_ansi_log_lines(
        raw,
        max_lines,
        session.has_unredacted_read(subsystem_policy),
    )
}

/// Policy-gated multi-line ANSI log formatter evaluated against [`AuthState`].
#[must_use]
pub fn format_ansi_log_lines_for_auth(
    raw: &str,
    max_lines: usize,
    auth: &AuthState,
    subsystem_policy: &str,
) -> Vec<String> {
    format_ansi_log_lines(raw, max_lines, auth.has_unredacted_read(subsystem_policy))
}

/// Overall CI state of a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepoStatus {
    #[default]
    Unknown,
    Passing,
    Running,
    Failing,
}

/// Repository visibility. Private repos only reach authenticated sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    #[default]
    Public,
    #[serde(alias = "internal")]
    Private,
}

/// One submodule of a superproject, as pinned on its default branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmoduleRef {
    pub path: String,
    pub repo: RepoId,
    pub pinned_sha: String,
}

/// A superproject that includes this repository as a submodule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParentRef {
    pub repo: RepoId,
    pub path: String,
}

/// A/B deployment slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Slot {
    #[default]
    A,
    B,
}

impl Slot {
    /// The other slot.
    #[must_use]
    pub fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

/// Outcome of a deployment's integration gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateOutcome {
    /// Tests still running (or not started).
    #[default]
    Pending,
    Promoted,
    RolledBack,
    Tainted,
}

impl GateOutcome {
    /// Whether the gate reached a final verdict.
    #[must_use]
    pub fn is_final(self) -> bool {
        !matches!(self, Self::Pending)
    }
}

/// Why a deployment was rolled back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackReason {
    CriticalTestFailed,
    LeaseExpired,
    Manual,
}

/// CD half of a scorecard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdScore {
    pub deployment_id: String,
    pub active_slot: Slot,
    pub outcome: GateOutcome,
    pub it_passed: u32,
    pub it_total: u32,
}

/// Scorecard for one repository (CI + CD joined in the worker).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoScore {
    pub id: RepoId,
    pub visibility: Visibility,
    pub default_branch: String,
    pub status: RepoStatus,
    /// Quality score in percent (0..=100).
    pub score: u32,
    /// Line coverage in basis points (0..=10_000).
    pub coverage_bp: u32,
    /// Benchmark delta vs. the default branch, basis points (signed).
    pub bench_delta_bp: i32,
    pub latest_job_id: Option<u64>,
    pub submodules: Vec<SubmoduleRef>,
    pub parents: Vec<ParentRef>,
    pub cd: Option<CdScore>,
    /// Historical quality scores (oldest first) populated from `RepoSummaryDto::history`.
    #[serde(default)]
    pub history_scores: Vec<u32>,
    #[serde(default)]
    pub tests_passed: u32,
    #[serde(default)]
    pub tests_total: u32,
    #[serde(default)]
    pub clippy_warnings: u32,
    #[serde(default)]
    pub advisories_count: u32,
    #[serde(default)]
    pub bench_summary: String,
    #[serde(default)]
    pub letter_grade: String,
}

impl RepoScore {
    /// Scorecard with only an id (everything else unknown / empty).
    #[must_use]
    pub fn new(id: RepoId) -> Self {
        Self {
            id,
            visibility: Visibility::Public,
            default_branch: "main".into(),
            status: RepoStatus::Unknown,
            score: 0,
            coverage_bp: 0,
            bench_delta_bp: 0,
            latest_job_id: None,
            submodules: Vec::new(),
            parents: Vec::new(),
            cd: None,
            history_scores: Vec::new(),
            tests_passed: 0,
            tests_total: 0,
            clippy_warnings: 0,
            advisories_count: 0,
            bench_summary: String::new(),
            letter_grade: String::new(),
        }
    }
}

/// A pipeline stage, drawn as a station column on the Trainway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Station {
    /// Stage id from the workflow definition (`clippy-check`).
    pub id: String,
    /// Short label (`CLIPPY`).
    pub label: String,
}

/// Block signal state of one stage for one train.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageState {
    #[default]
    #[serde(
        alias = "queued",
        alias = "Queued",
        alias = "Pending",
        alias = "PENDING"
    )]
    Pending,
    #[serde(alias = "Running", alias = "RUNNING", alias = "in_progress")]
    Running,
    #[serde(
        alias = "completed",
        alias = "Completed",
        alias = "Passed",
        alias = "PASSED"
    )]
    Passed,
    #[serde(
        alias = "Failed",
        alias = "FAILED",
        alias = "cancelled",
        alias = "Cancelled"
    )]
    Failed,
    #[serde(alias = "Skipped", alias = "SKIPPED")]
    Skipped,
}

impl StageState {
    /// Parse a stage state string (`"Completed"`, `"Passed"`, `"Failed"`, `"Running"`, `"Queued"`, `"Pending"`, `"Skipped"`).
    #[must_use]
    pub fn from_status_str(s: &str, exit_code: i32) -> Self {
        if s.eq_ignore_ascii_case("failed") || s.eq_ignore_ascii_case("cancelled") || exit_code != 0
        {
            Self::Failed
        } else if s.eq_ignore_ascii_case("completed") || s.eq_ignore_ascii_case("passed") {
            Self::Passed
        } else if s.eq_ignore_ascii_case("running") || s.eq_ignore_ascii_case("in_progress") {
            Self::Running
        } else if s.eq_ignore_ascii_case("skipped") {
            Self::Skipped
        } else {
            Self::Pending
        }
    }

    /// Short uppercase label for tables and logs.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Running => "RUNNING",
            Self::Passed => "PASSED",
            Self::Failed => "FAILED",
            Self::Skipped => "SKIPPED",
        }
    }
}

/// Pull-request state of a branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrState {
    #[default]
    None,
    Draft,
    Open,
    Merged,
    Closed,
}

impl PrState {
    /// True while a pull request is still active (`Draft` or `Open`).
    #[must_use]
    pub const fn is_active_pr(self) -> bool {
        matches!(self, Self::Draft | Self::Open)
    }

    /// Uppercase badge label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::Draft => "DRAFT",
            Self::Open => "OPEN",
            Self::Merged => "MERGED",
            Self::Closed => "CLOSED",
        }
    }
}

/// Why a siding is fading out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FadeReason {
    Merged,
    Deleted,
}

/// Life cycle of a siding on the Trainway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SidingPhase {
    /// Branch just created: dashed track, `NEW SIDING UNDER CONSTRUCTION`.
    /// Ends when the first job on the branch is dequeued on a node.
    UnderConstruction,
    Active,
    /// Merged or deleted; the worker removes the siding 2 s after `since`.
    Fading {
        reason: FadeReason,
        since_epoch_ms: u64,
    },
}

/// A non-default branch drawn as a siding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Branch {
    pub ref_name: String,
    pub base_ref: String,
    /// Station index where the siding leaves the main line.
    pub fork_stage: u32,
    pub pr_state: PrState,
    pub pr_number: Option<u32>,
    pub last_job: Option<u64>,
    pub phase: SidingPhase,
    /// True while the branch is active and unmerged/undeleted.
    pub live: bool,
    /// Observed push / run count for the branch.
    pub push_count: u32,
    /// Last update timestamp in Unix epoch milliseconds.
    pub updated_at_ms: u64,
}

/// A CI job drawn as a train.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Train {
    pub job_id: u64,
    pub ref_name: String,
    /// Station index of the current stage.
    pub stage: u32,
    /// One signal per station (same order as [`RepoTopology::stations`]).
    pub stage_states: Vec<StageState>,
    /// Worker node id per station (same order as [`RepoTopology::stations`]).
    pub stage_nodes: Vec<Option<String>>,
    /// Fabric node carrying the job; `None` while queued.
    pub node_id: Option<String>,
    /// The carrying node left the fabric (`NODE LOST`).
    pub node_lost: bool,
    /// Short or full commit SHA associated with this run.
    pub commit_sha: String,
    /// Queue timestamp in Unix epoch milliseconds.
    pub queued_at_ms: u64,
}

impl Train {
    /// A failed stage stops the train (reverse video + `STOP`).
    #[must_use]
    pub fn failed(&self) -> bool {
        self.stage_states.contains(&StageState::Failed)
    }

    /// Queued: no node yet.
    #[must_use]
    pub fn queued(&self) -> bool {
        self.node_id.is_none()
    }
}

/// Chronological push/job summary entry for the upstream push cadence histogram.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushRunSummary {
    pub job_id: u64,
    pub ref_name: String,
    pub commit_sha: String,
    pub status: StageState,
    pub pr_number: Option<u32>,
    pub queued_at_ms: u64,
}

/// Railway model of one repository (or the selected submodule's repo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoTopology {
    pub repo: RepoId,
    /// Set when the topology is shown for a submodule of the selection.
    pub submodule: Option<SubmoduleId>,
    pub default_branch: String,
    pub stations: Vec<Station>,
    pub branches: Vec<Branch>,
    pub trains: Vec<Train>,
    /// Chronological push history (oldest first) for cadence visualization.
    pub push_history: Vec<PushRunSummary>,
    /// This repository's own submodules (interchange markers).
    pub submodules: Vec<SubmoduleRef>,
    /// Topology change counter shown as `FABRIC REV n`.
    pub fabric_rev: u64,
    /// The parent's gitlink points at an older commit than this repo's
    /// default branch head ("submodule bump pending" interchange).
    pub submodule_bump_pending: bool,
}

impl RepoTopology {
    /// `STOP` annunciator: any train has a failed stage.
    #[must_use]
    pub fn stop(&self) -> bool {
        self.trains.iter().any(Train::failed)
    }
}

/// Integration-test state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestState {
    #[default]
    Pending,
    Running,
    Passed,
    Failed,
}

/// One checkpoint on the integration gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateTest {
    pub name: String,
    /// `[C]` flag: a failure rolls the deployment back.
    pub critical: bool,
    pub state: TestState,
    pub duration_ms: u64,
    /// Crate the test belongs to (highlighted for the selected submodule).
    pub crate_name: Option<String>,
    pub log_excerpt: Option<String>,
}

/// Live integration gate of a deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentGate {
    pub deployment_id: String,
    pub repo: RepoId,
    pub service: String,
    pub artifact_digest: String,
    pub target_node: String,
    pub staged_slot: Slot,
    pub restore_slot: Slot,
    pub lease_expires_epoch_ms: u64,
    pub outcome: GateOutcome,
    pub rollback_reason: Option<RollbackReason>,
    pub tainted: bool,
    pub tests: Vec<GateTest>,
}

impl DeploymentGate {
    /// Passed test count.
    #[must_use]
    pub fn passed(&self) -> u32 {
        count_u32(self.tests.iter().filter(|t| t.state == TestState::Passed))
    }

    /// Total test count.
    #[must_use]
    pub fn total(&self) -> u32 {
        count_u32(self.tests.iter())
    }

    /// Every critical test passed.
    #[must_use]
    pub fn all_critical_passed(&self) -> bool {
        self.tests
            .iter()
            .filter(|t| t.critical)
            .all(|t| t.state == TestState::Passed)
    }

    /// Any critical test failed.
    #[must_use]
    pub fn any_critical_failed(&self) -> bool {
        self.tests
            .iter()
            .any(|t| t.critical && t.state == TestState::Failed)
    }

    /// `PROMOTE` junction lamp.
    #[must_use]
    pub fn promote_lit(&self) -> bool {
        self.outcome == GateOutcome::Promoted
            || (self.outcome == GateOutcome::Pending && self.all_critical_passed())
    }

    /// `ROLLBACK` junction lamp.
    #[must_use]
    pub fn rollback_lit(&self) -> bool {
        self.outcome == GateOutcome::RolledBack || self.any_critical_failed()
    }

    /// History-strip entry for this gate.
    #[must_use]
    pub fn summary(&self) -> DeploymentSummary {
        DeploymentSummary {
            deployment_id: self.deployment_id.clone(),
            artifact_digest: self.artifact_digest.clone(),
            it_passed: self.passed(),
            it_total: self.total(),
            outcome: self.outcome,
        }
    }
}

fn count_u32<I: Iterator>(it: I) -> u32 {
    u32::try_from(it.count()).unwrap_or(u32::MAX)
}

/// History-strip entry: `digest IT n/m`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentSummary {
    pub deployment_id: String,
    pub artifact_digest: String,
    pub it_passed: u32,
    pub it_total: u32,
    pub outcome: GateOutcome,
}

/// Active TTL-bounded deployment lease (`CD > Active Leases`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdLease {
    pub lease_id: String,
    pub deployment_id: String,
    pub target_node: String,
    pub service: String,
    pub artifact_digest: String,
    pub active_slot: Slot,
    pub candidate_slot: Slot,
    pub ttl_remaining_ms: u64,
    pub promoted: bool,
}

/// Fabric worker node.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FabricNode {
    pub id: String,
    pub online: bool,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub active_slots: u32,
    #[serde(default)]
    pub max_slots: u32,
    /// CPU load in basis points (`320` = `3.20%`).
    #[serde(default)]
    pub cpu_load_bp: u32,
    #[serde(default)]
    pub ram_used_mb: u64,
    #[serde(default)]
    pub ram_total_mb: u64,
    #[serde(default)]
    pub btrfs_enabled: bool,
    #[serde(default)]
    pub exclusive_locked: bool,
    #[serde(default)]
    pub last_seen_secs_ago: u64,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub toolchains: Vec<String>,
}

impl FabricNode {
    /// Construct a node with minimal `id` + `online` state (`max_slots = 1`).
    #[must_use]
    pub fn new(id: impl Into<String>, online: bool) -> Self {
        Self {
            id: id.into(),
            online,
            max_slots: 1,
            ..Self::default()
        }
    }
}

/// Declarative `MuIsolation` sandbox profile (`FLT > Sandbox Profiles`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SandboxProfileSummary {
    pub profile_name: String,
    pub backend: String,
    pub max_pids: u32,
    pub max_slots: u32,
    pub thread_budget: u32,
    pub hardware_target: String,
    #[serde(default)]
    pub allow_network: bool,
    #[serde(default)]
    pub allowed_egress_hosts: Vec<String>,
    #[serde(default)]
    pub required_memlock_kb: u64,
    #[serde(default)]
    pub tools: Vec<String>,
}

/// Package ecosystem in `MuRegist` (`REG > Packages`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PackageEcosystem {
    #[default]
    #[serde(alias = "CARGO", alias = "Cargo")]
    Cargo,
    #[serde(alias = "nuget", alias = "NUGET", alias = "NuGet")]
    NuGet,
    #[serde(alias = "MAVEN", alias = "Maven")]
    Maven,
}

impl PackageEcosystem {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Cargo => "CARGO",
            Self::NuGet => "NUGET",
            Self::Maven => "MAVEN",
        }
    }
}

/// One package in the unified `MuRegist` catalog (`REG > Packages`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryPackage {
    pub ecosystem: PackageEcosystem,
    pub name: String,
    pub latest_version: String,
    pub versions_count: u32,
    pub sha256_prefix: String,
    pub deps_count: u32,
    pub yanked: bool,
    pub tainted: bool,
    pub taint_reason: Option<String>,
    pub versions: Vec<String>,
}

/// Canary bundle lifecycle state (`REG > Canary Bundles & Taints`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryBundleState {
    #[default]
    #[serde(alias = "CANDIDATE", alias = "pending", alias = "staged")]
    Candidate,
    #[serde(alias = "PROMOTED", alias = "active")]
    Promoted,
    #[serde(alias = "TAINTED")]
    Tainted,
    #[serde(alias = "ROLLED_BACK", alias = "ROLLED BACK")]
    RolledBack,
}

impl CanaryBundleState {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Candidate => "CANDIDATE",
            Self::Promoted => "PROMOTED",
            Self::Tainted => "TAINTED",
            Self::RolledBack => "ROLLED BACK",
        }
    }
}

/// Canary release bundle & taint provenance record (`REG > Canary Bundles & Taints`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryBundle {
    pub bundle_id: String,
    pub repo: RepoId,
    pub service: String,
    pub artifact_digest: String,
    pub state: CanaryBundleState,
    pub taint_reason: Option<String>,
    pub deployment_id: String,
    pub trace_id: String,
}

/// Content-Addressable Storage health & scrub telemetry (`REG > CAS Storage Health`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CasHealth {
    pub blob_count: u64,
    pub dedup_bytes: u64,
    pub raw_bytes: u64,
    /// Deduplication ratio in basis points (`245` = `2.45x`).
    pub dedup_ratio_bp: u32,
    pub gc_watermark_pct: u32,
    pub last_scrub_epoch_ms: u64,
    pub corrupt_blobs: u32,
}

/// Aggregate state for `Area::Registry` (`REG`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RegistryView {
    pub packages: Vec<RegistryPackage>,
    pub canaries: Vec<CanaryBundle>,
    pub cas: CasHealth,
}

/// Vertical layer in the 3-tier `Smartscape` topology (`OBS > Smartscape`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmartscapeLayer {
    #[default]
    Service,
    Process,
    Host,
}

impl SmartscapeLayer {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Service => "SERVICES",
            Self::Process => "PROCESSES",
            Self::Host => "HOSTS",
        }
    }
}

/// One node in the `Smartscape` topology (`OBS > Smartscape`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartscapeNode {
    pub id: String,
    pub label: String,
    pub layer: SmartscapeLayer,
    /// Request rate in hundredths of RPS (`1250` = `12.50 rps`).
    pub req_per_sec_bp: u32,
    /// Error rate in basis points (`150` = `1.50%`).
    pub error_rate_bp: u32,
    pub p95_ms: u32,
    pub healthy: bool,
}

/// Directed call edge in `Smartscape` (`OBS > Smartscape`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartscapeEdge {
    pub from_id: String,
    pub to_id: String,
    pub protocol: String,
    pub call_rate_rps: u32,
    pub error_rate_bp: u32,
    pub p95_ms: u32,
}

/// One W3C trace span in a `PurePath` waterfall (`OBS > PurePath`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceSpan {
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub service: String,
    pub operation: String,
    pub start_offset_us: u64,
    pub duration_us: u64,
    pub self_time_us: u64,
    pub critical_path: bool,
    pub error: bool,
    pub hardware_class: String,
}

/// Distributed trace summary + span tree (`OBS > PurePath`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurePathTrace {
    pub trace_id: String,
    pub root_service: String,
    pub root_operation: String,
    pub domain: String,
    pub duration_ms: u32,
    pub error: bool,
    pub slow_p99: bool,
    pub started_epoch_ms: u64,
    pub spans: Vec<TraceSpan>,
}

/// Causal SLO problem category (`OBS > Problems & SLOs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProblemCategory {
    #[default]
    #[serde(alias = "latency", alias = "benchmark_regression")]
    LatencyRegression,
    #[serde(alias = "error_rate", alias = "error_spike")]
    ErrorRateSpike,
    #[serde(alias = "flaky", alias = "test_flakiness")]
    FlakyTest,
    #[serde(alias = "canary", alias = "taint")]
    CanaryTaint,
}

impl ProblemCategory {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::LatencyRegression => "LATENCY REGRESSION",
            Self::ErrorRateSpike => "ERROR RATE SPIKE",
            Self::FlakyTest => "FLAKY TEST",
            Self::CanaryTaint => "CANARY TAINT",
        }
    }
}

/// Causal anomaly / SLO breach card (`OBS > Problems & SLOs`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SloProblem {
    pub problem_id: String,
    pub title: String,
    pub category: ProblemCategory,
    pub severity: String,
    /// SLO burn rate in basis points (`420` = `4.2x`).
    pub burn_rate_bp: u32,
    pub impacted_entity: String,
    pub root_cause_trace_id: String,
    pub active: bool,
    #[serde(default)]
    pub causal_chain: Vec<String>,
    #[serde(default)]
    pub confidence_score: u32,
    #[serde(default)]
    pub root_cause_service: String,
    #[serde(default)]
    pub root_cause_span_id: Option<String>,
    #[serde(default)]
    pub root_cause_error_message: Option<String>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub affected_services: Vec<String>,
    #[serde(default)]
    pub ai_diagnosis: Option<String>,
}

/// Log severity level (`OBS > Logs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogSeverity {
    #[default]
    #[serde(
        alias = "INFO",
        alias = "DEBUG",
        alias = "TRACE",
        alias = "debug",
        alias = "trace"
    )]
    Info,
    #[serde(alias = "WARN", alias = "WARNING", alias = "warning")]
    Warn,
    #[serde(alias = "ERROR", alias = "FATAL", alias = "fatal")]
    Error,
}

impl LogSeverity {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

/// Sanitized OpenTelemetry log record (`OBS > Logs` & `PurePath` correlated log pane).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtelLogEntry {
    pub timestamp_ms: u64,
    pub severity: LogSeverity,
    pub service: String,
    pub span_id: Option<String>,
    pub trace_id: String,
    pub message: String,
}

/// Golden-signal time-series & hardware class benchmark summary (`OBS > Metrics`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareMetricSeries {
    pub service: String,
    pub hardware_class: String,
    pub rps: u32,
    pub error_rate_bp: u32,
    pub p50_ms: u32,
    pub p95_ms: u32,
    pub p99_ms: u32,
    pub exemplar_trace_id: String,
    pub samples: Vec<u32>,
}

/// Read-only DuckDB hot buffer + Parquet cold tier health (`OBS > Data Store`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DataStoreHealth {
    pub hot_duckdb_rows: u64,
    pub hot_duckdb_bytes: u64,
    pub cold_parquet_partitions: u32,
    pub cold_parquet_rows: u64,
    pub cold_parquet_bytes: u64,
    /// Zstd compression ratio in basis points (`385` = `3.85x`).
    pub zstd_compression_bp: u32,
    pub retention_days: u32,
    pub oldest_watermark_iso: String,
}

/// Sliding-window archive and pagination metadata for `OBS > Logs`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ObsLogWindowMeta {
    pub window_start_index: u32,
    pub cached_total: u32,
    pub total_matched: Option<u64>,
    pub has_older: bool,
    pub has_newer: bool,
    pub loading_older: bool,
    pub loading_newer: bool,
    pub search_active: bool,
    pub pending_live_count: u32,
    #[serde(default)]
    pub active_service: Option<String>,
    #[serde(default)]
    pub active_severity: Option<LogSeverity>,
}

/// Aggregate state for `Area::Observe` (`OBS`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ObserveView {
    pub smartscape_nodes: Vec<SmartscapeNode>,
    pub smartscape_edges: Vec<SmartscapeEdge>,
    pub traces: Vec<PurePathTrace>,
    pub problems: Vec<SloProblem>,
    pub logs: Vec<OtelLogEntry>,
    #[serde(default)]
    pub log_window: ObsLogWindowMeta,
    #[serde(default)]
    pub known_services: Vec<String>,
    pub metrics: Vec<HardwareMetricSeries>,
    pub store: DataStoreHealth,
    #[serde(default)]
    pub ingress_routes: Vec<IngressRouteDto>,
    #[serde(default)]
    pub ingress_upstreams: Vec<IngressUpstreamDto>,
    #[serde(default)]
    pub tls_health: Option<TlsHealthDto>,
}

/// Current repository / submodule selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Selection {
    pub repo: RepoId,
    pub submodule: Option<SubmoduleId>,
}

/// Where the view model comes from.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DataSource {
    #[default]
    Live,
    /// Fixture scenario by name (`?scenario=`).
    Scenario(String),
    /// Restored from the CacheStorage offline snapshot.
    OfflineCache,
}

/// Alert counts across all 8 canonical console areas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct AreaBadges {
    #[serde(default)]
    pub dashboard: u32,
    #[serde(default)]
    pub ci: u32,
    #[serde(default)]
    pub cd: u32,
    #[serde(default)]
    pub ab_deploy: u32,
    #[serde(default)]
    pub repository: u32,
    #[serde(default)]
    pub observability: u32,
    #[serde(default)]
    pub model_runner: u32,
    #[serde(default)]
    pub platform: u32,
}

/// Fail-closed authorization phase governing cold boot, anonymous access, and Passkey gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthStatus {
    /// Initial state before `/api/auth/session` resolves (`t = 0`: all 8 nav areas disabled).
    #[default]
    Unresolved,
    /// Unauthenticated visitor restricted to `RoleFolioIndex::anonymous` (`[]` by default).
    Anonymous,
    /// Authenticated identity lacking baseline binding (zero invite disclosure).
    AuthorizationDenied,
    /// Authenticated bound account held at mandatory 0-Passkey onboarding gate.
    PasskeyEnrollmentRequired,
    /// Authenticated & Passkey-enrolled operator with active roles & PolicyFolios.
    Active,
}

/// One active role pill displayed in the signed-in header (`+role[rem][idle]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RoleBadgeView {
    pub role_id: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub activation: RoleActivationDto,
    #[serde(default)]
    pub lease: Option<RoleLeaseView>,
}

impl RoleBadgeView {
    /// Human-readable role badge text (`display_name` or fallback `role_id`).
    #[must_use]
    pub fn effective_label(&self) -> &str {
        self.display_name
            .as_deref()
            .unwrap_or(self.role_id.as_str())
    }
}

/// Operator authentication, Passkey gate, active roles, and effective policy state.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuthState {
    #[serde(default)]
    pub status: AuthStatus,
    #[serde(default)]
    pub github_login: Option<String>,
    #[serde(default)]
    pub passkey_count: u32,
    #[serde(default)]
    pub passkey_enrollment_required: bool,
    #[serde(default)]
    pub reason_code: Option<AuthReasonCode>,
    #[serde(default)]
    pub anonymous_lockdown: bool,
    #[serde(default)]
    pub baseline_role: Option<String>,
    #[serde(default)]
    pub bound_roles: Vec<String>,
    #[serde(default)]
    pub bound_role_specs: Vec<RoleSpecDto>,
    #[serde(default)]
    pub catalog_role_specs: Vec<RoleSpecDto>,
    #[serde(default)]
    pub active_roles: Vec<RoleBadgeView>,
    #[serde(default)]
    pub leases: Vec<RoleLeaseView>,
    #[serde(default)]
    pub active_folios: Vec<String>,
    #[serde(default)]
    pub active_policies: Vec<String>,
}

impl AuthState {
    /// Fail-closed initial state prior to `/api/auth/session` resolution.
    #[must_use]
    pub fn unresolved() -> Self {
        Self::default()
    }

    /// Construct an explicit anonymous state (locked down when `active_policies` is empty).
    #[must_use]
    pub fn anonymous(active_policies: Vec<String>) -> Self {
        let anonymous_lockdown = active_policies.is_empty();
        Self {
            status: AuthStatus::Anonymous,
            anonymous_lockdown,
            active_policies,
            ..Self::default()
        }
    }

    /// Derive [`AuthState`] from an [`AuthSessionDto`] response.
    #[must_use]
    pub fn from_session(dto: &AuthSessionDto) -> Self {
        if !dto.authenticated && !dto.invite_bound {
            if let Some(login) = dto.github_login.as_ref().filter(|s| !s.is_empty()) {
                return Self {
                    status: AuthStatus::AuthorizationDenied,
                    github_login: Some(login.clone()),
                    passkey_count: dto.passkey_count,
                    passkey_enrollment_required: false,
                    reason_code: Some(
                        dto.reason_code
                            .unwrap_or(AuthReasonCode::AuthorizationDenied),
                    ),
                    anonymous_lockdown: dto.anonymous_lockdown,
                    active_folios: dto.active_folios.clone(),
                    active_policies: dto.active_policies.clone(),
                    ..Self::default()
                };
            }
            return Self {
                status: AuthStatus::Anonymous,
                github_login: None,
                passkey_count: 0,
                passkey_enrollment_required: false,
                reason_code: dto.reason_code,
                anonymous_lockdown: dto.anonymous_lockdown || dto.active_policies.is_empty(),
                active_folios: dto.active_folios.clone(),
                active_policies: dto.active_policies.clone(),
                ..Self::default()
            };
        }

        let login = dto
            .github_login
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| Some("operator".into()));

        if dto.passkey_enrollment_required || dto.passkey_count == 0 {
            let active_folios = if dto.anonymous_lockdown {
                Vec::new()
            } else {
                dto.active_folios.clone()
            };
            let active_policies = if dto.anonymous_lockdown {
                Vec::new()
            } else {
                alloc::vec![
                    "system:status.read".into(),
                    "ci:queue.read".into(),
                    "ci:repos.public.read".into(),
                ]
            };
            return Self {
                status: AuthStatus::PasskeyEnrollmentRequired,
                github_login: login,
                passkey_count: dto.passkey_count,
                passkey_enrollment_required: true,
                reason_code: Some(AuthReasonCode::PasskeyEnrollmentRequired),
                anonymous_lockdown: dto.anonymous_lockdown,
                baseline_role: dto.baseline_role.clone(),
                bound_roles: dto.bound_roles.clone(),
                bound_role_specs: dto.bound_role_specs.clone(),
                catalog_role_specs: dto.catalog_role_specs.clone(),
                active_roles: Vec::new(),
                leases: Vec::new(),
                active_folios,
                active_policies,
            };
        }

        let mut active_roles: Vec<RoleBadgeView> = dto
            .active_roles
            .iter()
            .map(|spec| {
                let lease = dto.leases.iter().find(|l| l.role_id == spec.id).cloned();
                RoleBadgeView {
                    role_id: spec.id.clone(),
                    display_name: spec.display_name.clone(),
                    activation: spec.activation,
                    lease,
                }
            })
            .collect();

        if active_roles.is_empty() {
            if let Some(baseline) = dto.baseline_role.as_ref().or(dto.role.as_ref()) {
                active_roles.push(RoleBadgeView {
                    role_id: baseline.clone(),
                    display_name: None,
                    activation: RoleActivationDto::pinned_baseline(),
                    lease: None,
                });
            }
        }

        Self {
            status: AuthStatus::Active,
            github_login: login,
            passkey_count: dto.passkey_count,
            passkey_enrollment_required: false,
            reason_code: dto.reason_code,
            anonymous_lockdown: false,
            baseline_role: dto.baseline_role.clone().or_else(|| dto.role.clone()),
            bound_roles: dto.bound_roles.clone(),
            bound_role_specs: dto.bound_role_specs.clone(),
            catalog_role_specs: dto.catalog_role_specs.clone(),
            active_roles,
            leases: dto.leases.clone(),
            active_folios: dto.active_folios.clone(),
            active_policies: dto.active_policies.clone(),
        }
    }

    /// Return `true` once `/api/auth/session` has responded (`status != Unresolved`).
    #[must_use]
    pub const fn is_resolved(&self) -> bool {
        !matches!(self.status, AuthStatus::Unresolved)
    }

    /// Return `true` when the caller has an active Passkey-verified operator session.
    #[must_use]
    pub const fn is_operator(&self) -> bool {
        matches!(self.status, AuthStatus::Active)
    }

    /// Return `true` when edge authentication identifies a GitHub account.
    #[must_use]
    pub const fn is_authenticated(&self) -> bool {
        matches!(
            self.status,
            AuthStatus::AuthorizationDenied
                | AuthStatus::PasskeyEnrollmentRequired
                | AuthStatus::Active
        )
    }

    /// Derive complete `SessionRoleDescriptor` rows for `+role` by combining server-provided
    /// `bound_role_specs`, `bound_roles`, `active_roles`, `leases`, and remaining unassigned roles
    /// from `catalog_role_specs`.
    #[must_use]
    pub fn session_role_descriptors(&self) -> Vec<crate::model::SessionRoleDescriptor> {
        let mut ids: Vec<String> = Vec::new();
        for r in &self.bound_roles {
            if !ids.iter().any(|existing| existing == r) {
                ids.push(r.clone());
            }
        }
        for spec in &self.bound_role_specs {
            if !ids.iter().any(|existing| existing == &spec.id) {
                ids.push(spec.id.clone());
            }
        }
        for active in &self.active_roles {
            if !ids.iter().any(|existing| existing == &active.role_id) {
                ids.push(active.role_id.clone());
            }
        }

        let mut descriptors = Vec::with_capacity(ids.len() + self.catalog_role_specs.len());
        for role_id in ids {
            let active_badge = self.active_roles.iter().find(|b| b.role_id == role_id);
            let active_lease = self
                .leases
                .iter()
                .find(|l| l.role_id == role_id)
                .cloned()
                .or_else(|| active_badge.and_then(|b| b.lease.clone()));
            let spec = self
                .bound_role_specs
                .iter()
                .find(|s| s.id == role_id)
                .or_else(|| self.catalog_role_specs.iter().find(|s| s.id == role_id));

            let (display_name, description, activation, step_up) = if let Some(spec) = spec {
                (
                    spec.display_name.clone(),
                    spec.description.clone(),
                    spec.activation,
                    spec.step_up,
                )
            } else {
                fallback_role_metadata(&role_id, active_badge, self.baseline_role.as_deref())
            };

            let active = active_badge.is_some()
                || active_lease.as_ref().is_some_and(|l| !l.is_expired())
                || self.baseline_role.as_deref() == Some(role_id.as_str());
            let requires_step_up = matches!(activation.kind, crate::dto::RoleActivationKind::Timed)
                || step_up == crate::dto::StepUpRequirement::Passkey;

            descriptors.push(crate::model::SessionRoleDescriptor {
                role_id,
                display_name,
                description,
                activation,
                step_up,
                active,
                lease: active_lease,
                step_up_verified: active && requires_step_up,
                unassigned: false,
            });
        }

        for spec in &self.catalog_role_specs {
            if !descriptors.iter().any(|d| d.role_id == spec.id) {
                descriptors.push(crate::model::SessionRoleDescriptor {
                    role_id: spec.id.clone(),
                    display_name: spec.display_name.clone(),
                    description: spec.description.clone(),
                    activation: spec.activation,
                    step_up: spec.step_up,
                    active: false,
                    lease: None,
                    step_up_verified: false,
                    unassigned: true,
                });
            }
        }
        descriptors
    }

    /// Return [`RoleBadgeView`] entries for caller-bound roles that are not currently active.
    #[must_use]
    pub fn dormant_role_badges(&self) -> Vec<RoleBadgeView> {
        self.session_role_descriptors()
            .into_iter()
            .filter(|d| !d.unassigned && !d.active)
            .map(|d| RoleBadgeView {
                role_id: d.role_id,
                display_name: d.display_name,
                activation: d.activation,
                lease: None,
            })
            .collect()
    }

    /// Return `true` if `policy` is granted in the active effective policy set.
    #[must_use]
    pub fn has_policy(&self, policy: &str) -> bool {
        self.is_resolved()
            && !self.anonymous_lockdown
            && self.active_policies.iter().any(|p| p == policy)
    }

    /// Return `true` when the active session holds `system:unredacted.read` or `subsystem_policy`.
    #[must_use]
    pub fn has_unredacted_read(&self, subsystem_policy: &str) -> bool {
        self.is_operator()
            && (self.has_policy(POLICY_SYSTEM_UNREDACTED_READ)
                || (subsystem_policy.ends_with(":unredacted.read")
                    && self.has_policy(subsystem_policy)))
    }

    /// Return `true` when the active session holds unredacted diagnostic read for `subsystem`.
    #[must_use]
    pub fn has_unredacted_read_for(&self, subsystem: SubsystemId) -> bool {
        match subsystem.unredacted_read_policy() {
            Some(policy) => self.has_unredacted_read(policy),
            None => self.is_operator() && self.has_policy(POLICY_SYSTEM_UNREDACTED_READ),
        }
    }

    /// Universal minimal-access check matching `mu-auth::PolicySet::has_subsystem_access`:
    /// an [`Area`] is enabled if and only if at least one policy under its subsystem prefix is active.
    #[must_use]
    pub fn can_access_area(&self, area: Area) -> bool {
        if !self.is_resolved() || self.anonymous_lockdown {
            return false;
        }
        let prefix = area.subsystem().policy_prefix();
        self.active_policies
            .iter()
            .any(|p| p.split(':').next() == Some(prefix))
    }

    /// Short top-bar badge label without leaking invitation internals.
    #[must_use]
    pub fn badge_label(&self) -> String {
        match self.status {
            AuthStatus::Unresolved => "CONNECTING".into(),
            AuthStatus::Anonymous => "READ-ONLY".into(),
            AuthStatus::AuthorizationDenied => match &self.github_login {
                Some(login) => format!("DENIED (@{login})"),
                None => "DENIED".into(),
            },
            AuthStatus::PasskeyEnrollmentRequired | AuthStatus::Active => {
                match &self.github_login {
                    Some(login) => format!("@{login}"),
                    None => "@operator".into(),
                }
            }
        }
    }
}

fn fallback_role_metadata(
    role_id: &str,
    active_badge: Option<&RoleBadgeView>,
    baseline_role: Option<&str>,
) -> (
    Option<String>,
    String,
    RoleActivationDto,
    crate::dto::StepUpRequirement,
) {
    match role_id {
        "super-operator" => (
            Some("Super Operator".into()),
            "All-access Passkey role (2m idle, 15m session, single +15m last-2m renewal)".into(),
            RoleActivationDto::super_operator(),
            crate::dto::StepUpRequirement::Passkey,
        ),
        "platform-admin" => (
            Some("Platform Administrator".into()),
            "Short-lived step-up role for platform RBAC, folios, invites, and resets.".into(),
            RoleActivationDto::timed(900, 300),
            crate::dto::StepUpRequirement::Passkey,
        ),
        "ci-operator" => (
            Some("CI Operator".into()),
            "Elective role granting CI queue control and HA failover actions.".into(),
            RoleActivationDto::elective(),
            crate::dto::StepUpRequirement::None,
        ),
        _ if baseline_role == Some(role_id) || role_id == "operator" => (
            Some("Baseline Operator".into()),
            "Canonical baseline console operator access; always active after passkey enrollment."
                .into(),
            RoleActivationDto::pinned_baseline(),
            crate::dto::StepUpRequirement::None,
        ),
        _ => (
            active_badge.and_then(|b| b.display_name.clone()),
            String::new(),
            active_badge.map_or_else(RoleActivationDto::elective, |b| b.activation),
            crate::dto::StepUpRequirement::None,
        ),
    }
}

/// Cluster-wide CI queue KPI summary (`CI > Queue & Logs`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CiQueueStats {
    pub queue_depth: u32,
    pub concurrency: u32,
    pub total_jobs: u32,
    pub running_jobs: u32,
    pub queued_jobs: u32,
    pub completed_jobs: u32,
    pub failed_jobs: u32,
    pub skipped_jobs: u32,
    pub superseded_jobs: u32,
}

/// One pipeline stage execution record within a [`CiJobSummary`] (`CI > Queue & Logs` and `CI > Worker Nodes`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CiJobStage {
    pub id: String,
    pub name: String,
    pub assigned_node: Option<String>,
    pub threads: u32,
    pub state: StageState,
    pub duration_secs: u64,
    pub exit_code: i32,
    #[serde(default)]
    pub skip_reason: Option<SkipReason>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub exclusive: bool,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub toolchain: Option<String>,
    #[serde(default)]
    pub wave: u32,
    #[serde(default)]
    pub error: Option<String>,
}

/// Compute Kahn topological DAG waves (`0..N`) for pipeline stages in place.
pub fn assign_stage_waves(stages: &mut [CiJobStage]) {
    let n = stages.len();
    if n == 0 {
        return;
    }
    let mut wave = alloc::vec![0u32; n];
    for _ in 0..n {
        let mut changed = false;
        for i in 0..n {
            let mut max_dep = 0u32;
            let mut has_dep = false;
            for dep in &stages[i].depends_on {
                if let Some(j) = stages.iter().position(|s| s.id == *dep) {
                    if j != i {
                        has_dep = true;
                        let candidate = wave[j].saturating_add(1);
                        if candidate > max_dep {
                            max_dep = candidate;
                        }
                    }
                }
            }
            if has_dep && max_dep > wave[i] {
                wave[i] = max_dep;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    for (s, w) in stages.iter_mut().zip(wave) {
        s.wave = w;
    }
}

/// Aggregate view model for `Area::ModelRunner` (`MR`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ModelRunnerView {
    #[serde(default)]
    pub status: Option<ModelRunnerStatusDto>,
    #[serde(default)]
    pub connection: Option<ModelRunnerConnectionDto>,
}

/// Backwards-compatible name for [`PlatformSnapshotDto`].
pub type PlatformView = PlatformSnapshotDto;

/// Queue or recent CI job record with full string `job_id`, per-stage breakdown, and raw build log lines.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CiJobSummary {
    /// Canonical string job ID on `ActionRunner-controller` (e.g. `"job-1794054497-8c395767"`).
    pub job_id_str: String,
    /// Packed `u64` job ID matching [`Train::job_id`].
    pub job_id: u64,
    pub repo: RepoId,
    pub ref_name: String,
    pub commit_sha: String,
    /// `"active"`, `"queued"`, `"passed"`, `"failed"`, or `"skipped"`.
    pub queue_state: String,
    pub elapsed_secs: u64,
    pub wait_secs: u64,
    #[serde(default)]
    pub queue_position: u32,
    #[serde(default)]
    pub sender: String,
    #[serde(default)]
    pub event_type: String,
    pub quality_score: u32,
    pub coverage_bp: u32,
    pub tests_passed: u32,
    pub tests_total: u32,
    pub benchmark_summary: String,
    pub stages: Vec<CiJobStage>,
    /// Sanitized raw log lines fetched from `GET /api/jobs/{id}/log` (empty until loaded).
    #[serde(default)]
    pub raw_log_lines: Vec<String>,
    /// Semantic ANSI SGR tones parallel to `raw_log_lines`.
    #[serde(default)]
    pub raw_log_tones: Vec<LogTone>,
    /// Total non-empty lines observed before tail truncation.
    #[serde(default)]
    pub total_log_lines: u32,
}

fn default_max_active_roles_header_chars() -> u32 {
    DEFAULT_MAX_ACTIVE_ROLES_HEADER_CHARS
}

/// Full view model snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewModel {
    pub source: DataSource,
    /// Scorecards, sorted by [`RepoId`].
    pub repos: Vec<RepoScore>,
    pub selection: Option<Selection>,
    /// Trainway of the selection (submodule repo when one is selected).
    pub topology: Option<RepoTopology>,
    /// Active (or most recent) deployment gate of the selected parent repo.
    pub gate: Option<DeploymentGate>,
    /// All active/recent A|B deployments across applications (`Area::AbDeploy`).
    #[serde(default)]
    pub ab_deployments: Vec<DeploymentGate>,
    /// Currently selected application identifier in `Area::AbDeploy` (`service` / `deployment_id`).
    #[serde(default)]
    pub selected_application: Option<String>,
    /// History strip, newest first.
    pub history: Vec<DeploymentSummary>,
    /// Active TTL-bounded deployment leases.
    #[serde(default)]
    pub leases: Vec<CdLease>,
    /// Fabric nodes, sorted by id.
    pub nodes: Vec<FabricNode>,
    /// Declarative `MuIsolation` sandbox profiles.
    #[serde(default)]
    pub sandboxes: Vec<SandboxProfileSummary>,
    /// `Area::Registry` (`REG`) view state.
    #[serde(default)]
    pub registry: RegistryView,
    /// `Area::Observe` (`OBS`) view state.
    #[serde(default)]
    pub observe: ObserveView,
    /// Set when the data is stale (offline snapshot): when it was saved.
    pub stale_since_epoch_ms: Option<u64>,
    /// Operator authentication & role-lease state (fail-closed `Unresolved` at `t = 0`).
    #[serde(default)]
    pub auth: AuthState,
    /// UTF-8 character budget for the signed-in `+role[rem][idle]` header display (default `120`).
    #[serde(default = "default_max_active_roles_header_chars")]
    pub max_active_roles_header_chars: u32,
    /// Signed-in user's profile, preferences (`Html`/`Wireframe`, font), and Passkey summaries.
    #[serde(default)]
    pub user_profile: Option<UserProfileDto>,
    /// Currently open skin-agnostic modal dialog, if any.
    #[serde(default)]
    pub active_dialog: Option<DialogModel>,
    /// Active, queued, and recent CI job records (`CI > Queue & Logs` and `CI > Worker Nodes`).
    #[serde(default)]
    pub ci_jobs: Vec<CiJobSummary>,
    /// Cluster-wide CI queue KPI summary (`CI > Queue & Logs`).
    #[serde(default)]
    pub ci_queue_stats: CiQueueStats,
    /// True when operator paused live periodic polling and live-push updates.
    #[serde(default)]
    pub live_paused: bool,
    /// Timestamp (Unix epoch ms) of the last successful data sync.
    #[serde(default)]
    pub last_synced_epoch_ms: u64,
    /// Active time window for `OBS > Metrics` (`"5m"`, `"1h"`, `"24h"`).
    #[serde(default)]
    pub metrics_window: String,
    /// 7-subsystem live health & maintenance summary (`Dashboard` and `Platform > Maintenance`).
    #[serde(default)]
    pub subsystem_health: SubsystemHealthSummary,
    /// Ecosystem-agnostic Continuous Delivery runs (`Area::Cd`).
    #[serde(default)]
    pub cd_runs: Vec<CdRunDto>,
    /// Read-only Model-Runner runtime & WireGuard connection view (`Area::ModelRunner`).
    #[serde(default)]
    pub model_runner: ModelRunnerView,
    /// `Area::Platform` configuration, users, invites, roles, folios, and audit feed.
    #[serde(default)]
    pub platform: PlatformSnapshotDto,
    /// M12 multimodal QoE scorecards rendered in Observability & Model-Runner areas.
    #[serde(default)]
    pub qoe_scorecards: Vec<QoeScorecard>,
    /// M12 Parametric CAD / 3D-printability DFM scorecards.
    #[serde(default)]
    pub cad_dfm_scorecards: Vec<CadDfmScorecard>,
    /// M12 cryptographic `C2PA` / `AudioSeal` / `WAM` media provenance badges.
    #[serde(default)]
    pub provenance_badges: Vec<MediaProvenanceBadge>,
    /// M12 split-conformal stage-duration prediction intervals for CI queues.
    #[serde(default)]
    pub conformal_intervals: Vec<ConformalStageInterval>,
    /// M12 persisted accessibility pacing, reduced-motion, and live-region preferences.
    #[serde(default)]
    pub accessibility: AccessibilityPrefs,
    /// Most recent status emitted by the bounded speculative prefetch queue.
    #[serde(default)]
    pub prefetch_status: Option<PrefetchStatus>,
}

impl Default for ViewModel {
    fn default() -> Self {
        Self {
            source: DataSource::default(),
            repos: Vec::new(),
            selection: None,
            topology: None,
            gate: None,
            ab_deployments: Vec::new(),
            selected_application: None,
            history: Vec::new(),
            leases: Vec::new(),
            nodes: Vec::new(),
            sandboxes: Vec::new(),
            registry: RegistryView::default(),
            observe: ObserveView::default(),
            stale_since_epoch_ms: None,
            auth: AuthState::default(),
            max_active_roles_header_chars: DEFAULT_MAX_ACTIVE_ROLES_HEADER_CHARS,
            user_profile: None,
            active_dialog: None,
            ci_jobs: Vec::new(),
            ci_queue_stats: CiQueueStats::default(),
            live_paused: false,
            last_synced_epoch_ms: 0,
            metrics_window: "1h".into(),
            subsystem_health: SubsystemHealthSummary::default(),
            cd_runs: Vec::new(),
            model_runner: ModelRunnerView::default(),
            platform: PlatformSnapshotDto::default(),
            qoe_scorecards: Vec::new(),
            cad_dfm_scorecards: Vec::new(),
            provenance_badges: Vec::new(),
            conformal_intervals: Vec::new(),
            accessibility: AccessibilityPrefs::default(),
            prefetch_status: None,
        }
    }
}

/// Incremental change to the view model.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Delta {
    Source(DataSource),
    RepoUpsert(RepoScore),
    RepoRemoved(RepoId),
    Selection(Option<Selection>),
    /// Replace the whole topology (selection or station set changed).
    Topology(Option<RepoTopology>),
    FabricRev(u64),
    SubmoduleBumpPending(bool),
    BranchUpsert(Branch),
    BranchRemoved(String),
    TrainUpsert(Train),
    TrainRemoved(u64),
    /// Replace the whole gate (deployment or test list changed).
    Gate(Option<DeploymentGate>),
    AbDeployments(Vec<DeploymentGate>),
    SelectedApplication(Option<String>),
    GateTestUpsert(GateTest),
    GateStatus {
        outcome: GateOutcome,
        rollback_reason: Option<RollbackReason>,
        tainted: bool,
        lease_expires_epoch_ms: u64,
    },
    History(Vec<DeploymentSummary>),
    Leases(Vec<CdLease>),
    NodeUpsert(FabricNode),
    NodeRemoved(String),
    Sandboxes(Vec<SandboxProfileSummary>),
    Registry(RegistryView),
    Observe(ObserveView),
    Stale(Option<u64>),
    Auth(AuthState),
    MaxActiveRolesHeaderChars(u32),
    UserProfile(Option<UserProfileDto>),
    ActiveDialog(Option<DialogModel>),
    CiJobs(Vec<CiJobSummary>),
    CiQueueStats(CiQueueStats),
    LivePaused(bool),
    LastSynced(u64),
    MetricsWindow(String),
    SubsystemHealth(SubsystemHealthSummary),
    CdRuns(Vec<CdRunDto>),
    ModelRunner(ModelRunnerView),
    Platform(PlatformSnapshotDto),
    QoeScorecards(Vec<QoeScorecard>),
    CadDfmScorecards(Vec<CadDfmScorecard>),
    ProvenanceBadges(Vec<MediaProvenanceBadge>),
    ConformalIntervals(Vec<ConformalStageInterval>),
    Accessibility(AccessibilityPrefs),
    PrefetchStatus(Option<PrefetchStatus>),
}

fn upsert_sorted<T, K: Ord + ?Sized>(v: &mut Vec<T>, item: T, key: impl Fn(&T) -> &K) {
    match v.binary_search_by(|x| key(x).cmp(key(&item))) {
        Ok(i) => v[i] = item,
        Err(i) => v.insert(i, item),
    }
}

fn remove_sorted<T, K: Ord + ?Sized>(v: &mut Vec<T>, k: &K, key: impl Fn(&T) -> &K) {
    if let Ok(i) = v.binary_search_by(|x| key(x).cmp(k)) {
        v.remove(i);
    }
}

/// Apply one delta. Deltas that target an absent topology / gate are
/// ignored (the next snapshot or replace delta carries them).
pub fn apply(vm: &mut ViewModel, delta: &Delta) {
    match delta {
        Delta::Source(s) => vm.source = s.clone(),
        Delta::RepoUpsert(r) => upsert_sorted(&mut vm.repos, r.clone(), |x| &x.id),
        Delta::RepoRemoved(id) => remove_sorted(&mut vm.repos, id, |x| &x.id),
        Delta::Selection(s) => vm.selection = s.clone(),
        Delta::Topology(t) => vm.topology = t.clone(),
        Delta::Gate(g) => vm.gate = g.clone(),
        Delta::AbDeployments(deps) => vm.ab_deployments = deps.clone(),
        Delta::SelectedApplication(app) => vm.selected_application = app.clone(),
        Delta::History(h) => vm.history = h.clone(),
        Delta::Leases(l) => vm.leases = l.clone(),
        Delta::NodeUpsert(n) => upsert_sorted(&mut vm.nodes, n.clone(), |x| x.id.as_str()),
        Delta::NodeRemoved(id) => remove_sorted(&mut vm.nodes, id.as_str(), |x| x.id.as_str()),
        Delta::Sandboxes(s) => vm.sandboxes = s.clone(),
        Delta::Registry(r) => vm.registry = r.clone(),
        Delta::Observe(o) => vm.observe = o.clone(),
        Delta::Stale(s) => vm.stale_since_epoch_ms = *s,
        Delta::Auth(a) => vm.auth = a.clone(),
        Delta::MaxActiveRolesHeaderChars(c) => vm.max_active_roles_header_chars = *c,
        Delta::UserProfile(p) => vm.user_profile = p.clone(),
        Delta::ActiveDialog(d) => vm.active_dialog = d.clone(),
        Delta::CiJobs(j) => vm.ci_jobs = j.clone(),
        Delta::CiQueueStats(s) => vm.ci_queue_stats = s.clone(),
        Delta::LivePaused(p) => vm.live_paused = *p,
        Delta::LastSynced(ts) => vm.last_synced_epoch_ms = *ts,
        Delta::MetricsWindow(w) => vm.metrics_window = w.clone(),
        Delta::SubsystemHealth(h) => vm.subsystem_health = h.clone(),
        Delta::CdRuns(runs) => vm.cd_runs = runs.clone(),
        Delta::ModelRunner(mr) => vm.model_runner = mr.clone(),
        Delta::Platform(p) => vm.platform = p.clone(),
        Delta::QoeScorecards(q) => vm.qoe_scorecards = q.clone(),
        Delta::CadDfmScorecards(c) => vm.cad_dfm_scorecards = c.clone(),
        Delta::ProvenanceBadges(b) => vm.provenance_badges = b.clone(),
        Delta::ConformalIntervals(iv) => vm.conformal_intervals = iv.clone(),
        Delta::Accessibility(a) => vm.accessibility = a.clone(),
        Delta::PrefetchStatus(ps) => vm.prefetch_status = ps.clone(),
        Delta::FabricRev(_)
        | Delta::SubmoduleBumpPending(_)
        | Delta::BranchUpsert(_)
        | Delta::BranchRemoved(_)
        | Delta::TrainUpsert(_)
        | Delta::TrainRemoved(_) => {
            if let Some(t) = vm.topology.as_mut() {
                apply_topology(t, delta);
            }
        }
        Delta::GateTestUpsert(_) | Delta::GateStatus { .. } => {
            if let Some(g) = vm.gate.as_mut() {
                apply_gate(g, delta);
            }
        }
    }
}

fn apply_topology(t: &mut RepoTopology, delta: &Delta) {
    match delta {
        Delta::FabricRev(r) => t.fabric_rev = *r,
        Delta::SubmoduleBumpPending(b) => t.submodule_bump_pending = *b,
        Delta::BranchUpsert(b) => {
            upsert_sorted(&mut t.branches, b.clone(), |x| x.ref_name.as_str());
        }
        Delta::BranchRemoved(r) => {
            remove_sorted(&mut t.branches, r.as_str(), |x| x.ref_name.as_str());
        }
        Delta::TrainUpsert(tr) => upsert_sorted(&mut t.trains, tr.clone(), |x| &x.job_id),
        Delta::TrainRemoved(id) => remove_sorted(&mut t.trains, id, |x| &x.job_id),
        _ => {}
    }
}

fn apply_gate(g: &mut DeploymentGate, delta: &Delta) {
    match delta {
        Delta::GateTestUpsert(t) => {
            if let Some(slot) = g.tests.iter_mut().find(|x| x.name == t.name) {
                *slot = t.clone();
            } else {
                g.tests.push(t.clone());
            }
        }
        Delta::GateStatus {
            outcome,
            rollback_reason,
            tainted,
            lease_expires_epoch_ms,
        } => {
            g.outcome = *outcome;
            g.rollback_reason = *rollback_reason;
            g.tainted = *tainted;
            g.lease_expires_epoch_ms = *lease_expires_epoch_ms;
        }
        _ => {}
    }
}

/// Apply a patch in order.
pub fn apply_all(vm: &mut ViewModel, deltas: &[Delta]) {
    for d in deltas {
        apply(vm, d);
    }
}

/// Merge-walk two sorted lists, emitting upserts and removals.
fn diff_sorted<T: PartialEq + Clone, K: Ord + ?Sized>(
    old: &[T],
    new: &[T],
    key: impl Fn(&T) -> &K,
    upsert: impl Fn(T) -> Delta,
    remove: impl Fn(&T) -> Delta,
    out: &mut Vec<Delta>,
) {
    let (mut i, mut j): (usize, usize) = (0, 0);
    while i < old.len() || j < new.len() {
        match (old.get(i), new.get(j)) {
            (Some(a), Some(b)) => match key(a).cmp(key(b)) {
                core::cmp::Ordering::Equal => {
                    if a != b {
                        out.push(upsert(b.clone()));
                    }
                    i += 1;
                    j += 1;
                }
                core::cmp::Ordering::Less => {
                    out.push(remove(a));
                    i += 1;
                }
                core::cmp::Ordering::Greater => {
                    out.push(upsert(b.clone()));
                    j += 1;
                }
            },
            (Some(a), None) => {
                out.push(remove(a));
                i += 1;
            }
            (None, Some(b)) => {
                out.push(upsert(b.clone()));
                j += 1;
            }
            (None, None) => break,
        }
    }
}

/// Smallest practical delta list turning `old` into `new` (both canonical).
#[must_use]
pub fn diff(old: &ViewModel, new: &ViewModel) -> Vec<Delta> {
    let mut out = Vec::new();
    if old.source != new.source {
        out.push(Delta::Source(new.source.clone()));
    }
    diff_sorted(
        &old.repos,
        &new.repos,
        |x| &x.id,
        Delta::RepoUpsert,
        |x| Delta::RepoRemoved(x.id.clone()),
        &mut out,
    );
    if old.selection != new.selection {
        out.push(Delta::Selection(new.selection.clone()));
    }
    diff_topology(old.topology.as_ref(), new.topology.as_ref(), &mut out);
    diff_gate(old.gate.as_ref(), new.gate.as_ref(), &mut out);
    if old.ab_deployments != new.ab_deployments {
        out.push(Delta::AbDeployments(new.ab_deployments.clone()));
    }
    if old.selected_application != new.selected_application {
        out.push(Delta::SelectedApplication(new.selected_application.clone()));
    }
    if old.history != new.history {
        out.push(Delta::History(new.history.clone()));
    }
    if old.leases != new.leases {
        out.push(Delta::Leases(new.leases.clone()));
    }
    diff_sorted(
        &old.nodes,
        &new.nodes,
        |x| x.id.as_str(),
        Delta::NodeUpsert,
        |x| Delta::NodeRemoved(x.id.clone()),
        &mut out,
    );
    if old.sandboxes != new.sandboxes {
        out.push(Delta::Sandboxes(new.sandboxes.clone()));
    }
    if old.registry != new.registry {
        out.push(Delta::Registry(new.registry.clone()));
    }
    if old.observe != new.observe {
        out.push(Delta::Observe(new.observe.clone()));
    }
    if old.stale_since_epoch_ms != new.stale_since_epoch_ms {
        out.push(Delta::Stale(new.stale_since_epoch_ms));
    }
    if old.auth != new.auth {
        out.push(Delta::Auth(new.auth.clone()));
    }
    if old.max_active_roles_header_chars != new.max_active_roles_header_chars {
        out.push(Delta::MaxActiveRolesHeaderChars(
            new.max_active_roles_header_chars,
        ));
    }
    if old.user_profile != new.user_profile {
        out.push(Delta::UserProfile(new.user_profile.clone()));
    }
    if old.active_dialog != new.active_dialog {
        out.push(Delta::ActiveDialog(new.active_dialog.clone()));
    }
    if old.ci_jobs != new.ci_jobs {
        out.push(Delta::CiJobs(new.ci_jobs.clone()));
    }
    if old.ci_queue_stats != new.ci_queue_stats {
        out.push(Delta::CiQueueStats(new.ci_queue_stats.clone()));
    }
    if old.live_paused != new.live_paused {
        out.push(Delta::LivePaused(new.live_paused));
    }
    if old.last_synced_epoch_ms != new.last_synced_epoch_ms {
        out.push(Delta::LastSynced(new.last_synced_epoch_ms));
    }
    if old.metrics_window != new.metrics_window {
        out.push(Delta::MetricsWindow(new.metrics_window.clone()));
    }
    if old.subsystem_health != new.subsystem_health {
        out.push(Delta::SubsystemHealth(new.subsystem_health.clone()));
    }
    if old.cd_runs != new.cd_runs {
        out.push(Delta::CdRuns(new.cd_runs.clone()));
    }
    if old.model_runner != new.model_runner {
        out.push(Delta::ModelRunner(new.model_runner.clone()));
    }
    if old.platform != new.platform {
        out.push(Delta::Platform(new.platform.clone()));
    }
    if old.qoe_scorecards != new.qoe_scorecards {
        out.push(Delta::QoeScorecards(new.qoe_scorecards.clone()));
    }
    if old.cad_dfm_scorecards != new.cad_dfm_scorecards {
        out.push(Delta::CadDfmScorecards(new.cad_dfm_scorecards.clone()));
    }
    if old.provenance_badges != new.provenance_badges {
        out.push(Delta::ProvenanceBadges(new.provenance_badges.clone()));
    }
    if old.conformal_intervals != new.conformal_intervals {
        out.push(Delta::ConformalIntervals(new.conformal_intervals.clone()));
    }
    if old.accessibility != new.accessibility {
        out.push(Delta::Accessibility(new.accessibility.clone()));
    }
    if old.prefetch_status != new.prefetch_status {
        out.push(Delta::PrefetchStatus(new.prefetch_status.clone()));
    }
    out
}

fn diff_topology(old: Option<&RepoTopology>, new: Option<&RepoTopology>, out: &mut Vec<Delta>) {
    match (old, new) {
        (None, None) => {}
        (Some(a), Some(b))
            if a.repo == b.repo
                && a.submodule == b.submodule
                && a.default_branch == b.default_branch
                && a.stations == b.stations
                && a.submodules == b.submodules
                && a.push_history == b.push_history =>
        {
            if a.fabric_rev != b.fabric_rev {
                out.push(Delta::FabricRev(b.fabric_rev));
            }
            if a.submodule_bump_pending != b.submodule_bump_pending {
                out.push(Delta::SubmoduleBumpPending(b.submodule_bump_pending));
            }
            diff_sorted(
                &a.branches,
                &b.branches,
                |x| x.ref_name.as_str(),
                Delta::BranchUpsert,
                |x| Delta::BranchRemoved(x.ref_name.clone()),
                out,
            );
            diff_sorted(
                &a.trains,
                &b.trains,
                |x| &x.job_id,
                Delta::TrainUpsert,
                |x| Delta::TrainRemoved(x.job_id),
                out,
            );
        }
        (_, b) => out.push(Delta::Topology(b.cloned())),
    }
}

fn diff_gate(old: Option<&DeploymentGate>, new: Option<&DeploymentGate>, out: &mut Vec<Delta>) {
    match (old, new) {
        (None, None) => {}
        (Some(a), Some(b))
            if a.deployment_id == b.deployment_id
                && a.repo == b.repo
                && a.service == b.service
                && a.artifact_digest == b.artifact_digest
                && a.target_node == b.target_node
                && a.staged_slot == b.staged_slot
                && a.restore_slot == b.restore_slot
                && b.tests.len() >= a.tests.len()
                && a.tests.iter().zip(&b.tests).all(|(x, y)| x.name == y.name) =>
        {
            for (i, t) in b.tests.iter().enumerate() {
                if a.tests.get(i) != Some(t) {
                    out.push(Delta::GateTestUpsert(t.clone()));
                }
            }
            if a.outcome != b.outcome
                || a.rollback_reason != b.rollback_reason
                || a.tainted != b.tainted
                || a.lease_expires_epoch_ms != b.lease_expires_epoch_ms
            {
                out.push(Delta::GateStatus {
                    outcome: b.outcome,
                    rollback_reason: b.rollback_reason,
                    tainted: b.tainted,
                    lease_expires_epoch_ms: b.lease_expires_epoch_ms,
                });
            }
        }
        (_, b) => out.push(Delta::Gate(b.cloned())),
    }
}
