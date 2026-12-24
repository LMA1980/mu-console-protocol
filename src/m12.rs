// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
//! M12 protocol view models: accessibility pacing preferences, multimodal QoE
//! scorecards, bounded speculative prefetch messages, Parametric CAD DFM
//! scorecards, cryptographic media provenance badges, and split-conformal
//! stage-duration prediction intervals.
//!
//! All numeric metrics use integer scaled units (milli-units, basis points,
//! micrometres, or milliseconds) so [`crate::ViewModel`] stays `Eq` and
//! `postcard`-compact on `no_std + alloc`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Deserializer, Serialize};

use crate::model::{Area, CrtFont, RepoId};

/// Minimum allowed live-region announcement throttle (ms) to prevent spam.
pub const MIN_LIVE_REGION_THROTTLE_MS: u32 = 1_000;
/// Default polite live-region announcement throttle (ms).
pub const DEFAULT_LIVE_REGION_THROTTLE_MS: u32 = 2_500;
/// Maximum allowed live-region announcement throttle (ms).
pub const MAX_LIVE_REGION_THROTTLE_MS: u32 = 15_000;
/// Maximum reduced-motion flush cadence in milliseconds (2 Hz / 500 ms).
pub const REDUCED_MOTION_FLUSH_MS: u32 = 500;
/// Default normal worker-to-UI flush cadence in milliseconds (10 Hz / 100 ms).
pub const NORMAL_FLUSH_MS: u32 = 100;
/// Default PolicyFolio required for Parametric CAD write/trigger actions.
pub const POLICY_MR_CAD_WRITE: &str = "mr:cad.write";

/// Persisted operator accessibility and typographic pacing preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessibilityPrefs {
    /// Active CRT font (`Hurmit` default or `OpenDyslexic`).
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub font: CrtFont,
    /// Enable expanded dyslexia-friendly letter/word/line spacing.
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub open_dyslexic_pacing: bool,
    /// Letter spacing in thousandths of an `em` (`0` = default, `35` = `0.035em`).
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub letter_spacing_milli_em: u32,
    /// Word spacing in thousandths of an `em` (`0` = default, `90` = `0.090em`).
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub word_spacing_milli_em: u32,
    /// Line height percentage (`140` = `1.40`, `155` = `1.55`).
    #[serde(
        default = "default_line_height_pct",
        deserialize_with = "null_line_height_pct"
    )]
    pub line_height_pct: u32,
    /// Honor `prefers-reduced-motion` and coalesce high-frequency live updates.
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub reduced_motion: bool,
    /// Polite ARIA live-region announcement throttle window in milliseconds.
    #[serde(
        default = "default_live_region_throttle_ms",
        deserialize_with = "null_live_region_throttle_ms"
    )]
    pub live_region_throttle_ms: u32,
}

const fn default_line_height_pct() -> u32 {
    140
}

fn null_line_height_pct<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    if d.is_human_readable() {
        Ok(Option::<u32>::deserialize(d)?.unwrap_or_else(default_line_height_pct))
    } else {
        u32::deserialize(d)
    }
}

const fn default_live_region_throttle_ms() -> u32 {
    DEFAULT_LIVE_REGION_THROTTLE_MS
}

fn null_live_region_throttle_ms<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    if d.is_human_readable() {
        Ok(Option::<u32>::deserialize(d)?.unwrap_or_else(default_live_region_throttle_ms))
    } else {
        u32::deserialize(d)
    }
}

impl Default for AccessibilityPrefs {
    fn default() -> Self {
        Self {
            font: CrtFont::Hurmit,
            open_dyslexic_pacing: false,
            letter_spacing_milli_em: 0,
            word_spacing_milli_em: 0,
            line_height_pct: default_line_height_pct(),
            reduced_motion: false,
            live_region_throttle_ms: DEFAULT_LIVE_REGION_THROTTLE_MS,
        }
    }
}

impl AccessibilityPrefs {
    /// Construct preset ergonomic spacing for `OpenDyslexic`.
    #[must_use]
    pub const fn open_dyslexic_preset(reduced_motion: bool) -> Self {
        Self {
            font: CrtFont::OpenDyslexic,
            open_dyslexic_pacing: true,
            letter_spacing_milli_em: 35,
            word_spacing_milli_em: 90,
            line_height_pct: 155,
            reduced_motion,
            live_region_throttle_ms: DEFAULT_LIVE_REGION_THROTTLE_MS,
        }
    }

    /// Return bounded preferences with safe pacing and throttle ceilings.
    #[must_use]
    pub const fn clamped(mut self) -> Self {
        if self.letter_spacing_milli_em > 120 {
            self.letter_spacing_milli_em = 120;
        }
        if self.word_spacing_milli_em > 240 {
            self.word_spacing_milli_em = 240;
        }
        if self.line_height_pct < 120 {
            self.line_height_pct = 120;
        } else if self.line_height_pct > 200 {
            self.line_height_pct = 200;
        }
        if self.live_region_throttle_ms < MIN_LIVE_REGION_THROTTLE_MS {
            self.live_region_throttle_ms = MIN_LIVE_REGION_THROTTLE_MS;
        } else if self.live_region_throttle_ms > MAX_LIVE_REGION_THROTTLE_MS {
            self.live_region_throttle_ms = MAX_LIVE_REGION_THROTTLE_MS;
        }
        self
    }

    /// Effective UI flush cadence in milliseconds (never faster than 10 Hz).
    #[must_use]
    pub const fn flush_interval_ms(&self) -> u32 {
        if self.reduced_motion {
            REDUCED_MOTION_FLUSH_MS
        } else {
            NORMAL_FLUSH_MS
        }
    }
}

/// Priority hint for bounded Web Worker speculative view prefetching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrefetchPriority {
    /// Operator hovered or focused a navigation target.
    Hover,
    /// Adjacent tab inside the active console area.
    #[default]
    AdjacentTab,
    /// Detail drill-down for the top visible row.
    DrillDown,
}

/// Outcome reported by the worker speculative prefetch queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrefetchOutcome {
    #[default]
    Queued,
    InFlight,
    Hit,
    Evicted,
    Cancelled,
    Denied,
}

/// Bounded speculative prefetch status emitted by the data worker.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PrefetchStatus {
    pub route_key: String,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub outcome: PrefetchOutcome,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub cached_entries: u32,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub max_entries: u32,
}

/// Domain category for a multimodal or web QoE scorecard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QoeDomain {
    #[default]
    WebVitals,
    Audio,
    Visual,
    Interaction,
}

/// Threshold evaluation status shared across QoE metrics and alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QoeMetricStatus {
    Pass,
    Warn,
    Fail,
    #[default]
    Unknown,
}

/// Correlated operator UX friction or streaming stall alert kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QoeAlertKind {
    #[default]
    RageClick,
    DeadClick,
    BufferUnderrun,
    InputStall,
    LayoutShift,
}

/// Single scaled QoE metric entry inside a [`QoeScorecard`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct QoeMetric {
    pub key: String,
    pub label: String,
    /// Value scaled by `1_000` (e.g. `4_250` represents `4.250`).
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub value_milli: i64,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub unit: String,
    #[serde(default)]
    pub target_milli: Option<i64>,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub status: QoeMetricStatus,
}

/// Correlated rage-click, dead-click, or streaming underrun alert.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct QoeAlert {
    pub id: String,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub kind: QoeAlertKind,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub area: Area,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub count: u32,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub severity: QoeMetricStatus,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub message: String,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub observed_at_ms: u64,
}

/// Compact multimodal QoE scorecard rendered in Observability & Model-Runner views.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct QoeScorecard {
    pub scorecard_id: String,
    pub service: String,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub domain: QoeDomain,
    /// Audio Mean Opinion Score scaled by `1_000` (`1_000..=5_000`).
    #[serde(default)]
    pub audio_mos_milli: Option<u32>,
    /// AudioBox aesthetics score scaled by `1_000`.
    #[serde(default)]
    pub audio_aesthetics_milli: Option<u32>,
    /// Video frame interpolation / upscale throughput in milli-FPS (`60_000` = `60.0 FPS`).
    #[serde(default)]
    pub visual_fps_milli: Option<u32>,
    /// LPIPS perceptual distance scaled by `1_000` (lower is better).
    #[serde(default)]
    pub lpips_milli: Option<u32>,
    /// Largest Contentful Paint in milliseconds.
    #[serde(default)]
    pub lcp_ms: Option<u32>,
    /// Interaction to Next Paint in milliseconds.
    #[serde(default)]
    pub inp_ms: Option<u32>,
    /// Cumulative Layout Shift scaled by `1_000` (`50` = `0.050`).
    #[serde(default)]
    pub cls_milli: Option<u32>,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub metrics: Vec<QoeMetric>,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub alerts: Vec<QoeAlert>,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub overall: QoeMetricStatus,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub sampled_at_ms: u64,
}

/// Format a non-negative milli-unit `u32` value with fixed decimal precision.
#[must_use]
pub fn format_milli_u32(val: u32, decimals: u32) -> String {
    let whole = val / 1_000;
    let frac = val % 1_000;
    match decimals {
        0 => format!("{whole}"),
        1 => format!("{whole}.{}", frac / 100),
        2 => format!("{whole}.{:02}", frac / 10),
        _ => format!("{whole}.{frac:03}"),
    }
}

/// Parametric CAD artifact file extension kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CadFileKind {
    #[default]
    Scad,
    Step,
    Stl,
    ThreeMf,
}

impl CadFileKind {
    /// Lowercase canonical file extension.
    #[must_use]
    pub const fn ext(self) -> &'static str {
        match self {
            Self::Scad => "scad",
            Self::Step => "step",
            Self::Stl => "stl",
            Self::ThreeMf => "3mf",
        }
    }
}

/// Deterministic pass/warn/fail verdict for a CAD DFM check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CadCheckVerdict {
    Pass,
    Warn,
    Fail,
    #[default]
    NotApplicable,
}

/// Immutable `vXX` CAD artifact lineage record.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CadRevisionArtifact {
    pub revision: String,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub kind: CadFileKind,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub sha256: String,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub bytes: u64,
}

/// Hinge or moving-assembly intersection verdict at an explicit articulation angle.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CadClearanceVerdict {
    /// Articulation angle in degrees (e.g. `0`, `45`, `90`).
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub angle_deg: u32,
    /// Minimum measured clearance in micrometres (`250` = `0.25 mm`).
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub clearance_um: u32,
    /// Detected self/part intersection count (`0` required for `Pass`).
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub intersections: u32,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub verdict: CadCheckVerdict,
}

/// Red/blue volumetric STL revision diff summary between two immutable revisions.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CadStlDiffSummary {
    pub base_revision: String,
    pub head_revision: String,
    /// Added material volume in milli-mm^3.
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub added_volume_mm3_milli: i64,
    /// Removed material volume in milli-mm^3.
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub removed_volume_mm3_milli: i64,
    /// Maximum Hausdorff surface deviation in micrometres.
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub max_deviation_um: u32,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub verdict: CadCheckVerdict,
}

/// Parametric CAD / 3D-printability DFM scorecard rendered in Model-Runner & Registry views.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CadDfmScorecard {
    pub part_id: String,
    pub display_name: String,
    /// Immutable revision label (e.g. `"v04"`).
    pub revision: String,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub manifold: bool,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub warning_count: u32,
    /// Minimum wall thickness in micrometres (`1_200` = `1.20 mm`).
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub min_wall_um: u32,
    /// Maximum unsupported overhang angle in degrees (`45` = `45 deg`).
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub max_overhang_deg: u32,
    /// Articulated hinge clearance checks (`0`, `45`, `90` degrees).
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub hinge_verdicts: Vec<CadClearanceVerdict>,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub thread_verdict: CadCheckVerdict,
    /// Immutable `.scad` / `.step` / `.stl` / `.3mf` artifact lineage entries.
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub artifacts: Vec<CadRevisionArtifact>,
    #[serde(default)]
    pub stl_diff: Option<CadStlDiffSummary>,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub overall: CadCheckVerdict,
    /// PolicyFolio identifier gating CAD write/trigger actions.
    #[serde(default = "default_cad_folio", deserialize_with = "null_cad_folio")]
    pub required_folio: String,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub updated_at_ms: u64,
}

fn default_cad_folio() -> String {
    String::from(POLICY_MR_CAD_WRITE)
}

fn null_cad_folio<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    if d.is_human_readable() {
        Ok(Option::<String>::deserialize(d)?.unwrap_or_else(default_cad_folio))
    } else {
        String::deserialize(d)
    }
}

impl Default for CadDfmScorecard {
    fn default() -> Self {
        Self {
            part_id: String::new(),
            display_name: String::new(),
            revision: String::new(),
            manifold: false,
            warning_count: 0,
            min_wall_um: 0,
            max_overhang_deg: 0,
            hinge_verdicts: Vec::new(),
            thread_verdict: CadCheckVerdict::NotApplicable,
            artifacts: Vec::new(),
            stl_diff: None,
            overall: CadCheckVerdict::NotApplicable,
            required_folio: default_cad_folio(),
            updated_at_ms: 0,
        }
    }
}

/// Cryptographic or neural media provenance verification scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceScheme {
    #[default]
    C2pa,
    AudioSeal,
    Wam,
}

impl ProvenanceScheme {
    /// Canonical uppercase badge prefix.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::C2pa => "C2PA",
            Self::AudioSeal => "AudioSeal",
            Self::Wam => "WAM",
        }
    }
}

/// Media provenance verification outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceVerdict {
    Verified,
    Tampered,
    #[default]
    Unknown,
}

impl ProvenanceVerdict {
    /// Canonical status text.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Verified => "Verified",
            Self::Tampered => "Tampered",
            Self::Unknown => "Unknown",
        }
    }
}

/// Cryptographic `C2PA` + neural watermark provenance badge on generated media entries.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MediaProvenanceBadge {
    pub asset_id: String,
    pub label: String,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub scheme: ProvenanceScheme,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub verdict: ProvenanceVerdict,
    #[serde(default)]
    pub signer: Option<String>,
    /// Detector confidence in basis points (`0..=10_000`).
    #[serde(default)]
    pub confidence_bp: Option<u32>,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub verified_at_ms: u64,
}

/// Split-conformal `(1 - alpha)` stage-duration prediction interval for CI job queues.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ConformalStageInterval {
    pub job_id: u64,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub repo: RepoId,
    pub stage_id: String,
    /// Miscoverage level `alpha` in basis points (`1_000` = `10%`, i.e. `90%` coverage).
    #[serde(default = "default_alpha_bp", deserialize_with = "null_alpha_bp")]
    pub alpha_bp: u32,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub lower_secs: u32,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub median_secs: u32,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub upper_secs: u32,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub calibration_samples: u32,
    #[serde(default, deserialize_with = "crate::dto::null_default")]
    pub anomalous_runtime: bool,
}

const fn default_alpha_bp() -> u32 {
    1_000
}

fn null_alpha_bp<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    if d.is_human_readable() {
        Ok(Option::<u32>::deserialize(d)?.unwrap_or_else(default_alpha_bp))
    } else {
        u32::deserialize(d)
    }
}

impl ConformalStageInterval {
    /// Target nominal coverage `(1 - alpha)` in basis points (`0..=10_000`).
    #[must_use]
    pub const fn coverage_bp(&self) -> u32 {
        10_000u32.saturating_sub(self.alpha_bp)
    }

    /// Format compact interval summary such as `"90%: 42s-118s (p50 74s)"`.
    #[must_use]
    pub fn format_interval(&self) -> String {
        let cov_pct = self.coverage_bp() / 100;
        format!(
            "{cov_pct}%: {}s-{}s (p50 {}s)",
            self.lower_secs, self.upper_secs, self.median_secs
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accessibility_prefs_clamp_and_flush_cadence() {
        let preset = AccessibilityPrefs::open_dyslexic_preset(false);
        assert_eq!(preset.font, CrtFont::OpenDyslexic);
        assert!(preset.open_dyslexic_pacing);
        assert_eq!(preset.flush_interval_ms(), NORMAL_FLUSH_MS);

        let reduced = AccessibilityPrefs::open_dyslexic_preset(true);
        assert_eq!(reduced.flush_interval_ms(), REDUCED_MOTION_FLUSH_MS);

        let clamped = AccessibilityPrefs {
            font: CrtFont::Hurmit,
            open_dyslexic_pacing: true,
            letter_spacing_milli_em: 500,
            word_spacing_milli_em: 999,
            line_height_pct: 50,
            reduced_motion: false,
            live_region_throttle_ms: 100,
        }
        .clamped();
        assert_eq!(clamped.letter_spacing_milli_em, 120);
        assert_eq!(clamped.word_spacing_milli_em, 240);
        assert_eq!(clamped.line_height_pct, 120);
        assert_eq!(clamped.live_region_throttle_ms, MIN_LIVE_REGION_THROTTLE_MS);
    }

    #[test]
    fn conformal_interval_formats_coverage_and_bounds() {
        let iv = ConformalStageInterval {
            job_id: 42,
            repo: RepoId::new("LMA1980", "mu-console"),
            stage_id: String::from("test-check"),
            alpha_bp: 1_000,
            lower_secs: 42,
            median_secs: 74,
            upper_secs: 118,
            calibration_samples: 64,
            anomalous_runtime: false,
        };
        assert_eq!(iv.coverage_bp(), 9_000);
        assert_eq!(iv.format_interval(), "90%: 42s-118s (p50 74s)");
    }

    #[test]
    fn format_milli_handles_precision_levels() {
        assert_eq!(format_milli_u32(4_250, 2), "4.25");
        assert_eq!(format_milli_u32(60_000, 1), "60.0");
        assert_eq!(format_milli_u32(45, 3), "0.045");
        assert_eq!(format_milli_u32(12_800, 0), "12");
    }

    #[test]
    fn provenance_and_cad_labels_match_contract() {
        assert_eq!(ProvenanceScheme::C2pa.label(), "C2PA");
        assert_eq!(ProvenanceScheme::AudioSeal.label(), "AudioSeal");
        assert_eq!(ProvenanceScheme::Wam.label(), "WAM");
        assert_eq!(ProvenanceVerdict::Verified.label(), "Verified");
        assert_eq!(ProvenanceVerdict::Tampered.label(), "Tampered");
        assert_eq!(ProvenanceVerdict::Unknown.label(), "Unknown");
        assert_eq!(CadFileKind::ThreeMf.ext(), "3mf");
        assert_eq!(CadDfmScorecard::default().required_folio, "mr:cad.write");
    }

    #[test]
    fn m12_dtos_accept_explicit_json_nulls_and_custom_defaults() {
        use crate::dto::null_safe_tests::from_json;

        let prefs: AccessibilityPrefs = from_json(
            r#"{
                "font": null,
                "open_dyslexic_pacing": null,
                "letter_spacing_milli_em": null,
                "word_spacing_milli_em": null,
                "line_height_pct": null,
                "reduced_motion": null,
                "live_region_throttle_ms": null
            }"#,
        );
        assert_eq!(prefs, AccessibilityPrefs::default());
        assert_eq!(prefs.line_height_pct, 140);
        assert_eq!(
            prefs.live_region_throttle_ms,
            DEFAULT_LIVE_REGION_THROTTLE_MS
        );

        let prefetch: PrefetchStatus = from_json(
            r#"{
                "route_key": "ci/queue",
                "outcome": null,
                "cached_entries": null,
                "max_entries": null
            }"#,
        );
        assert_eq!(prefetch.outcome, PrefetchOutcome::Queued);
        assert_eq!(prefetch.cached_entries, 0);
        assert_eq!(prefetch.max_entries, 0);

        let scorecard: QoeScorecard = from_json(
            r#"{
                "scorecard_id": "sc-1",
                "service": "api",
                "domain": null,
                "audio_mos_milli": null,
                "metrics": [{
                    "key": "lcp",
                    "label": "LCP",
                    "value_milli": null,
                    "unit": null,
                    "target_milli": null,
                    "status": null
                }],
                "alerts": [{
                    "id": "al-1",
                    "kind": null,
                    "area": null,
                    "count": null,
                    "severity": null,
                    "message": null,
                    "observed_at_ms": null
                }],
                "overall": null,
                "sampled_at_ms": null
            }"#,
        );
        assert_eq!(scorecard.domain, QoeDomain::WebVitals);
        assert_eq!(scorecard.overall, QoeMetricStatus::Unknown);
        assert_eq!(scorecard.metrics[0].status, QoeMetricStatus::Unknown);
        assert_eq!(scorecard.alerts[0].kind, QoeAlertKind::RageClick);

        let cad: CadDfmScorecard = from_json(
            r#"{
                "part_id": "hinge-01",
                "display_name": "Hinge",
                "revision": "v01",
                "manifold": null,
                "warning_count": null,
                "min_wall_um": null,
                "max_overhang_deg": null,
                "hinge_verdicts": [{
                    "angle_deg": null,
                    "clearance_um": null,
                    "intersections": null,
                    "verdict": null
                }],
                "thread_verdict": null,
                "artifacts": [{
                    "revision": "v01",
                    "kind": null,
                    "sha256": null,
                    "bytes": null
                }],
                "stl_diff": {
                    "base_revision": "v00",
                    "head_revision": "v01",
                    "added_volume_mm3_milli": null,
                    "removed_volume_mm3_milli": null,
                    "max_deviation_um": null,
                    "verdict": null
                },
                "overall": null,
                "required_folio": null,
                "updated_at_ms": null
            }"#,
        );
        assert!(!cad.manifold);
        assert_eq!(cad.thread_verdict, CadCheckVerdict::NotApplicable);
        assert_eq!(cad.artifacts[0].kind, CadFileKind::Scad);
        assert_eq!(
            cad.hinge_verdicts[0].verdict,
            CadCheckVerdict::NotApplicable
        );
        assert_eq!(
            cad.stl_diff.as_ref().unwrap().verdict,
            CadCheckVerdict::NotApplicable
        );
        assert_eq!(cad.required_folio, POLICY_MR_CAD_WRITE);

        let badge: MediaProvenanceBadge = from_json(
            r#"{
                "asset_id": "asset-1",
                "label": "Clip",
                "scheme": null,
                "verdict": null,
                "signer": null,
                "confidence_bp": null,
                "verified_at_ms": null
            }"#,
        );
        assert_eq!(badge.scheme, ProvenanceScheme::C2pa);
        assert_eq!(badge.verdict, ProvenanceVerdict::Unknown);

        let interval: ConformalStageInterval = from_json(
            r#"{
                "job_id": 7,
                "repo": null,
                "stage_id": "test-check",
                "alpha_bp": null,
                "lower_secs": null,
                "median_secs": null,
                "upper_secs": null,
                "calibration_samples": null,
                "anomalous_runtime": null
            }"#,
        );
        assert_eq!(interval.alpha_bp, 1_000);
        assert_eq!(interval.coverage_bp(), 9_000);
        assert!(!interval.anomalous_runtime);
    }

    #[test]
    fn m12_dtos_preserve_postcard_round_trips() {
        let prefs = AccessibilityPrefs::open_dyslexic_preset(true);
        let prefs_bytes = postcard::to_allocvec(&prefs).expect("encode prefs");
        assert_eq!(
            postcard::from_bytes::<AccessibilityPrefs>(&prefs_bytes).expect("decode prefs"),
            prefs
        );

        #[derive(Serialize)]
        struct PlainPrefs {
            font: CrtFont,
            open_dyslexic_pacing: bool,
            letter_spacing_milli_em: u32,
            word_spacing_milli_em: u32,
            line_height_pct: u32,
            reduced_motion: bool,
            live_region_throttle_ms: u32,
        }
        let plain_prefs_bytes = postcard::to_allocvec(&PlainPrefs {
            font: prefs.font,
            open_dyslexic_pacing: prefs.open_dyslexic_pacing,
            letter_spacing_milli_em: prefs.letter_spacing_milli_em,
            word_spacing_milli_em: prefs.word_spacing_milli_em,
            line_height_pct: prefs.line_height_pct,
            reduced_motion: prefs.reduced_motion,
            live_region_throttle_ms: prefs.live_region_throttle_ms,
        })
        .expect("encode plain prefs");
        assert_eq!(prefs_bytes, plain_prefs_bytes);

        let cad = CadDfmScorecard {
            part_id: String::from("bracket"),
            display_name: String::from("Bracket"),
            revision: String::from("v04"),
            manifold: true,
            warning_count: 1,
            min_wall_um: 1_200,
            max_overhang_deg: 42,
            hinge_verdicts: alloc::vec![CadClearanceVerdict {
                angle_deg: 45,
                clearance_um: 250,
                intersections: 0,
                verdict: CadCheckVerdict::Pass,
            }],
            thread_verdict: CadCheckVerdict::Pass,
            artifacts: alloc::vec![CadRevisionArtifact {
                revision: String::from("v04"),
                kind: CadFileKind::ThreeMf,
                sha256: String::from("deadbeef"),
                bytes: 2048,
            }],
            stl_diff: Some(CadStlDiffSummary {
                base_revision: String::from("v03"),
                head_revision: String::from("v04"),
                added_volume_mm3_milli: 120,
                removed_volume_mm3_milli: -30,
                max_deviation_um: 85,
                verdict: CadCheckVerdict::Warn,
            }),
            overall: CadCheckVerdict::Pass,
            required_folio: String::from("mr:cad.custom"),
            updated_at_ms: 1_700_000_000_000,
        };
        let cad_bytes = postcard::to_allocvec(&cad).expect("encode cad");
        assert_eq!(
            postcard::from_bytes::<CadDfmScorecard>(&cad_bytes).expect("decode cad"),
            cad
        );

        let iv = ConformalStageInterval {
            job_id: 99,
            repo: RepoId::new("LMA1980", "mu-console"),
            stage_id: String::from("clippy-check"),
            alpha_bp: 500,
            lower_secs: 15,
            median_secs: 28,
            upper_secs: 49,
            calibration_samples: 32,
            anomalous_runtime: true,
        };
        let iv_bytes = postcard::to_allocvec(&iv).expect("encode interval");
        assert_eq!(
            postcard::from_bytes::<ConformalStageInterval>(&iv_bytes).expect("decode interval"),
            iv
        );

        let sc = QoeScorecard {
            scorecard_id: String::from("sc-9"),
            service: String::from("media"),
            domain: QoeDomain::Audio,
            audio_mos_milli: Some(4_320),
            metrics: alloc::vec![QoeMetric {
                key: String::from("mos"),
                label: String::from("MOS"),
                value_milli: 4_320,
                unit: String::from("score"),
                target_milli: Some(4_000),
                status: QoeMetricStatus::Pass,
            }],
            alerts: alloc::vec![QoeAlert {
                id: String::from("a-1"),
                kind: QoeAlertKind::BufferUnderrun,
                area: Area::Observability,
                count: 2,
                severity: QoeMetricStatus::Warn,
                message: String::from("underrun"),
                observed_at_ms: 1_700_000_000_500,
            }],
            overall: QoeMetricStatus::Pass,
            sampled_at_ms: 1_700_000_000_500,
            ..QoeScorecard::default()
        };
        let sc_bytes = postcard::to_allocvec(&sc).expect("encode scorecard");
        assert_eq!(
            postcard::from_bytes::<QoeScorecard>(&sc_bytes).expect("decode scorecard"),
            sc
        );

        let pf = PrefetchStatus {
            route_key: String::from("ci/overview"),
            outcome: PrefetchOutcome::Hit,
            cached_entries: 3,
            max_entries: 8,
        };
        let pf_bytes = postcard::to_allocvec(&pf).expect("encode prefetch");
        assert_eq!(
            postcard::from_bytes::<PrefetchStatus>(&pf_bytes).expect("decode prefetch"),
            pf
        );

        let badge = MediaProvenanceBadge {
            asset_id: String::from("a-2"),
            label: String::from("Frame"),
            scheme: ProvenanceScheme::AudioSeal,
            verdict: ProvenanceVerdict::Verified,
            signer: Some(String::from("signer-a")),
            confidence_bp: Some(9_950),
            verified_at_ms: 1_700_000_001_000,
        };
        let badge_bytes = postcard::to_allocvec(&badge).expect("encode badge");
        assert_eq!(
            postcard::from_bytes::<MediaProvenanceBadge>(&badge_bytes).expect("decode badge"),
            badge
        );
    }
}
