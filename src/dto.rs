// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
//! JSON DTOs of the read-only REST + SSE API the data worker consumes.
//!
//! This module is the client side of the contract documented in
//! `docs/api-contract.md`. ActionRunner-controller serves `/api/repos*` and
//! the CI event kinds on `/api/events`; MuConDe-controller serves
//! `/api/cd/*`; MuRegist serves `/api/reg/v1/*`; MuObserve serves
//! `/api/obs/v1/*`. All field names are `snake_case`, enums are `snake_case`
//! strings, timestamps are Unix epoch milliseconds and unknown fields are
//! ignored, so servers may add fields without breaking the console.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::model::{Area, AuthReasonCode, ConsoleSkin, CrtFont, RepoId, RoleLeaseView, SkipReason};
pub use crate::view::{
    CanaryBundleState, GateOutcome, LogSeverity, PackageEcosystem, PrState, ProblemCategory,
    RepoStatus, RollbackReason, Slot, SmartscapeLayer, StageState, TestState, Visibility,
};

/// Deserialize a field, treating human-readable `null` values as `T::default()`
/// while preserving raw binary encoding for formats such as `postcard`.
///
/// # Errors
///
/// Returns a deserialization error if the underlying value cannot be decoded.
pub fn null_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    if d.is_human_readable() {
        Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
    } else {
        T::deserialize(d)
    }
}

/// Deserialize a `bool`, treating human-readable `null` values as `true`
/// while preserving raw binary encoding for formats such as `postcard`.
///
/// # Errors
///
/// Returns a deserialization error if the underlying value cannot be decoded.
pub fn null_true<'de, D>(d: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    if d.is_human_readable() {
        Ok(Option::<bool>::deserialize(d)?.unwrap_or(true))
    } else {
        bool::deserialize(d)
    }
}

/// Convert an `ActionRunner-controller` job identifier (e.g.
/// `"job-1793563200-44444444"`, `"job-1793563200-44444444-2"`, or `"1234"`)
/// into a deterministic `u64` that preserves chronological ordering and `-{seq}`
/// uniqueness across jobs created in the same second on the same commit.
#[must_use]
pub fn parse_job_id_str(s: &str) -> u64 {
    if let Ok(n) = s.parse::<u64>() {
        return n;
    }
    if let Some(rest) = s.strip_prefix("job-") {
        let mut parts = rest.split('-');
        let ts = parts
            .next()
            .and_then(|p| p.parse::<u64>().ok())
            .unwrap_or(0);
        let suffix = parts.next().unwrap_or("");
        let hex_prefix: String = suffix
            .chars()
            .filter(char::is_ascii_hexdigit)
            .take(6)
            .collect();
        let low = u64::from_str_radix(&hex_prefix, 16).unwrap_or(0);
        let seq_part = parts.next();
        let has_extra = parts.next().is_some();
        if !has_extra && (ts > 0 || low > 0) && ts < (1u64 << 31) {
            match seq_part {
                None => return (ts << 24) | (low & 0x00FF_FFFF),
                Some(seq_s) => {
                    if let Ok(seq) = seq_s.parse::<u64>() {
                        if seq > 0 && seq < 512 {
                            return (seq << 55) | (ts << 24) | (low & 0x00FF_FFFF);
                        }
                    }
                }
            }
        }
    }
    // Fallback deterministic FNV-1a 64-bit hash.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Format a `u64` job identifier for display.
///
/// Small integer job identifiers (e.g. `100`, `1234` in fixture scenarios)
/// format as decimal strings, whereas packed `job-{ts}-{sha}[-{seq}]`
/// identifiers produced by [`parse_job_id_str`] format as their 6-character
/// hexadecimal commit SHA prefix (plus optional `-{seq}` suffix).
#[must_use]
pub fn format_job_id(job_id: u64) -> String {
    let ts = (job_id >> 24) & 0x7FFF_FFFF;
    let seq = job_id >> 55;
    if ts >= 1_000_000_000 {
        if seq > 0 {
            format!("{:06x}-{seq}", job_id & 0x00FF_FFFF)
        } else {
            format!("{:06x}", job_id & 0x00FF_FFFF)
        }
    } else {
        format!("{job_id}")
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawJobId {
    Num(u64),
    Str(String),
    Brief {
        #[serde(deserialize_with = "de_job_id")]
        job_id: u64,
    },
}

impl RawJobId {
    fn into_u64(self) -> u64 {
        match self {
            Self::Num(n) => n,
            Self::Str(s) => parse_job_id_str(&s),
            Self::Brief { job_id } => job_id,
        }
    }
}

fn de_job_id<'de, D>(d: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(RawJobId::deserialize(d)?.into_u64())
}

fn de_opt_job_id<'de, D>(d: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<RawJobId>::deserialize(d)?.map(RawJobId::into_u64))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawStageSignal {
    State(StageState),
    Signal {
        state: StageState,
        #[serde(default)]
        node_id: Option<String>,
    },
}

fn de_stage_states<'de, D>(d: D) -> Result<Vec<StageState>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<Vec<RawStageSignal>>::deserialize(d)?.unwrap_or_default();
    Ok(raw
        .into_iter()
        .map(|s| match s {
            RawStageSignal::State(st) | RawStageSignal::Signal { state: st, .. } => st,
        })
        .collect())
}

/// `submodules[]` entry of [`RepoDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmoduleDto {
    pub path: String,
    pub owner: String,
    pub repo: String,
    #[serde(default, deserialize_with = "null_default")]
    pub pinned_sha: String,
}

/// `parents[]` entry of [`RepoDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParentDto {
    pub owner: String,
    pub repo: String,
    pub path: String,
}

/// `GET /api/repos` -> `[RepoDto]` or `{ "fabric_rev", "authenticated", "repos": [RepoDto] }`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RepoDto {
    pub owner: String,
    pub repo: String,
    #[serde(default, deserialize_with = "null_default")]
    pub visibility: Visibility,
    #[serde(default, deserialize_with = "null_default")]
    pub default_branch: String,
    #[serde(default, deserialize_with = "null_default")]
    pub commit_sha: String,
    #[serde(default, deserialize_with = "de_opt_job_id")]
    pub latest_job_id: Option<u64>,
    /// Quality score, percent 0..=100.
    #[serde(default, deserialize_with = "null_default")]
    pub score: u32,
    /// Line coverage, percent 0.0..=100.0.
    #[serde(default, deserialize_with = "null_default")]
    pub coverage: f64,
    /// Benchmark delta vs. default branch, signed percent.
    #[serde(default, deserialize_with = "null_default")]
    pub bench_delta: f64,
    #[serde(default, deserialize_with = "null_default")]
    pub status: RepoStatus,
    #[serde(default, deserialize_with = "null_default")]
    pub submodules: Vec<SubmoduleDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub parents: Vec<ParentDto>,
}

/// Envelope returned by `ActionRunner-controller` on `GET /api/repos`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RepoListResponseDto {
    #[serde(default, deserialize_with = "null_default")]
    pub fabric_rev: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub authenticated: bool,
    #[serde(default, deserialize_with = "null_default")]
    pub repos: Vec<RepoDto>,
}

/// `history[]` entry of [`RepoSummaryDto`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SummaryHistoryDto {
    #[serde(default, deserialize_with = "de_job_id")]
    pub job_id: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub commit_sha: String,
    #[serde(default, deserialize_with = "null_default")]
    pub score: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub coverage: f64,
}

/// `GET /api/repos/{owner}/{repo}/summary`: the CI half of the scorecard.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RepoSummaryDto {
    pub owner: String,
    pub repo: String,
    #[serde(default, deserialize_with = "null_default")]
    pub status: RepoStatus,
    #[serde(default, deserialize_with = "null_default")]
    pub commit_sha: String,
    #[serde(default, deserialize_with = "null_default")]
    pub score: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub coverage: f64,
    #[serde(default, deserialize_with = "null_default")]
    pub bench_delta: f64,
    #[serde(default, deserialize_with = "de_opt_job_id")]
    pub latest_job_id: Option<u64>,
    /// Recent quality scores, oldest first (sparkline).
    #[serde(default, deserialize_with = "null_default")]
    pub recent_scores: Vec<u32>,
    /// Structured sparkline history returned by `ActionRunner-controller`.
    #[serde(default, deserialize_with = "null_default")]
    pub history: Vec<SummaryHistoryDto>,
    #[serde(default)]
    pub letter_grade: Option<String>,
    #[serde(default)]
    pub bench_summary: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub tests_passed: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub tests_total: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub clippy_warnings: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub advisories_count: u32,
    /// Submodules returned by `/api/repos/{owner}/{repo}/summary`.
    #[serde(default, deserialize_with = "null_default")]
    pub submodules: Vec<SubmoduleDto>,
    /// Parent superprojects returned by `/api/repos/{owner}/{repo}/summary`.
    #[serde(default, deserialize_with = "null_default")]
    pub parents: Vec<ParentDto>,
}

/// `stations[]` entry of [`TopologyDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StationDto {
    pub id: String,
    pub label: String,
}

#[derive(Deserialize)]
struct BinaryStationDto {
    id: String,
    label: String,
}

#[derive(Deserialize)]
struct HumanStationDto {
    #[serde(default, deserialize_with = "null_default")]
    id: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

impl<'de> Deserialize<'de> for StationDto {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            let h = HumanStationDto::deserialize(d)?;
            Ok(Self {
                id: h.id,
                label: h
                    .label
                    .filter(|s| !s.is_empty())
                    .or(h.name)
                    .unwrap_or_default(),
            })
        } else {
            let b = BinaryStationDto::deserialize(d)?;
            Ok(Self {
                id: b.id,
                label: b.label,
            })
        }
    }
}

/// `branches[]` entry of [`TopologyDto`] (non-default refs only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchDto {
    #[serde(rename = "ref")]
    pub ref_name: String,
    pub base_ref: String,
    /// Station id where the branch was cut.
    #[serde(default, deserialize_with = "null_default")]
    pub fork_stage: String,
    #[serde(default, deserialize_with = "null_default")]
    pub pr_state: PrState,
    #[serde(default)]
    pub pr_number: Option<u32>,
    #[serde(default, deserialize_with = "null_default")]
    pub head_sha: String,
    #[serde(default, deserialize_with = "de_opt_job_id")]
    pub last_job: Option<u64>,
    #[serde(default = "default_true", deserialize_with = "null_true")]
    pub live: bool,
    #[serde(default, deserialize_with = "null_default")]
    pub push_count: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub updated_at_ms: u64,
}

#[derive(Deserialize)]
struct RawTrainDto {
    #[serde(deserialize_with = "de_job_id")]
    job_id: u64,
    #[serde(rename = "ref")]
    ref_name: String,
    #[serde(default, deserialize_with = "null_default")]
    commit_sha: String,
    #[serde(default, deserialize_with = "null_default")]
    stage: String,
    #[serde(default, deserialize_with = "null_default")]
    stage_states: Vec<RawStageSignal>,
    #[serde(default, deserialize_with = "null_default")]
    stage_nodes: Vec<Option<String>>,
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    queued_at_ms: u64,
    #[serde(default)]
    pr_number: Option<u32>,
}

/// `trains[]` entry of [`TopologyDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "RawTrainDto")]
pub struct TrainDto {
    pub job_id: u64,
    #[serde(rename = "ref")]
    pub ref_name: String,
    pub commit_sha: String,
    /// Station id of the current stage.
    pub stage: String,
    /// One state per station, in `stations[]` order.
    pub stage_states: Vec<StageState>,
    /// Per-stage worker node ids extracted from `stage_states` objects.
    pub stage_nodes: Vec<Option<String>>,
    pub node_id: Option<String>,
    pub queued_at_ms: u64,
    pub pr_number: Option<u32>,
}

impl From<RawTrainDto> for TrainDto {
    fn from(raw: RawTrainDto) -> Self {
        let mut stage_states = Vec::with_capacity(raw.stage_states.len());
        let mut nodes_from_signals = Vec::with_capacity(raw.stage_states.len());
        for sig in raw.stage_states {
            match sig {
                RawStageSignal::State(st) => {
                    stage_states.push(st);
                    nodes_from_signals.push(None);
                }
                RawStageSignal::Signal { state, node_id } => {
                    stage_states.push(state);
                    nodes_from_signals.push(node_id);
                }
            }
        }
        let stage_nodes = if raw.stage_nodes.is_empty() {
            nodes_from_signals
        } else {
            raw.stage_nodes
        };
        Self {
            job_id: raw.job_id,
            ref_name: raw.ref_name,
            commit_sha: raw.commit_sha,
            stage: raw.stage,
            stage_states,
            stage_nodes,
            node_id: raw.node_id,
            queued_at_ms: raw.queued_at_ms,
            pr_number: raw.pr_number,
        }
    }
}

/// `push_history[]` entry of [`TopologyDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushRunDto {
    #[serde(deserialize_with = "de_job_id")]
    pub job_id: u64,
    #[serde(rename = "ref")]
    pub ref_name: String,
    #[serde(default, deserialize_with = "null_default")]
    pub commit_sha: String,
    #[serde(default, deserialize_with = "null_default")]
    pub status: StageState,
    #[serde(default)]
    pub pr_number: Option<u32>,
    #[serde(default, deserialize_with = "null_default")]
    pub queued_at_ms: u64,
}

/// `GET /api/repos/{owner}/{repo}/topology`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyDto {
    pub owner: String,
    pub repo: String,
    pub default_branch: String,
    /// Head commit of the default branch (submodule-bump detection).
    #[serde(default, deserialize_with = "null_default")]
    pub head_sha: String,
    pub stations: Vec<StationDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub branches: Vec<BranchDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub trains: Vec<TrainDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub push_history: Vec<PushRunDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub fabric_rev: u64,
}

/// SSE `event: branch_created` on `/api/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchCreatedDto {
    pub owner: String,
    pub repo: String,
    #[serde(rename = "ref")]
    pub ref_name: String,
    pub base_ref: String,
    #[serde(default, deserialize_with = "null_default")]
    pub fork_stage: String,
    #[serde(default, deserialize_with = "null_default")]
    pub fabric_rev: u64,
}

/// SSE `event: branch_deleted` on `/api/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchDeletedDto {
    pub owner: String,
    pub repo: String,
    #[serde(rename = "ref")]
    pub ref_name: String,
    #[serde(default, deserialize_with = "null_default")]
    pub merged: bool,
    #[serde(default, deserialize_with = "null_default")]
    pub fabric_rev: u64,
}

/// SSE `event: pr_state_changed` on `/api/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrStateChangedDto {
    pub owner: String,
    pub repo: String,
    #[serde(rename = "ref")]
    pub ref_name: String,
    pub pr_state: PrState,
    #[serde(default)]
    pub pr_number: Option<u64>,
    #[serde(default, deserialize_with = "null_default")]
    pub fabric_rev: u64,
}

/// SSE `event: job_stage_changed` on `/api/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobStageChangedDto {
    pub owner: String,
    pub repo: String,
    #[serde(deserialize_with = "de_job_id")]
    pub job_id: u64,
    #[serde(rename = "ref")]
    pub ref_name: String,
    /// Station id of the stage that changed.
    #[serde(default, deserialize_with = "null_default")]
    pub stage: String,
    pub state: StageState,
    /// Optional full signal row (one per station); wins over `state`.
    #[serde(default, deserialize_with = "de_stage_states")]
    pub stage_states: Vec<StageState>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub fabric_rev: u64,
}

#[derive(Deserialize)]
struct RawNodeMembership {
    node_id: String,
    #[serde(default)]
    online: Option<bool>,
    #[serde(default)]
    change: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    fabric_rev: u64,
}

/// SSE `event: node_membership_changed` on `/api/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "RawNodeMembership")]
pub struct NodeMembershipChangedDto {
    pub node_id: String,
    pub online: bool,
    #[serde(default, deserialize_with = "null_default")]
    pub fabric_rev: u64,
}

impl From<RawNodeMembership> for NodeMembershipChangedDto {
    fn from(raw: RawNodeMembership) -> Self {
        let online = raw
            .online
            .unwrap_or(matches!(raw.change.as_deref(), Some("joined" | "online")));
        Self {
            node_id: raw.node_id,
            online,
            fabric_rev: raw.fabric_rev,
        }
    }
}

/// `GET /api/cd/deployments?repo={owner}/{repo}[&limit=N]` -> `[DeploymentDto]`,
/// newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentDto {
    pub deployment_id: String,
    pub owner: String,
    pub repo: String,
    pub service: String,
    pub artifact_digest: String,
    pub target_node: String,
    /// Slot currently serving traffic on the target.
    pub active_slot: Slot,
    /// Slot the candidate was staged into.
    pub staged_slot: Slot,
    pub outcome: GateOutcome,
    #[serde(default, deserialize_with = "null_default")]
    pub it_passed: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub it_total: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub started_epoch_ms: u64,
}

/// `tests[]` entry of [`GateDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateTestDto {
    pub name: String,
    pub critical: bool,
    pub state: TestState,
    #[serde(default, deserialize_with = "null_default")]
    pub duration_ms: u64,
    #[serde(default)]
    pub crate_name: Option<String>,
    #[serde(default)]
    pub log_excerpt: Option<String>,
}

/// `GET /api/cd/deployments/{id}/gate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateDto {
    pub deployment_id: String,
    pub owner: String,
    pub repo: String,
    pub service: String,
    pub artifact_digest: String,
    pub target_node: String,
    pub staged_slot: Slot,
    pub restore_slot: Slot,
    #[serde(default, deserialize_with = "null_default")]
    pub lease_expires_epoch_ms: u64,
    pub outcome: GateOutcome,
    #[serde(default)]
    pub rollback_reason: Option<RollbackReason>,
    #[serde(default, deserialize_with = "null_default")]
    pub tainted: bool,
    /// Contract order (`.muconde/MuConDe.yml` -> `integration_tests`).
    pub tests: Vec<GateTestDto>,
}

/// `GET /api/cd/leases` -> `[LeaseDto]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseDto {
    pub lease_id: String,
    pub deployment_id: String,
    pub target_node: String,
    pub service: String,
    pub artifact_digest: String,
    pub active_slot: Slot,
    pub candidate_slot: Slot,
    #[serde(default, deserialize_with = "null_default")]
    pub expires_epoch_ms: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub ttl_remaining_ms: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub promoted: bool,
}

/// SSE `event: it_progress` on `/api/cd/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItProgressDto {
    pub deployment_id: String,
    pub test_name: String,
    pub critical: bool,
    pub state: TestState,
    #[serde(default, deserialize_with = "null_default")]
    pub duration_ms: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub timestamp_epoch_ms: u64,
}

/// SSE `event: promoted` on `/api/cd/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotedDto {
    pub deployment_id: String,
    /// Slot now serving traffic.
    pub slot: Slot,
}

/// SSE `event: rolled_back` on `/api/cd/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolledBackDto {
    pub deployment_id: String,
    pub restore_slot: Slot,
    pub reason: RollbackReason,
}

/// SSE `event: tainted` on `/api/cd/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintedDto {
    pub deployment_id: String,
    pub artifact_digest: String,
    #[serde(default, deserialize_with = "null_default")]
    pub reason: String,
}

/// SSE `event: lease_expired` on `/api/cd/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseExpiredDto {
    pub deployment_id: String,
}

// ---------------------------------------------------------------- Registry DTOs (MuRegist)

/// `GET /api/reg/v1/packages` (`MuRegist` package entry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackageDto {
    pub ecosystem: PackageEcosystem,
    pub name: String,
    pub latest_version: String,
    pub versions_count: u32,
    pub sha256_prefix: String,
    pub sha256: String,
    pub deps_count: u32,
    pub yanked: bool,
    pub tainted: bool,
    pub taint_reason: Option<String>,
    pub versions: Vec<String>,
}

#[derive(Deserialize)]
struct BinaryPackageDto {
    ecosystem: PackageEcosystem,
    name: String,
    latest_version: String,
    versions_count: u32,
    sha256_prefix: String,
    sha256: String,
    deps_count: u32,
    yanked: bool,
    tainted: bool,
    taint_reason: Option<String>,
    versions: Vec<String>,
}

#[derive(Deserialize)]
struct HumanPackageDto {
    #[serde(default, deserialize_with = "null_default")]
    ecosystem: PackageEcosystem,
    #[serde(default, deserialize_with = "null_default")]
    name: String,
    #[serde(default, deserialize_with = "null_default")]
    latest_version: String,
    #[serde(default, deserialize_with = "null_default")]
    versions_count: u32,
    #[serde(default, deserialize_with = "null_default")]
    sha256_prefix: String,
    #[serde(default, deserialize_with = "null_default")]
    sha256: String,
    #[serde(default)]
    deps_count: Option<u32>,
    #[serde(default)]
    dependency_count: Option<u32>,
    #[serde(default, deserialize_with = "null_default")]
    yanked: bool,
    #[serde(default, deserialize_with = "null_default")]
    tainted: bool,
    #[serde(default)]
    taint_reason: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    versions: Vec<String>,
}

impl<'de> Deserialize<'de> for PackageDto {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            let h = HumanPackageDto::deserialize(d)?;
            Ok(Self {
                ecosystem: h.ecosystem,
                name: h.name,
                latest_version: h.latest_version,
                versions_count: h.versions_count,
                sha256_prefix: h.sha256_prefix,
                sha256: h.sha256,
                deps_count: h.deps_count.or(h.dependency_count).unwrap_or(0),
                yanked: h.yanked,
                tainted: h.tainted,
                taint_reason: h.taint_reason,
                versions: h.versions,
            })
        } else {
            let b = BinaryPackageDto::deserialize(d)?;
            Ok(Self {
                ecosystem: b.ecosystem,
                name: b.name,
                latest_version: b.latest_version,
                versions_count: b.versions_count,
                sha256_prefix: b.sha256_prefix,
                sha256: b.sha256,
                deps_count: b.deps_count,
                yanked: b.yanked,
                tainted: b.tainted,
                taint_reason: b.taint_reason,
                versions: b.versions,
            })
        }
    }
}

impl PackageDto {
    /// Return the 8-character SHA-256 prefix, falling back to `sha256` when `sha256_prefix` is empty.
    #[must_use]
    pub fn effective_sha256_prefix(&self) -> String {
        if !self.sha256_prefix.is_empty() {
            self.sha256_prefix.clone()
        } else {
            self.sha256.chars().take(8).collect()
        }
    }
}

/// `GET /api/reg/v1/canaries` (`MuRegist` canary bundle & taint entry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CanaryBundleDto {
    pub bundle_id: String,
    pub owner: String,
    pub repo: String,
    pub service: String,
    pub artifact_digest: String,
    pub state: CanaryBundleState,
    pub taint_reason: Option<String>,
    pub deployment_id: String,
    pub trace_id: String,
}

#[derive(Deserialize)]
struct BinaryCanaryBundleDto {
    bundle_id: String,
    owner: String,
    repo: String,
    service: String,
    artifact_digest: String,
    state: CanaryBundleState,
    taint_reason: Option<String>,
    deployment_id: String,
    trace_id: String,
}

#[derive(Deserialize)]
struct HumanCanaryBundleDto {
    #[serde(default, deserialize_with = "null_default")]
    bundle_id: String,
    #[serde(default, deserialize_with = "null_default")]
    owner: String,
    #[serde(default, deserialize_with = "null_default")]
    repo: String,
    #[serde(default)]
    service: Option<String>,
    #[serde(default)]
    service_name: Option<String>,
    #[serde(default)]
    artifact_digest: Option<String>,
    #[serde(default)]
    binary_digest: Option<String>,
    #[serde(default)]
    state: Option<CanaryBundleState>,
    #[serde(default)]
    status: Option<CanaryBundleState>,
    #[serde(default)]
    taint_reason: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    deployment_id: String,
    #[serde(default, deserialize_with = "null_default")]
    trace_id: String,
}

impl<'de> Deserialize<'de> for CanaryBundleDto {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            let h = HumanCanaryBundleDto::deserialize(d)?;
            Ok(Self {
                bundle_id: h.bundle_id,
                owner: h.owner,
                repo: h.repo,
                service: h
                    .service
                    .filter(|s| !s.is_empty())
                    .or(h.service_name)
                    .unwrap_or_default(),
                artifact_digest: h
                    .artifact_digest
                    .filter(|s| !s.is_empty())
                    .or(h.binary_digest)
                    .unwrap_or_default(),
                state: h.state.or(h.status).unwrap_or_default(),
                taint_reason: h.taint_reason,
                deployment_id: h.deployment_id,
                trace_id: h.trace_id,
            })
        } else {
            let b = BinaryCanaryBundleDto::deserialize(d)?;
            Ok(Self {
                bundle_id: b.bundle_id,
                owner: b.owner,
                repo: b.repo,
                service: b.service,
                artifact_digest: b.artifact_digest,
                state: b.state,
                taint_reason: b.taint_reason,
                deployment_id: b.deployment_id,
                trace_id: b.trace_id,
            })
        }
    }
}

/// Tainted digest record included in `MuRegist` `/api/v1/canaries` envelope (`taints[]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TaintedDigestDto {
    pub digest: String,
    pub service: String,
    pub reason: String,
    pub trace_id: String,
}

#[derive(Deserialize)]
struct BinaryTaintedDigestDto {
    digest: String,
    service: String,
    reason: String,
    trace_id: String,
}

#[derive(Deserialize)]
struct HumanTaintedDigestDto {
    #[serde(default, deserialize_with = "null_default")]
    digest: String,
    #[serde(default)]
    service: Option<String>,
    #[serde(default)]
    service_name: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    reason: String,
    #[serde(default, deserialize_with = "null_default")]
    trace_id: String,
}

impl<'de> Deserialize<'de> for TaintedDigestDto {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            let h = HumanTaintedDigestDto::deserialize(d)?;
            Ok(Self {
                digest: h.digest,
                service: h
                    .service
                    .filter(|s| !s.is_empty())
                    .or(h.service_name)
                    .unwrap_or_default(),
                reason: h.reason,
                trace_id: h.trace_id,
            })
        } else {
            let b = BinaryTaintedDigestDto::deserialize(d)?;
            Ok(Self {
                digest: b.digest,
                service: b.service,
                reason: b.reason,
                trace_id: b.trace_id,
            })
        }
    }
}

/// `GET /api/reg/v1/cas/status` (`MuRegist` CAS storage health).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct CasStatusDto {
    pub blob_count: u64,
    pub dedup_bytes: u64,
    pub raw_bytes: u64,
    pub dedup_savings_bytes: u64,
    pub dedup_ratio_bp: u32,
    pub gc_watermark_pct: u32,
    pub last_scrub_epoch_ms: u64,
    pub corrupt_blobs: u32,
}

#[derive(Deserialize)]
struct BinaryCasStatusDto {
    blob_count: u64,
    dedup_bytes: u64,
    raw_bytes: u64,
    dedup_savings_bytes: u64,
    dedup_ratio_bp: u32,
    gc_watermark_pct: u32,
    last_scrub_epoch_ms: u64,
    corrupt_blobs: u32,
}

#[derive(Deserialize)]
struct HumanCasStatusDto {
    #[serde(default)]
    blob_count: Option<u64>,
    #[serde(default)]
    total_blobs: Option<u64>,
    #[serde(default)]
    dedup_bytes: Option<u64>,
    #[serde(default)]
    total_bytes: Option<u64>,
    #[serde(default, deserialize_with = "null_default")]
    raw_bytes: u64,
    #[serde(default, deserialize_with = "null_default")]
    dedup_savings_bytes: u64,
    #[serde(default)]
    dedup_ratio_bp: Option<u32>,
    #[serde(default)]
    dedup_ratio_bps: Option<u32>,
    #[serde(default, deserialize_with = "null_default")]
    gc_watermark_pct: u32,
    #[serde(default, deserialize_with = "null_default")]
    last_scrub_epoch_ms: u64,
    #[serde(default)]
    corrupt_blobs: Option<u32>,
    #[serde(default)]
    corrupted_blobs: Option<u32>,
}

impl<'de> Deserialize<'de> for CasStatusDto {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            let h = HumanCasStatusDto::deserialize(d)?;
            Ok(Self {
                blob_count: h.blob_count.or(h.total_blobs).unwrap_or(0),
                dedup_bytes: h.dedup_bytes.or(h.total_bytes).unwrap_or(0),
                raw_bytes: h.raw_bytes,
                dedup_savings_bytes: h.dedup_savings_bytes,
                dedup_ratio_bp: h.dedup_ratio_bp.or(h.dedup_ratio_bps).unwrap_or(0),
                gc_watermark_pct: h.gc_watermark_pct,
                last_scrub_epoch_ms: h.last_scrub_epoch_ms,
                corrupt_blobs: h.corrupt_blobs.or(h.corrupted_blobs).unwrap_or(0),
            })
        } else {
            let b = BinaryCasStatusDto::deserialize(d)?;
            Ok(Self {
                blob_count: b.blob_count,
                dedup_bytes: b.dedup_bytes,
                raw_bytes: b.raw_bytes,
                dedup_savings_bytes: b.dedup_savings_bytes,
                dedup_ratio_bp: b.dedup_ratio_bp,
                gc_watermark_pct: b.gc_watermark_pct,
                last_scrub_epoch_ms: b.last_scrub_epoch_ms,
                corrupt_blobs: b.corrupt_blobs,
            })
        }
    }
}

impl CasStatusDto {
    /// Effective raw (un-deduplicated) byte count.
    #[must_use]
    pub fn effective_raw_bytes(&self) -> u64 {
        if self.raw_bytes > 0 {
            self.raw_bytes
        } else {
            self.dedup_bytes.saturating_add(self.dedup_savings_bytes)
        }
    }
}

// ---------------------------------------------------------------- Observe DTOs (MuObserve)

/// Node entry of [`SmartscapeDto`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SmartscapeNodeDto {
    pub id: String,
    pub label: String,
    pub layer: SmartscapeLayer,
    pub req_per_sec_bp: u32,
    pub request_rate_rps: f64,
    pub error_rate_bp: u32,
    pub error_rate_pct: f64,
    pub p95_ms: u32,
    pub p95_latency_ms: f64,
    pub healthy: bool,
    pub health_state: String,
}

#[derive(Deserialize)]
struct BinarySmartscapeNodeDto {
    id: String,
    label: String,
    layer: SmartscapeLayer,
    req_per_sec_bp: u32,
    request_rate_rps: f64,
    error_rate_bp: u32,
    error_rate_pct: f64,
    p95_ms: u32,
    p95_latency_ms: f64,
    healthy: bool,
    health_state: String,
}

#[derive(Deserialize)]
struct HumanSmartscapeNodeDto {
    #[serde(default, deserialize_with = "null_default")]
    id: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    layer: SmartscapeLayer,
    #[serde(default, deserialize_with = "null_default")]
    req_per_sec_bp: u32,
    #[serde(default, deserialize_with = "null_default")]
    request_rate_rps: f64,
    #[serde(default, deserialize_with = "null_default")]
    error_rate_bp: u32,
    #[serde(default, deserialize_with = "null_default")]
    error_rate_pct: f64,
    #[serde(default, deserialize_with = "null_default")]
    p95_ms: u32,
    #[serde(default, deserialize_with = "null_default")]
    p95_latency_ms: f64,
    #[serde(default = "default_true", deserialize_with = "null_true")]
    healthy: bool,
    #[serde(default, deserialize_with = "null_default")]
    health_state: String,
}

impl<'de> Deserialize<'de> for SmartscapeNodeDto {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            let h = HumanSmartscapeNodeDto::deserialize(d)?;
            Ok(Self {
                id: h.id,
                label: h
                    .label
                    .filter(|s| !s.is_empty())
                    .or(h.name)
                    .unwrap_or_default(),
                layer: h.layer,
                req_per_sec_bp: h.req_per_sec_bp,
                request_rate_rps: h.request_rate_rps,
                error_rate_bp: h.error_rate_bp,
                error_rate_pct: h.error_rate_pct,
                p95_ms: h.p95_ms,
                p95_latency_ms: h.p95_latency_ms,
                healthy: h.healthy,
                health_state: h.health_state,
            })
        } else {
            let b = BinarySmartscapeNodeDto::deserialize(d)?;
            Ok(Self {
                id: b.id,
                label: b.label,
                layer: b.layer,
                req_per_sec_bp: b.req_per_sec_bp,
                request_rate_rps: b.request_rate_rps,
                error_rate_bp: b.error_rate_bp,
                error_rate_pct: b.error_rate_pct,
                p95_ms: b.p95_ms,
                p95_latency_ms: b.p95_latency_ms,
                healthy: b.healthy,
                health_state: b.health_state,
            })
        }
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
const fn round_nonneg_u32(v: f64) -> u32 {
    if v <= 0.0 {
        0
    } else {
        (v + 0.5) as u32
    }
}

impl SmartscapeNodeDto {
    #[must_use]
    pub fn effective_req_per_sec_bp(&self) -> u32 {
        if self.req_per_sec_bp > 0 {
            self.req_per_sec_bp
        } else if self.request_rate_rps > 0.0 {
            round_nonneg_u32(self.request_rate_rps * 100.0)
        } else {
            0
        }
    }

    #[must_use]
    pub fn effective_error_rate_bp(&self) -> u32 {
        if self.error_rate_bp > 0 {
            self.error_rate_bp
        } else if self.error_rate_pct > 0.0 {
            round_nonneg_u32(self.error_rate_pct * 100.0)
        } else {
            0
        }
    }

    #[must_use]
    pub fn effective_p95_ms(&self) -> u32 {
        if self.p95_ms > 0 {
            self.p95_ms
        } else if self.p95_latency_ms > 0.0 {
            round_nonneg_u32(self.p95_latency_ms)
        } else {
            0
        }
    }

    #[must_use]
    pub fn effective_healthy(&self) -> bool {
        if !self.health_state.is_empty() {
            !matches!(
                self.health_state.to_ascii_lowercase().as_str(),
                "unhealthy" | "degraded" | "critical" | "error"
            )
        } else {
            self.healthy
        }
    }
}

const fn default_true() -> bool {
    true
}

/// Edge entry of [`SmartscapeDto`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SmartscapeEdgeDto {
    pub from_id: String,
    pub to_id: String,
    pub protocol: String,
    pub call_rate_rps: u32,
    pub request_rate_rps: f64,
    pub error_rate_bp: u32,
    pub error_rate_pct: f64,
    pub p95_ms: u32,
    pub p95_latency_ms: f64,
}

#[derive(Deserialize)]
struct BinarySmartscapeEdgeDto {
    from_id: String,
    to_id: String,
    protocol: String,
    call_rate_rps: u32,
    request_rate_rps: f64,
    error_rate_bp: u32,
    error_rate_pct: f64,
    p95_ms: u32,
    p95_latency_ms: f64,
}

#[derive(Deserialize)]
struct HumanSmartscapeEdgeDto {
    #[serde(default)]
    from_id: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    to_id: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    relation: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    call_rate_rps: u32,
    #[serde(default, deserialize_with = "null_default")]
    request_rate_rps: f64,
    #[serde(default, deserialize_with = "null_default")]
    error_rate_bp: u32,
    #[serde(default, deserialize_with = "null_default")]
    error_rate_pct: f64,
    #[serde(default, deserialize_with = "null_default")]
    p95_ms: u32,
    #[serde(default, deserialize_with = "null_default")]
    p95_latency_ms: f64,
}

impl<'de> Deserialize<'de> for SmartscapeEdgeDto {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            let h = HumanSmartscapeEdgeDto::deserialize(d)?;
            Ok(Self {
                from_id: h
                    .from_id
                    .filter(|s| !s.is_empty())
                    .or(h.source)
                    .unwrap_or_default(),
                to_id: h
                    .to_id
                    .filter(|s| !s.is_empty())
                    .or(h.target)
                    .unwrap_or_default(),
                protocol: h
                    .protocol
                    .filter(|s| !s.is_empty())
                    .or(h.relation)
                    .unwrap_or_default(),
                call_rate_rps: h.call_rate_rps,
                request_rate_rps: h.request_rate_rps,
                error_rate_bp: h.error_rate_bp,
                error_rate_pct: h.error_rate_pct,
                p95_ms: h.p95_ms,
                p95_latency_ms: h.p95_latency_ms,
            })
        } else {
            let b = BinarySmartscapeEdgeDto::deserialize(d)?;
            Ok(Self {
                from_id: b.from_id,
                to_id: b.to_id,
                protocol: b.protocol,
                call_rate_rps: b.call_rate_rps,
                request_rate_rps: b.request_rate_rps,
                error_rate_bp: b.error_rate_bp,
                error_rate_pct: b.error_rate_pct,
                p95_ms: b.p95_ms,
                p95_latency_ms: b.p95_latency_ms,
            })
        }
    }
}

impl SmartscapeEdgeDto {
    #[must_use]
    pub fn effective_call_rate_rps(&self) -> u32 {
        if self.call_rate_rps > 0 {
            self.call_rate_rps
        } else if self.request_rate_rps > 0.0 {
            round_nonneg_u32(self.request_rate_rps).max(1)
        } else {
            0
        }
    }

    #[must_use]
    pub fn effective_error_rate_bp(&self) -> u32 {
        if self.error_rate_bp > 0 {
            self.error_rate_bp
        } else if self.error_rate_pct > 0.0 {
            round_nonneg_u32(self.error_rate_pct * 100.0)
        } else {
            0
        }
    }

    #[must_use]
    pub fn effective_p95_ms(&self) -> u32 {
        if self.p95_ms > 0 {
            self.p95_ms
        } else if self.p95_latency_ms > 0.0 {
            round_nonneg_u32(self.p95_latency_ms)
        } else {
            0
        }
    }
}

/// `GET /api/obs/v1/smartscape`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct SmartscapeDto {
    #[serde(default, deserialize_with = "null_default")]
    pub nodes: Vec<SmartscapeNodeDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub services: Vec<SmartscapeNodeDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub processes: Vec<SmartscapeNodeDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub hosts: Vec<SmartscapeNodeDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub edges: Vec<SmartscapeEdgeDto>,
}

impl SmartscapeDto {
    /// Return unified nodes list across `nodes` or `services` + `processes` + `hosts`.
    #[must_use]
    pub fn into_nodes_and_edges(self) -> (Vec<SmartscapeNodeDto>, Vec<SmartscapeEdgeDto>) {
        if !self.nodes.is_empty() {
            return (self.nodes, self.edges);
        }
        let mut all =
            Vec::with_capacity(self.services.len() + self.processes.len() + self.hosts.len());
        for mut n in self.services {
            n.layer = SmartscapeLayer::Service;
            all.push(n);
        }
        for mut n in self.processes {
            n.layer = SmartscapeLayer::Process;
            all.push(n);
        }
        for mut n in self.hosts {
            n.layer = SmartscapeLayer::Host;
            all.push(n);
        }
        (all, self.edges)
    }
}

/// Span entry of [`TraceDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceSpanDto {
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub service: String,
    pub operation: String,
    pub start_offset_us: u64,
    pub duration_us: u64,
    pub self_time_us: u64,
    pub critical_path: bool,
    pub error: bool,
    pub status: String,
    pub status_code: String,
    pub hardware_class: String,
}

#[derive(Deserialize)]
struct BinaryTraceSpanDto {
    span_id: String,
    parent_span_id: Option<String>,
    service: String,
    operation: String,
    start_offset_us: u64,
    duration_us: u64,
    self_time_us: u64,
    critical_path: bool,
    error: bool,
    status: String,
    status_code: String,
    hardware_class: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct HumanTraceSpanDto {
    #[serde(default, deserialize_with = "null_default")]
    span_id: String,
    parent_span_id: Option<String>,
    service: Option<String>,
    service_name: Option<String>,
    operation: Option<String>,
    span_name: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    start_offset_us: u64,
    #[serde(default, deserialize_with = "null_default")]
    duration_us: u64,
    #[serde(default, deserialize_with = "null_default")]
    self_time_us: u64,
    critical_path: Option<bool>,
    is_critical_path: Option<bool>,
    #[serde(default, deserialize_with = "null_default")]
    error: bool,
    #[serde(default, deserialize_with = "null_default")]
    status: String,
    #[serde(default, deserialize_with = "null_default")]
    status_code: String,
    hardware_class: Option<String>,
    node_id: Option<String>,
}

impl<'de> Deserialize<'de> for TraceSpanDto {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            let h = HumanTraceSpanDto::deserialize(d)?;
            Ok(Self {
                span_id: h.span_id,
                parent_span_id: h.parent_span_id,
                service: h
                    .service
                    .filter(|s| !s.is_empty())
                    .or(h.service_name)
                    .unwrap_or_default(),
                operation: h
                    .operation
                    .filter(|s| !s.is_empty())
                    .or(h.span_name)
                    .unwrap_or_default(),
                start_offset_us: h.start_offset_us,
                duration_us: h.duration_us,
                self_time_us: h.self_time_us,
                critical_path: h.critical_path.or(h.is_critical_path).unwrap_or(false),
                error: h.error,
                status: h.status,
                status_code: h.status_code,
                hardware_class: h
                    .hardware_class
                    .filter(|s| !s.is_empty())
                    .or(h.node_id)
                    .unwrap_or_default(),
            })
        } else {
            let b = BinaryTraceSpanDto::deserialize(d)?;
            Ok(Self {
                span_id: b.span_id,
                parent_span_id: b.parent_span_id,
                service: b.service,
                operation: b.operation,
                start_offset_us: b.start_offset_us,
                duration_us: b.duration_us,
                self_time_us: b.self_time_us,
                critical_path: b.critical_path,
                error: b.error,
                status: b.status,
                status_code: b.status_code,
                hardware_class: b.hardware_class,
            })
        }
    }
}

impl TraceSpanDto {
    #[must_use]
    pub fn effective_error(&self) -> bool {
        self.error
            || self.status.eq_ignore_ascii_case("error")
            || self.status_code.eq_ignore_ascii_case("error")
    }
}

/// `GET /api/obs/v1/traces` and `GET /api/obs/v1/traces/{trace_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceDto {
    pub trace_id: String,
    pub root_service: String,
    pub root_operation: String,
    pub domain: String,
    pub duration_ms: u32,
    pub duration_us: u64,
    pub error: bool,
    pub error_count: u32,
    pub status: String,
    pub slow_p99: bool,
    pub started_epoch_ms: u64,
    pub spans: Vec<TraceSpanDto>,
    pub correlated_logs: Vec<OtelLogDto>,
}

#[derive(Deserialize)]
struct BinaryTraceDto {
    trace_id: String,
    root_service: String,
    root_operation: String,
    domain: String,
    duration_ms: u32,
    duration_us: u64,
    error: bool,
    error_count: u32,
    status: String,
    slow_p99: bool,
    started_epoch_ms: u64,
    spans: Vec<TraceSpanDto>,
    correlated_logs: Vec<OtelLogDto>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct HumanTraceDto {
    #[serde(default, deserialize_with = "null_default")]
    trace_id: String,
    #[serde(default, deserialize_with = "null_default")]
    root_service: String,
    #[serde(default, deserialize_with = "null_default")]
    root_operation: String,
    #[serde(default, deserialize_with = "null_default")]
    domain: String,
    #[serde(default, deserialize_with = "null_default")]
    duration_ms: u32,
    #[serde(default, deserialize_with = "null_default")]
    duration_us: u64,
    #[serde(default, deserialize_with = "null_default")]
    error: bool,
    #[serde(default, deserialize_with = "null_default")]
    error_count: u32,
    #[serde(default, deserialize_with = "null_default")]
    status: String,
    #[serde(default, deserialize_with = "null_default")]
    slow_p99: bool,
    started_epoch_ms: Option<u64>,
    start_epoch_ms: Option<u64>,
    #[serde(default, deserialize_with = "null_default")]
    spans: Vec<TraceSpanDto>,
    #[serde(default, deserialize_with = "null_default")]
    correlated_logs: Vec<OtelLogDto>,
}

impl<'de> Deserialize<'de> for TraceDto {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            let h = HumanTraceDto::deserialize(d)?;
            Ok(Self {
                trace_id: h.trace_id,
                root_service: h.root_service,
                root_operation: h.root_operation,
                domain: h.domain,
                duration_ms: h.duration_ms,
                duration_us: h.duration_us,
                error: h.error,
                error_count: h.error_count,
                status: h.status,
                slow_p99: h.slow_p99,
                started_epoch_ms: h.started_epoch_ms.or(h.start_epoch_ms).unwrap_or(0),
                spans: h.spans,
                correlated_logs: h.correlated_logs,
            })
        } else {
            let b = BinaryTraceDto::deserialize(d)?;
            Ok(Self {
                trace_id: b.trace_id,
                root_service: b.root_service,
                root_operation: b.root_operation,
                domain: b.domain,
                duration_ms: b.duration_ms,
                duration_us: b.duration_us,
                error: b.error,
                error_count: b.error_count,
                status: b.status,
                slow_p99: b.slow_p99,
                started_epoch_ms: b.started_epoch_ms,
                spans: b.spans,
                correlated_logs: b.correlated_logs,
            })
        }
    }
}

impl TraceDto {
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn effective_duration_ms(&self) -> u32 {
        if self.duration_ms > 0 {
            self.duration_ms
        } else if self.duration_us > 0 {
            ((self.duration_us + 500) / 1_000).max(1) as u32
        } else {
            0
        }
    }

    #[must_use]
    pub fn effective_error(&self) -> bool {
        self.error || self.error_count > 0 || self.status.eq_ignore_ascii_case("error")
    }
}

/// `GET /api/obs/v1/problems`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ProblemDto {
    pub problem_id: String,
    pub title: String,
    #[serde(default, deserialize_with = "null_default")]
    pub category: ProblemCategory,
    #[serde(default, deserialize_with = "null_default")]
    pub severity: String,
    #[serde(default, deserialize_with = "null_default")]
    pub burn_rate_bp: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub impacted_entity: String,
    #[serde(default, deserialize_with = "null_default")]
    pub root_cause_trace_id: String,
    #[serde(default = "default_true", deserialize_with = "null_true")]
    pub active: bool,
    #[serde(default, deserialize_with = "null_default")]
    pub status: String,
    #[serde(default, deserialize_with = "null_default")]
    pub causal_chain: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub confidence_score: f64,
    #[serde(default, deserialize_with = "null_default")]
    pub root_cause_service: String,
    #[serde(default)]
    pub root_cause_span_id: Option<String>,
    #[serde(default)]
    pub root_cause_error_message: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub summary: String,
    #[serde(default, deserialize_with = "null_default")]
    pub affected_services: Vec<String>,
    #[serde(default)]
    pub ai_diagnosis: Option<String>,
}

impl ProblemDto {
    #[must_use]
    pub fn effective_active(&self) -> bool {
        if !self.status.is_empty() {
            !matches!(
                self.status.to_ascii_lowercase().as_str(),
                "closed" | "resolved" | "inactive"
            )
        } else {
            self.active
        }
    }
}

/// `GET /api/obs/v1/logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OtelLogDto {
    pub timestamp_ms: u64,
    pub severity: LogSeverity,
    pub service: String,
    pub span_id: Option<String>,
    pub trace_id: String,
    pub message: String,
}

#[derive(Deserialize)]
struct BinaryOtelLogDto {
    timestamp_ms: u64,
    severity: LogSeverity,
    service: String,
    span_id: Option<String>,
    trace_id: String,
    message: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct HumanOtelLogDto {
    timestamp_ms: Option<u64>,
    timestamp_unix_nano: Option<i64>,
    timestamp_ns: Option<i64>,
    severity: Option<LogSeverity>,
    severity_text: Option<LogSeverity>,
    service: Option<String>,
    service_name: Option<String>,
    span_id: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    trace_id: String,
    message: Option<String>,
    body: Option<String>,
}

impl<'de> Deserialize<'de> for OtelLogDto {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            let h = HumanOtelLogDto::deserialize(d)?;
            Ok(Self {
                timestamp_ms: h.timestamp_ms.unwrap_or_else(|| {
                    h.timestamp_unix_nano
                        .or(h.timestamp_ns)
                        .and_then(|ns| u64::try_from(ns.max(0)).ok())
                        .map_or(0, |ns| ns / 1_000_000)
                }),
                severity: h.severity.or(h.severity_text).unwrap_or_default(),
                service: h
                    .service
                    .filter(|s| !s.is_empty())
                    .or(h.service_name)
                    .unwrap_or_default(),
                span_id: h.span_id,
                trace_id: h.trace_id,
                message: h
                    .message
                    .filter(|s| !s.is_empty())
                    .or(h.body)
                    .unwrap_or_default(),
            })
        } else {
            let b = BinaryOtelLogDto::deserialize(d)?;
            Ok(Self {
                timestamp_ms: b.timestamp_ms,
                severity: b.severity,
                service: b.service,
                span_id: b.span_id,
                trace_id: b.trace_id,
                message: b.message,
            })
        }
    }
}

/// `GET /api/obs/v1/metrics/timeseries`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricSeriesDto {
    pub service: String,
    #[serde(default, deserialize_with = "null_default")]
    pub hardware_class: String,
    #[serde(default, deserialize_with = "null_default")]
    pub rps: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub error_rate_bp: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub p50_ms: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub p95_ms: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub p99_ms: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub exemplar_trace_id: String,
    #[serde(default, deserialize_with = "null_default")]
    pub samples: Vec<u32>,
}

const fn abs_f64(v: f64) -> f64 {
    if v < 0.0 {
        -v
    } else {
        v
    }
}

/// Raw metric point or pre-aggregated series item from `GET /api/obs/v1/metrics/timeseries`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RawMetricPointDto {
    #[serde(default, deserialize_with = "null_default")]
    pub timestamp_ns: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub service: String,
    #[serde(default, deserialize_with = "null_default")]
    pub node_id: String,
    #[serde(default, deserialize_with = "null_default")]
    pub metric_name: String,
    #[serde(default, deserialize_with = "null_default")]
    pub metric_unit: String,
    #[serde(default, deserialize_with = "null_default")]
    pub value_f64: f64,
    #[serde(default, deserialize_with = "null_default")]
    pub arch: String,
    #[serde(default, deserialize_with = "null_default")]
    pub cpu_cluster: String,
    #[serde(default, deserialize_with = "null_default")]
    pub vlen_bits: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub hardware_class: String,
    #[serde(default, deserialize_with = "null_default")]
    pub rps: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub error_rate_bp: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub p50_ms: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub p95_ms: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub p99_ms: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub exemplar_trace_id: String,
    #[serde(default, deserialize_with = "null_default")]
    pub samples: Vec<u32>,
}

impl RawMetricPointDto {
    /// Whether this item represents a raw OTel metric point rather than a pre-aggregated series.
    #[must_use]
    pub fn is_raw_point(&self) -> bool {
        !self.metric_name.is_empty()
            || (self.hardware_class.is_empty()
                && self.samples.is_empty()
                && (!self.node_id.is_empty() || !self.arch.is_empty() || self.value_f64 != 0.0))
    }

    /// Aggregate a slice of raw metric points and/or pre-aggregated series into [`MetricSeriesDto`] rows.
    #[must_use]
    pub fn aggregate_into_series(points: &[Self]) -> Vec<MetricSeriesDto> {
        type GroupKey<'a> = (&'a str, &'a str, &'a str, &'a str, &'a str, &'a str, u32);
        let mut out = Vec::new();
        let mut groups: Vec<(GroupKey<'_>, Vec<&Self>)> = Vec::new();

        for item in points {
            if !item.is_raw_point()
                && (!item.hardware_class.is_empty()
                    || !item.samples.is_empty()
                    || item.p50_ms > 0
                    || item.p95_ms > 0
                    || item.p99_ms > 0
                    || item.rps > 0)
            {
                out.push(MetricSeriesDto {
                    service: item.service.clone(),
                    hardware_class: item.hardware_class.clone(),
                    rps: item.rps,
                    error_rate_bp: item.error_rate_bp,
                    p50_ms: item.p50_ms,
                    p95_ms: item.p95_ms,
                    p99_ms: item.p99_ms,
                    exemplar_trace_id: item.exemplar_trace_id.clone(),
                    samples: item.samples.clone(),
                });
                continue;
            }
            if !item.is_raw_point() {
                continue;
            }
            let key: GroupKey<'_> = (
                item.service.as_str(),
                item.metric_name.as_str(),
                item.metric_unit.as_str(),
                item.node_id.as_str(),
                item.arch.as_str(),
                item.cpu_cluster.as_str(),
                item.vlen_bits,
            );
            if let Some((_, bucket)) = groups.iter_mut().find(|(k, _)| *k == key) {
                bucket.push(item);
            } else {
                groups.push((key, alloc::vec![item]));
            }
        }

        for (key, mut group_points) in groups {
            if group_points.iter().any(|p| p.timestamp_ns > 0) {
                group_points.sort_by_key(|p| p.timestamp_ns);
            }
            let (svc, m_name, m_unit, node_id, arch, cpu_cluster, vlen_bits) = key;
            let service = match (svc.is_empty(), m_name.is_empty(), m_unit.is_empty()) {
                (true, true, _) => String::from("telemetry"),
                (true, false, true) => String::from(m_name),
                (true, false, false) => format!("{m_name} ({m_unit})"),
                (false, true, _) => String::from(svc),
                (false, false, true) => format!("{svc} · {m_name}"),
                (false, false, false) => format!("{svc} · {m_name} ({m_unit})"),
            };

            let mut hw_parts: Vec<String> = Vec::new();
            if !node_id.is_empty() {
                hw_parts.push(String::from(node_id));
            }
            if !arch.is_empty() {
                hw_parts.push(String::from(arch));
            }
            if !cpu_cluster.is_empty() && !cpu_cluster.eq_ignore_ascii_case("unknown") {
                hw_parts.push(String::from(cpu_cluster));
            }
            if vlen_bits > 0 {
                hw_parts.push(format!("rvv-{vlen_bits}"));
            }
            let hardware_class = if hw_parts.is_empty() {
                String::from("cluster")
            } else {
                hw_parts.join(" · ")
            };

            let max_val = group_points.iter().fold(0.0_f64, |acc, p| {
                let v = if p.value_f64.is_nan() {
                    0.0
                } else {
                    abs_f64(p.value_f64)
                };
                if v > acc {
                    v
                } else {
                    acc
                }
            });
            let scale_100 = max_val > 0.0 && max_val < 10.0;
            let total_points = group_points.len();
            let tail_start = total_points.saturating_sub(24);
            let samples: Vec<u32> = group_points[tail_start..]
                .iter()
                .map(|p| {
                    let v = if p.value_f64.is_nan() {
                        0.0
                    } else {
                        abs_f64(p.value_f64)
                    };
                    if scale_100 {
                        round_nonneg_u32(v * 100.0)
                    } else {
                        round_nonneg_u32(v)
                    }
                })
                .collect();

            let rps = u32::try_from(total_points).unwrap_or(u32::MAX);
            let mut sorted = samples.clone();
            sorted.sort_unstable();
            let (p50_ms, p95_ms, p99_ms) = if sorted.is_empty() {
                (0, 0, 0)
            } else {
                let len = sorted.len();
                let p50 = sorted[len / 2];
                let p95 = sorted[(len * 95 / 100).min(len - 1)];
                let p99 = sorted[(len * 99 / 100).min(len - 1)];
                (p50, p95, p99)
            };
            let error_rate_bp = group_points
                .iter()
                .map(|p| p.error_rate_bp)
                .max()
                .unwrap_or(0);
            let exemplar_trace_id = group_points
                .iter()
                .find(|p| !p.exemplar_trace_id.is_empty())
                .map_or_else(String::new, |p| p.exemplar_trace_id.clone());

            out.push(MetricSeriesDto {
                service,
                hardware_class,
                rps,
                error_rate_bp,
                p50_ms,
                p95_ms,
                p99_ms,
                exemplar_trace_id,
                samples,
            });
        }

        out
    }
}

/// `GET /api/obs/v1/store/status`.
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
pub struct StoreStatusDto {
    pub hot_duckdb_rows: u64,
    pub hot_spans: u64,
    pub hot_logs: u64,
    pub hot_metric_points: u64,
    pub hot_duckdb_bytes: u64,
    pub cold_parquet_partitions: u32,
    pub cold_parquet_rows: u64,
    pub cold_spans: u64,
    pub cold_logs: u64,
    pub cold_metric_points: u64,
    pub cold_parquet_bytes: u64,
    pub zstd_compression_bp: u32,
    pub estimated_compression_ratio: f64,
    pub retention_days: u32,
    pub oldest_watermark_iso: String,
}

#[derive(Deserialize)]
struct BinaryStoreStatusDto {
    hot_duckdb_rows: u64,
    hot_spans: u64,
    hot_logs: u64,
    hot_metric_points: u64,
    hot_duckdb_bytes: u64,
    cold_parquet_partitions: u32,
    cold_parquet_rows: u64,
    cold_spans: u64,
    cold_logs: u64,
    cold_metric_points: u64,
    cold_parquet_bytes: u64,
    zstd_compression_bp: u32,
    estimated_compression_ratio: f64,
    retention_days: u32,
    oldest_watermark_iso: String,
}

#[derive(Deserialize)]
struct HumanStoreStatusDto {
    #[serde(default, deserialize_with = "null_default")]
    hot_duckdb_rows: u64,
    #[serde(default, deserialize_with = "null_default")]
    hot_spans: u64,
    #[serde(default, deserialize_with = "null_default")]
    hot_logs: u64,
    #[serde(default, deserialize_with = "null_default")]
    hot_metric_points: u64,
    #[serde(default, deserialize_with = "null_default")]
    hot_duckdb_bytes: u64,
    #[serde(default)]
    cold_parquet_partitions: Option<u32>,
    #[serde(default)]
    parquet_segments: Option<u32>,
    #[serde(default, deserialize_with = "null_default")]
    cold_parquet_rows: u64,
    #[serde(default, deserialize_with = "null_default")]
    cold_spans: u64,
    #[serde(default, deserialize_with = "null_default")]
    cold_logs: u64,
    #[serde(default, deserialize_with = "null_default")]
    cold_metric_points: u64,
    #[serde(default, deserialize_with = "null_default")]
    cold_parquet_bytes: u64,
    #[serde(default, deserialize_with = "null_default")]
    zstd_compression_bp: u32,
    #[serde(default, deserialize_with = "null_default")]
    estimated_compression_ratio: f64,
    #[serde(default, deserialize_with = "null_default")]
    retention_days: u32,
    #[serde(default, deserialize_with = "null_default")]
    oldest_watermark_iso: String,
}

impl<'de> Deserialize<'de> for StoreStatusDto {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            let h = HumanStoreStatusDto::deserialize(d)?;
            Ok(Self {
                hot_duckdb_rows: h.hot_duckdb_rows,
                hot_spans: h.hot_spans,
                hot_logs: h.hot_logs,
                hot_metric_points: h.hot_metric_points,
                hot_duckdb_bytes: h.hot_duckdb_bytes,
                cold_parquet_partitions: h
                    .cold_parquet_partitions
                    .or(h.parquet_segments)
                    .unwrap_or(0),
                cold_parquet_rows: h.cold_parquet_rows,
                cold_spans: h.cold_spans,
                cold_logs: h.cold_logs,
                cold_metric_points: h.cold_metric_points,
                cold_parquet_bytes: h.cold_parquet_bytes,
                zstd_compression_bp: h.zstd_compression_bp,
                estimated_compression_ratio: h.estimated_compression_ratio,
                retention_days: h.retention_days,
                oldest_watermark_iso: h.oldest_watermark_iso,
            })
        } else {
            let b = BinaryStoreStatusDto::deserialize(d)?;
            Ok(Self {
                hot_duckdb_rows: b.hot_duckdb_rows,
                hot_spans: b.hot_spans,
                hot_logs: b.hot_logs,
                hot_metric_points: b.hot_metric_points,
                hot_duckdb_bytes: b.hot_duckdb_bytes,
                cold_parquet_partitions: b.cold_parquet_partitions,
                cold_parquet_rows: b.cold_parquet_rows,
                cold_spans: b.cold_spans,
                cold_logs: b.cold_logs,
                cold_metric_points: b.cold_metric_points,
                cold_parquet_bytes: b.cold_parquet_bytes,
                zstd_compression_bp: b.zstd_compression_bp,
                estimated_compression_ratio: b.estimated_compression_ratio,
                retention_days: b.retention_days,
                oldest_watermark_iso: b.oldest_watermark_iso,
            })
        }
    }
}

impl StoreStatusDto {
    #[must_use]
    pub fn effective_hot_rows(&self) -> u64 {
        if self.hot_duckdb_rows > 0 {
            self.hot_duckdb_rows
        } else {
            self.hot_spans
                .saturating_add(self.hot_logs)
                .saturating_add(self.hot_metric_points)
        }
    }

    #[must_use]
    pub fn effective_cold_rows(&self) -> u64 {
        if self.cold_parquet_rows > 0 {
            self.cold_parquet_rows
        } else {
            self.cold_spans
                .saturating_add(self.cold_logs)
                .saturating_add(self.cold_metric_points)
        }
    }

    #[must_use]
    pub fn effective_zstd_compression_bp(&self) -> u32 {
        if self.zstd_compression_bp > 0 {
            self.zstd_compression_bp
        } else if self.estimated_compression_ratio > 0.0 {
            round_nonneg_u32(self.estimated_compression_ratio * 100.0)
        } else {
            100
        }
    }
}

/// `GET /api/cluster/nodes` entry (`ActionRunner-controller`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ClusterNodeDto {
    pub node_id: String,
    pub is_online: bool,
    pub arch: String,
    pub active_slots: u32,
    pub max_slots: u32,
    pub cpu_load_pct: f64,
    pub ram_used_mb: u64,
    pub ram_total_mb: u64,
    pub btrfs_enabled: bool,
    pub exclusive_locked: bool,
    pub last_seen_secs_ago: u64,
    pub tags: Vec<String>,
    pub toolchains: Vec<String>,
}

#[derive(Deserialize)]
struct BinaryClusterNodeDto {
    node_id: String,
    is_online: bool,
    arch: String,
    active_slots: u32,
    max_slots: u32,
    cpu_load_pct: f64,
    ram_used_mb: u64,
    ram_total_mb: u64,
    btrfs_enabled: bool,
    exclusive_locked: bool,
    last_seen_secs_ago: u64,
    tags: Vec<String>,
    toolchains: Vec<String>,
}

#[derive(Deserialize)]
struct HumanClusterNodeDto {
    #[serde(default, deserialize_with = "null_default")]
    node_id: String,
    #[serde(default)]
    is_online: Option<bool>,
    #[serde(default)]
    online: Option<bool>,
    #[serde(default, deserialize_with = "null_default")]
    arch: String,
    #[serde(default, deserialize_with = "null_default")]
    active_slots: u32,
    #[serde(default, deserialize_with = "null_default")]
    max_slots: u32,
    #[serde(default, deserialize_with = "null_default")]
    cpu_load_pct: f64,
    #[serde(default, deserialize_with = "null_default")]
    ram_used_mb: u64,
    #[serde(default, deserialize_with = "null_default")]
    ram_total_mb: u64,
    #[serde(default, deserialize_with = "null_default")]
    btrfs_enabled: bool,
    #[serde(default, deserialize_with = "null_default")]
    exclusive_locked: bool,
    #[serde(default, deserialize_with = "null_default")]
    last_seen_secs_ago: u64,
    #[serde(default, deserialize_with = "null_default")]
    tags: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    toolchains: Vec<String>,
}

impl<'de> Deserialize<'de> for ClusterNodeDto {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            let h = HumanClusterNodeDto::deserialize(d)?;
            Ok(Self {
                node_id: h.node_id,
                is_online: h.is_online.or(h.online).unwrap_or(false),
                arch: h.arch,
                active_slots: h.active_slots,
                max_slots: h.max_slots,
                cpu_load_pct: h.cpu_load_pct,
                ram_used_mb: h.ram_used_mb,
                ram_total_mb: h.ram_total_mb,
                btrfs_enabled: h.btrfs_enabled,
                exclusive_locked: h.exclusive_locked,
                last_seen_secs_ago: h.last_seen_secs_ago,
                tags: h.tags,
                toolchains: h.toolchains,
            })
        } else {
            let b = BinaryClusterNodeDto::deserialize(d)?;
            Ok(Self {
                node_id: b.node_id,
                is_online: b.is_online,
                arch: b.arch,
                active_slots: b.active_slots,
                max_slots: b.max_slots,
                cpu_load_pct: b.cpu_load_pct,
                ram_used_mb: b.ram_used_mb,
                ram_total_mb: b.ram_total_mb,
                btrfs_enabled: b.btrfs_enabled,
                exclusive_locked: b.exclusive_locked,
                last_seen_secs_ago: b.last_seen_secs_ago,
                tags: b.tags,
                toolchains: b.toolchains,
            })
        }
    }
}

impl ClusterNodeDto {
    /// Convert `cpu_load_pct` (`0.0..=100.0`) to basis points (`0..=10_000`).
    #[must_use]
    pub fn cpu_load_bp(&self) -> u32 {
        round_nonneg_u32(self.cpu_load_pct * 100.0).min(10_000)
    }
}

/// `job` nested object inside [`CiQueueJobRecordDto`] (`GET /api/queue`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CiQueueJobSpecDto {
    #[serde(default, deserialize_with = "null_default")]
    pub id: String,
    #[serde(default, deserialize_with = "null_default")]
    pub repo_name: String,
    #[serde(default, deserialize_with = "null_default")]
    pub ref_name: String,
    #[serde(default, deserialize_with = "null_default")]
    pub commit_sha: String,
    #[serde(default, deserialize_with = "null_default")]
    pub event_type: String,
    #[serde(default, deserialize_with = "null_default")]
    pub queued_at: String,
    #[serde(default, deserialize_with = "null_default")]
    pub sender: String,
}

/// `metrics` nested object inside [`CiQueueJobRecordDto`] (`GET /api/queue`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct CiQueueMetricsDto {
    #[serde(default, deserialize_with = "null_default")]
    pub quality_score: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub letter_grade: String,
    #[serde(default, deserialize_with = "null_default")]
    pub coverage_pct: f64,
    #[serde(default, deserialize_with = "null_default")]
    pub tests_passed: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub tests_total: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub clippy_warnings: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub advisories_count: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub benchmark_summary: String,
}

/// `status.details` nested object inside [`CiQueueStageStatusDto`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CiQueueStageDetailsDto {
    #[serde(default, deserialize_with = "null_default")]
    pub duration_secs: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub exit_code: i32,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub skip_reason: Option<SkipReason>,
}

/// `status` nested object inside [`CiQueueStageDto`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CiQueueStageStatusDto {
    #[serde(default, deserialize_with = "null_default")]
    pub state: String,
    #[serde(default, deserialize_with = "null_default")]
    pub details: CiQueueStageDetailsDto,
}

/// `stages[]` entry inside [`CiQueueJobRecordDto`] (`GET /api/queue`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CiQueueStageDto {
    #[serde(default, deserialize_with = "null_default")]
    pub id: String,
    #[serde(default, deserialize_with = "null_default")]
    pub name: String,
    #[serde(default)]
    pub assigned_node: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub threads: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub tags: Vec<String>,
    #[serde(default)]
    pub toolchain: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub depends_on: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub exclusive: bool,
    #[serde(default, deserialize_with = "null_default")]
    pub status: CiQueueStageStatusDto,
    #[serde(default)]
    pub skip_reason: Option<SkipReason>,
}

impl CiQueueStageDto {
    /// Return structured skip reason from either stage-level or nested `status.details`.
    #[must_use]
    pub fn effective_skip_reason(&self) -> Option<&SkipReason> {
        self.skip_reason
            .as_ref()
            .or(self.status.details.skip_reason.as_ref())
    }
}

/// Nested `record` wrapper inside `active_jobs` / `queued_jobs` (`QueueItemView`) of `GET /api/queue`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct CiQueueJobInnerDto {
    #[serde(default, deserialize_with = "null_default")]
    pub job: CiQueueJobSpecDto,
    #[serde(default, deserialize_with = "null_default")]
    pub status: CiQueueStageStatusDto,
    #[serde(default)]
    pub metrics: Option<CiQueueMetricsDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub stages: Vec<CiQueueStageDto>,
}

/// One job record inside `active_jobs`, `queued_jobs`, or `recent_jobs` of `GET /api/queue`,
/// or a single `GET /api/jobs/{id}` response.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct CiQueueJobRecordDto {
    #[serde(default, deserialize_with = "null_default")]
    pub job: CiQueueJobSpecDto,
    #[serde(default, deserialize_with = "null_default")]
    pub status: CiQueueStageStatusDto,
    #[serde(default)]
    pub metrics: Option<CiQueueMetricsDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub stages: Vec<CiQueueStageDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub elapsed_secs: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub wait_secs: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub position: u32,
    #[serde(default)]
    pub record: Option<CiQueueJobInnerDto>,
}

impl CiQueueJobRecordDto {
    /// Unwrap nested `QueueItemView.record` if present (`active_jobs` and `queued_jobs`).
    #[must_use]
    pub fn into_unwrapped(mut self) -> Self {
        if let Some(inner) = self.record.take() {
            if self.job.id.is_empty() {
                self.job = inner.job;
            }
            if self.status.state.is_empty() {
                self.status = inner.status;
            }
            if self.metrics.is_none() {
                self.metrics = inner.metrics;
            }
            if self.stages.is_empty() {
                self.stages = inner.stages;
            }
        }
        self
    }
}

/// `stats` aggregate block inside [`CiQueueDto`] (`GET /api/queue`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CiQueueStatsDto {
    #[serde(default, deserialize_with = "null_default")]
    pub total_jobs: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub running_jobs: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub queued_jobs: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub completed_jobs: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub failed_jobs: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub skipped_jobs: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub superseded_jobs: u32,
}

/// `GET /api/queue` response (`ActionRunner-controller`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct CiQueueDto {
    #[serde(default, deserialize_with = "null_default")]
    pub queue_depth: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub concurrency: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub stats: CiQueueStatsDto,
    #[serde(default, deserialize_with = "null_default")]
    pub active_jobs: Vec<CiQueueJobRecordDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub queued_jobs: Vec<CiQueueJobRecordDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub recent_jobs: Vec<CiQueueJobRecordDto>,
}

/// `GET /api/sandboxes` response (`mu-ci-controller`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CiSandboxesResponseDto {
    #[serde(default, deserialize_with = "null_default")]
    pub sandboxes: Vec<crate::view::SandboxProfileSummary>,
    #[serde(default, deserialize_with = "null_default")]
    pub total_profiles: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub online_nodes: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub controller_max_pids: u32,
}

/// Policy granting unredacted diagnostic reads across all subsystems (`SubsystemId::System`).
pub const POLICY_SYSTEM_UNREDACTED_READ: &str = "system:unredacted.read";
/// Policy granting unredacted diagnostic reads for CI (`SubsystemId::Ci`).
pub const POLICY_CI_UNREDACTED_READ: &str = "ci:unredacted.read";
/// Policy granting unredacted diagnostic reads for CD (`SubsystemId::Cd`).
pub const POLICY_CD_UNREDACTED_READ: &str = "cd:unredacted.read";
/// Policy granting unredacted diagnostic reads for A|B Deploy (`SubsystemId::AbDeploy`).
pub const POLICY_AB_UNREDACTED_READ: &str = "ab:unredacted.read";
/// Policy granting unredacted diagnostic reads for Repository/Registry (`SubsystemId::Repository`).
pub const POLICY_REG_UNREDACTED_READ: &str = "reg:unredacted.read";
/// Policy granting unredacted diagnostic reads for Observability (`SubsystemId::Observability`).
pub const POLICY_OBS_UNREDACTED_READ: &str = "obs:unredacted.read";
/// Policy granting unredacted diagnostic reads for Model Runner (`SubsystemId::ModelRunner`).
pub const POLICY_MR_UNREDACTED_READ: &str = "mr:unredacted.read";

/// `GET /api/auth/session` and `POST /api/auth/redeem` response (`mu-auth` / `ActionRunner-controller`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuthSessionDto {
    #[serde(default, deserialize_with = "null_default")]
    pub authenticated: bool,
    #[serde(default)]
    pub github_login: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub invite_bound: bool,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub reason_code: Option<AuthReasonCode>,
    #[serde(default, deserialize_with = "null_default")]
    pub passkey_count: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub passkey_enrollment_required: bool,
    #[serde(default, deserialize_with = "null_default")]
    pub anonymous_lockdown: bool,
    #[serde(default)]
    pub baseline_role: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub bound_roles: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub bound_role_specs: Vec<RoleSpecDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub catalog_role_specs: Vec<RoleSpecDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub active_roles: Vec<RoleSpecDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub leases: Vec<RoleLeaseView>,
    #[serde(default, deserialize_with = "null_default")]
    pub active_folios: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub active_policies: Vec<String>,
    #[serde(default)]
    pub preferences: Option<UserPreferencesDto>,
    #[serde(default)]
    pub display_name: Option<String>,
}

impl AuthSessionDto {
    /// Return `true` when `policy` is present in an active, non-locked-down session.
    #[must_use]
    pub fn has_effective_policy(&self, policy: &str) -> bool {
        self.authenticated
            && !self.anonymous_lockdown
            && !self.passkey_enrollment_required
            && self.passkey_count > 0
            && self.active_policies.iter().any(|p| p == policy)
    }

    /// Return `true` when the session holds either `system:unredacted.read` or the
    /// specified subsystem `*:unredacted.read` policy.
    #[must_use]
    pub fn has_unredacted_read(&self, subsystem_policy: &str) -> bool {
        self.has_effective_policy(POLICY_SYSTEM_UNREDACTED_READ)
            || (subsystem_policy.ends_with(":unredacted.read")
                && self.has_effective_policy(subsystem_policy))
    }

    /// Return `true` when the session holds unredacted diagnostic read for `subsystem`.
    #[must_use]
    pub fn has_unredacted_read_for(&self, subsystem: SubsystemId) -> bool {
        match subsystem.unredacted_read_policy() {
            Some(policy) => self.has_unredacted_read(policy),
            None => self.has_effective_policy(POLICY_SYSTEM_UNREDACTED_READ),
        }
    }

    /// Return `true` when `system:unredacted.read` is active on this session.
    #[must_use]
    pub fn has_system_unredacted_read(&self) -> bool {
        self.has_effective_policy(POLICY_SYSTEM_UNREDACTED_READ)
    }

    /// Return `true` when `system:unredacted.read` or `ci:unredacted.read` is active.
    #[must_use]
    pub fn has_ci_unredacted_read(&self) -> bool {
        self.has_unredacted_read(POLICY_CI_UNREDACTED_READ)
    }

    /// Return `true` when `system:unredacted.read` or `cd:unredacted.read` is active.
    #[must_use]
    pub fn has_cd_unredacted_read(&self) -> bool {
        self.has_unredacted_read(POLICY_CD_UNREDACTED_READ)
    }

    /// Return `true` when `system:unredacted.read` or `ab:unredacted.read` is active.
    #[must_use]
    pub fn has_ab_unredacted_read(&self) -> bool {
        self.has_unredacted_read(POLICY_AB_UNREDACTED_READ)
    }

    /// Return `true` when `system:unredacted.read` or `reg:unredacted.read` is active.
    #[must_use]
    pub fn has_reg_unredacted_read(&self) -> bool {
        self.has_unredacted_read(POLICY_REG_UNREDACTED_READ)
    }

    /// Return `true` when `system:unredacted.read` or `obs:unredacted.read` is active.
    #[must_use]
    pub fn has_obs_unredacted_read(&self) -> bool {
        self.has_unredacted_read(POLICY_OBS_UNREDACTED_READ)
    }

    /// Return `true` when `system:unredacted.read` or `mr:unredacted.read` is active.
    #[must_use]
    pub fn has_mr_unredacted_read(&self) -> bool {
        self.has_unredacted_read(POLICY_MR_UNREDACTED_READ)
    }
}

// ---------------------------------------------------------------- mu-auth & Platform DTOs

/// Canonical 8 platform subsystems mirrored 1:1 with `mu-auth::SubsystemId`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SubsystemId {
    #[default]
    System,
    Ci,
    Cd,
    #[serde(alias = "ab-deploy", alias = "ab_deploy")]
    AbDeploy,
    Repository,
    Observability,
    #[serde(alias = "model-runner", alias = "model_runner")]
    ModelRunner,
    Platform,
}

impl SubsystemId {
    /// All 8 subsystems including [`Self::System`].
    pub const ALL: [Self; 8] = [
        Self::System,
        Self::Ci,
        Self::Cd,
        Self::AbDeploy,
        Self::Repository,
        Self::Observability,
        Self::ModelRunner,
        Self::Platform,
    ];

    /// The 7 operational platform subsystems tracked for health & maintenance status.
    pub const OPERATIONAL: [Self; 7] = [
        Self::Ci,
        Self::Cd,
        Self::AbDeploy,
        Self::Repository,
        Self::Observability,
        Self::ModelRunner,
        Self::Platform,
    ];

    /// Canonical `snake_case` subsystem identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Ci => "ci",
            Self::Cd => "cd",
            Self::AbDeploy => "ab_deploy",
            Self::Repository => "repository",
            Self::Observability => "observability",
            Self::ModelRunner => "model_runner",
            Self::Platform => "platform",
        }
    }

    /// Canonical policy namespace prefix (`<prefix>:<resource>.<action>`).
    #[must_use]
    pub const fn policy_prefix(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Ci => "ci",
            Self::Cd => "cd",
            Self::AbDeploy => "ab",
            Self::Repository => "reg",
            Self::Observability => "obs",
            Self::ModelRunner => "mr",
            Self::Platform => "platform",
        }
    }

    /// Canonical `*:unredacted.read` policy ID for this subsystem, if defined.
    #[must_use]
    pub const fn unredacted_read_policy(self) -> Option<&'static str> {
        match self {
            Self::System => Some(POLICY_SYSTEM_UNREDACTED_READ),
            Self::Ci => Some(POLICY_CI_UNREDACTED_READ),
            Self::Cd => Some(POLICY_CD_UNREDACTED_READ),
            Self::AbDeploy => Some(POLICY_AB_UNREDACTED_READ),
            Self::Repository => Some(POLICY_REG_UNREDACTED_READ),
            Self::Observability => Some(POLICY_OBS_UNREDACTED_READ),
            Self::ModelRunner => Some(POLICY_MR_UNREDACTED_READ),
            Self::Platform => None,
        }
    }

    /// Resolve the [`Area`] mapped 1:1 to this subsystem.
    #[must_use]
    pub const fn area(self) -> Area {
        match self {
            Self::System => Area::Dashboard,
            Self::Ci => Area::Ci,
            Self::Cd => Area::Cd,
            Self::AbDeploy => Area::AbDeploy,
            Self::Repository => Area::Repository,
            Self::Observability => Area::Observability,
            Self::ModelRunner => Area::ModelRunner,
            Self::Platform => Area::Platform,
        }
    }

    /// Resolve a subsystem from its canonical policy prefix.
    #[must_use]
    pub fn from_policy_prefix(prefix: &str) -> Option<Self> {
        match prefix {
            "system" => Some(Self::System),
            "ci" => Some(Self::Ci),
            "cd" => Some(Self::Cd),
            "ab" => Some(Self::AbDeploy),
            "reg" => Some(Self::Repository),
            "obs" => Some(Self::Observability),
            "mr" => Some(Self::ModelRunner),
            "platform" => Some(Self::Platform),
            _ => None,
        }
    }
}

impl fmt::Display for SubsystemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SubsystemId {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "system" => Ok(Self::System),
            "ci" => Ok(Self::Ci),
            "cd" => Ok(Self::Cd),
            "ab_deploy" | "ab-deploy" | "ab" => Ok(Self::AbDeploy),
            "repository" | "reg" => Ok(Self::Repository),
            "observability" | "obs" => Ok(Self::Observability),
            "model_runner" | "model-runner" | "mr" => Ok(Self::ModelRunner),
            "platform" | "iam" => Ok(Self::Platform),
            _ => Err(()),
        }
    }
}

/// Generic 5-state operational health classification mirrored 1:1 with `mu-auth::SubsystemStatus`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum SubsystemStatus {
    #[default]
    Live,
    #[serde(alias = "in_maintenance")]
    InMaintenance,
    #[serde(alias = "partial_maintenance")]
    PartialMaintenance,
    Offline,
    Degraded,
}

impl SubsystemStatus {
    /// Canonical `kebab-case` wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::InMaintenance => "in-maintenance",
            Self::PartialMaintenance => "partial-maintenance",
            Self::Offline => "offline",
            Self::Degraded => "degraded",
        }
    }

    /// Operator-facing status label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Live => "Live",
            Self::InMaintenance => "In Maintenance",
            Self::PartialMaintenance => "Partial Maintenance",
            Self::Offline => "Offline",
            Self::Degraded => "Degraded",
        }
    }

    /// Return `true` when scheduled or partial maintenance is active.
    #[must_use]
    pub const fn is_maintenance(self) -> bool {
        matches!(self, Self::InMaintenance | Self::PartialMaintenance)
    }

    /// Return `true` when outage SLO problem cards should be suppressed.
    #[must_use]
    pub const fn suppresses_slo_alerts(self) -> bool {
        matches!(
            self,
            Self::InMaintenance | Self::PartialMaintenance | Self::Offline
        )
    }
}

impl fmt::Display for SubsystemStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SubsystemStatus {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "live" => Ok(Self::Live),
            "in-maintenance" | "in_maintenance" => Ok(Self::InMaintenance),
            "partial-maintenance" | "partial_maintenance" => Ok(Self::PartialMaintenance),
            "offline" => Ok(Self::Offline),
            "degraded" => Ok(Self::Degraded),
            _ => Err(()),
        }
    }
}

/// Operator maintenance control mode mirrored 1:1 with `mu-auth::MaintenanceMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MaintenanceMode {
    #[default]
    Auto,
    Manual(SubsystemStatus),
}

/// Manual maintenance override mirrored 1:1 with `mu-auth::MaintenanceOverride`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MaintenanceOverrideDto {
    pub subsystem: SubsystemId,
    #[serde(default, deserialize_with = "null_default")]
    pub status: SubsystemStatus,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub updated_by: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub updated_at_ms: u64,
    #[serde(default)]
    pub auto_clear_at_ms: Option<u64>,
}

/// Type alias matching `mu-auth::MaintenanceOverride`.
pub type MaintenanceOverride = MaintenanceOverrideDto;

/// Step-up verification requirement mirrored 1:1 with `mu-auth::StepUpRequirement`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum StepUpRequirement {
    #[default]
    None,
    Passkey,
}

/// Discriminant kind of [`RoleActivationDto`] matching `mu-auth::RoleActivation`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RoleActivationKind {
    #[default]
    PinnedBaseline,
    Elective,
    Timed,
}

/// Role activation lifecycle matching `mu-auth::RoleActivation`'s JSON tag format (`{"kind": ...}`)
/// while remaining natively compatible with non-self-describing `postcard` frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RoleActivationDto {
    pub kind: RoleActivationKind,
    #[serde(default)]
    pub hard_ttl_secs: Option<u64>,
    #[serde(default)]
    pub idle_ttl_secs: Option<u64>,
    #[serde(default, deserialize_with = "null_default")]
    pub renew_window_secs: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub renew_extend_secs: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub max_renewals: u32,
}

impl RoleActivationDto {
    /// Canonical `PinnedBaseline` activation descriptor.
    #[must_use]
    pub const fn pinned_baseline() -> Self {
        Self {
            kind: RoleActivationKind::PinnedBaseline,
            hard_ttl_secs: None,
            idle_ttl_secs: None,
            renew_window_secs: 0,
            renew_extend_secs: 0,
            max_renewals: 0,
        }
    }

    /// Dormant `Elective` role activation descriptor.
    #[must_use]
    pub const fn elective() -> Self {
        Self {
            kind: RoleActivationKind::Elective,
            hard_ttl_secs: None,
            idle_ttl_secs: None,
            renew_window_secs: 0,
            renew_extend_secs: 0,
            max_renewals: 0,
        }
    }

    /// Fixed server-bounded non-renewable `Timed` activation descriptor.
    #[must_use]
    pub const fn timed(hard_ttl_secs: u64, idle_ttl_secs: u64) -> Self {
        Self {
            kind: RoleActivationKind::Timed,
            hard_ttl_secs: Some(hard_ttl_secs),
            idle_ttl_secs: Some(idle_ttl_secs),
            renew_window_secs: 0,
            renew_extend_secs: 0,
            max_renewals: 0,
        }
    }

    /// Server-bounded renewable `Timed` activation descriptor.
    #[must_use]
    pub const fn timed_renewable(
        hard_ttl_secs: u64,
        idle_ttl_secs: u64,
        renew_window_secs: u64,
        renew_extend_secs: u64,
        max_renewals: u32,
    ) -> Self {
        Self {
            kind: RoleActivationKind::Timed,
            hard_ttl_secs: Some(hard_ttl_secs),
            idle_ttl_secs: Some(idle_ttl_secs),
            renew_window_secs,
            renew_extend_secs,
            max_renewals,
        }
    }

    /// Canonical `super-operator` activation descriptor (15m hard, 2m idle, 1x +15m last-2m renewal).
    #[must_use]
    pub const fn super_operator() -> Self {
        Self::timed_renewable(900, 120, 120, 900, 1)
    }
}

/// Type alias matching `mu-auth::RoleActivation`.
pub type RoleActivation = RoleActivationDto;

/// Role specification DTO mirrored 1:1 with `mu-auth::RoleSpec`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RoleSpecDto {
    pub id: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub description: String,
    #[serde(default, deserialize_with = "null_default")]
    pub activation: RoleActivationDto,
    #[serde(default, deserialize_with = "null_default")]
    pub step_up: StepUpRequirement,
}

impl RoleSpecDto {
    /// Return human-facing display name when present, otherwise fallback to immutable role ID.
    #[must_use]
    pub fn effective_display_name(&self) -> &str {
        self.display_name.as_deref().unwrap_or(self.id.as_str())
    }
}

/// Re-exported DTO alias for `mu-auth::RoleSpec`.
pub type RoleSpec = RoleSpecDto;

/// Provenance ownership of a [`PolicyFolioDto`], mirrored 1:1 with `mu-auth::FolioOrigin`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum FolioOrigin {
    Subsystem,
    #[default]
    Operator,
}

/// Atomic policy descriptor mirrored 1:1 with `mu-auth::Policy`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PolicyDto {
    pub id: String,
    pub subsystem: SubsystemId,
    #[serde(default, deserialize_with = "null_default")]
    pub description: String,
}

/// Composable positive-grant PolicyFolio DTO mirrored 1:1 with `mu-auth::PolicyFolio`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PolicyFolioDto {
    pub id: String,
    pub display_name: String,
    #[serde(default, deserialize_with = "null_default")]
    pub description: String,
    #[serde(default, deserialize_with = "null_default")]
    pub origin: FolioOrigin,
    #[serde(default)]
    pub owner_subsystem: Option<SubsystemId>,
    #[serde(default, deserialize_with = "null_default")]
    pub includes: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub policies: Vec<String>,
}

/// Re-exported DTO alias for `mu-auth::PolicyFolio`.
pub type PolicyFolio = PolicyFolioDto;

/// Subsystem security manifest DTO mirrored 1:1 with `mu-auth::SubsystemSecurityManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SubsystemSecurityManifestDto {
    pub subsystem: SubsystemId,
    #[serde(default, deserialize_with = "null_default")]
    pub policies: Vec<PolicyDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub folios: Vec<PolicyFolioDto>,
}

/// Role-to-folio indirection table mirrored 1:1 with `mu-auth::RoleFolioIndex`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RoleFolioIndexDto {
    #[serde(default, deserialize_with = "null_default")]
    pub anonymous: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub role_folios: BTreeMap<String, Vec<String>>,
}

/// Re-exported DTO alias for `mu-auth::RoleFolioIndex`.
pub type RoleFolioIndex = RoleFolioIndexDto;

/// Per-credential WebAuthn Passkey metadata returned to the `@user` Profile modal.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PasskeySummaryDto {
    pub credential_id: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub sign_count: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub created_at_ms: u64,
    #[serde(default)]
    pub last_used_at_ms: Option<u64>,
}

/// Persisted UI skin & accessibility font preferences attached to a user profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UserPreferencesDto {
    #[serde(default, deserialize_with = "null_default")]
    pub skin: ConsoleSkin,
    #[serde(default, deserialize_with = "null_default")]
    pub font: CrtFont,
}

/// `GET/PUT /api/auth/profile` response (`@user` profile, preferences & enrolled Passkeys).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UserProfileDto {
    pub github_login: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub preferences: UserPreferencesDto,
    #[serde(default, deserialize_with = "null_default")]
    pub bound_roles: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub passkeys: Vec<PasskeySummaryDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub passkey_count: u32,
}

/// Bound platform user summary listed in `Platform > Users & Invites`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PlatformUserDto {
    pub github_login: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub bound_roles: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub passkey_count: u32,
    #[serde(default)]
    pub last_seen_ms: Option<u64>,
    #[serde(default, deserialize_with = "null_default")]
    pub is_platform_admin: bool,
}

/// Onboarding invite record listed in `Platform > Users & Invites`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InviteRecordDto {
    pub invite_id: String,
    pub granted_role: String,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub created_by: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub created_at_ms: u64,
    #[serde(default)]
    pub redeemed_by: Option<String>,
    #[serde(default)]
    pub redeemed_at_ms: Option<u64>,
    #[serde(default, deserialize_with = "null_default")]
    pub revoked: bool,
}

/// Single-display response from `POST /api/auth/invites`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CreatedInviteResponseDto {
    pub invite_id: String,
    pub token: String,
    pub url: String,
    pub granted_role: String,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub note: Option<String>,
}

/// Sanitized platform authorization / audit activity entry.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuditActivityEntryDto {
    pub timestamp_ms: u64,
    pub actor: String,
    pub action: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub outcome: String,
}

/// Combined platform configuration & RBAC snapshot (`Area::Platform`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PlatformSnapshotDto {
    #[serde(default, deserialize_with = "null_default")]
    pub subsystems: Vec<SubsystemStatusEntryDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub users: Vec<PlatformUserDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub invites: Vec<InviteRecordDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub roles: Vec<RoleSpecDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub folios: Vec<PolicyFolioDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub policies: Vec<PolicyDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub role_folio_index: RoleFolioIndexDto,
    #[serde(default, deserialize_with = "null_default")]
    pub recent_activity: Vec<AuditActivityEntryDto>,
}

// ---------------------------------------------------------------- 7-Subsystem Health DTOs

/// One subsystem status row returned by `GET /api/obs/v1/status/subsystems`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SubsystemStatusEntryDto {
    pub subsystem: SubsystemId,
    #[serde(default, deserialize_with = "null_default")]
    pub effective_status: SubsystemStatus,
    #[serde(default, deserialize_with = "null_default")]
    pub probe_status: SubsystemStatus,
    #[serde(default, deserialize_with = "null_default")]
    pub mode: MaintenanceMode,
    #[serde(default, deserialize_with = "null_default")]
    pub summary: String,
    #[serde(default)]
    pub updated_by: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub updated_at_ms: u64,
    #[serde(default)]
    pub auto_clear_at_ms: Option<u64>,
    #[serde(default, deserialize_with = "null_default")]
    pub active_incidents: u32,
}

/// Per-subsystem health record stored inside [`SubsystemHealthSummary`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SubsystemHealthEntry {
    #[serde(default, deserialize_with = "null_default")]
    pub status: SubsystemStatus,
    #[serde(default, deserialize_with = "null_default")]
    pub probe_status: SubsystemStatus,
    #[serde(default, deserialize_with = "null_default")]
    pub mode: MaintenanceMode,
    #[serde(default, deserialize_with = "null_default")]
    pub summary: String,
    #[serde(default)]
    pub updated_by: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub updated_at_ms: u64,
    #[serde(default)]
    pub auto_clear_at_ms: Option<u64>,
    #[serde(default, deserialize_with = "null_default")]
    pub active_incidents: u32,
}

impl From<&SubsystemStatusEntryDto> for SubsystemHealthEntry {
    fn from(dto: &SubsystemStatusEntryDto) -> Self {
        Self {
            status: dto.effective_status,
            probe_status: dto.probe_status,
            mode: dto.mode,
            summary: dto.summary.clone(),
            updated_by: dto.updated_by.clone(),
            updated_at_ms: dto.updated_at_ms,
            auto_clear_at_ms: dto.auto_clear_at_ms,
            active_incidents: dto.active_incidents,
        }
    }
}

/// Typed 7-operational-subsystem health snapshot (`ci`, `cd`, `ab_deploy`, `repository`,
/// `observability`, `model_runner`, `platform`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SubsystemHealthSummary {
    pub ci: SubsystemHealthEntry,
    pub cd: SubsystemHealthEntry,
    pub ab_deploy: SubsystemHealthEntry,
    pub repository: SubsystemHealthEntry,
    pub observability: SubsystemHealthEntry,
    pub model_runner: SubsystemHealthEntry,
    pub platform: SubsystemHealthEntry,
    #[serde(default, deserialize_with = "null_default")]
    pub updated_at_ms: u64,
}

impl SubsystemHealthSummary {
    /// Construct from a slice of [`SubsystemStatusEntryDto`] items.
    #[must_use]
    pub fn from_entries(entries: &[SubsystemStatusEntryDto]) -> Self {
        let mut summary = Self::default();
        for entry in entries {
            summary.apply_entry(entry);
        }
        summary
    }

    /// Update the matching operational subsystem entry in place.
    pub fn apply_entry(&mut self, entry: &SubsystemStatusEntryDto) {
        if let Some(slot) = self.get_mut(entry.subsystem) {
            *slot = SubsystemHealthEntry::from(entry);
            self.updated_at_ms = self.updated_at_ms.max(entry.updated_at_ms);
        }
    }

    /// Borrow health entry for an operational subsystem (`None` for [`SubsystemId::System`]).
    #[must_use]
    pub const fn get(&self, id: SubsystemId) -> Option<&SubsystemHealthEntry> {
        match id {
            SubsystemId::System => None,
            SubsystemId::Ci => Some(&self.ci),
            SubsystemId::Cd => Some(&self.cd),
            SubsystemId::AbDeploy => Some(&self.ab_deploy),
            SubsystemId::Repository => Some(&self.repository),
            SubsystemId::Observability => Some(&self.observability),
            SubsystemId::ModelRunner => Some(&self.model_runner),
            SubsystemId::Platform => Some(&self.platform),
        }
    }

    /// Mutably borrow health entry for an operational subsystem (`None` for [`SubsystemId::System`]).
    pub fn get_mut(&mut self, id: SubsystemId) -> Option<&mut SubsystemHealthEntry> {
        match id {
            SubsystemId::System => None,
            SubsystemId::Ci => Some(&mut self.ci),
            SubsystemId::Cd => Some(&mut self.cd),
            SubsystemId::AbDeploy => Some(&mut self.ab_deploy),
            SubsystemId::Repository => Some(&mut self.repository),
            SubsystemId::Observability => Some(&mut self.observability),
            SubsystemId::ModelRunner => Some(&mut self.model_runner),
            SubsystemId::Platform => Some(&mut self.platform),
        }
    }

    /// Return all 7 operational subsystem entries in canonical order.
    #[must_use]
    pub const fn entries(&self) -> [(SubsystemId, &SubsystemHealthEntry); 7] {
        [
            (SubsystemId::Ci, &self.ci),
            (SubsystemId::Cd, &self.cd),
            (SubsystemId::AbDeploy, &self.ab_deploy),
            (SubsystemId::Repository, &self.repository),
            (SubsystemId::Observability, &self.observability),
            (SubsystemId::ModelRunner, &self.model_runner),
            (SubsystemId::Platform, &self.platform),
        ]
    }

    /// Rolled-up platform banner status derived from the 7 operational subsystems.
    #[must_use]
    pub fn overall_status(&self) -> SubsystemStatus {
        let mut any_offline = false;
        let mut any_degraded = false;
        let mut any_partial_maint = false;
        let mut maint_count = 0usize;
        for (_, entry) in self.entries() {
            match entry.status {
                SubsystemStatus::Offline => any_offline = true,
                SubsystemStatus::Degraded => any_degraded = true,
                SubsystemStatus::InMaintenance => maint_count += 1,
                SubsystemStatus::PartialMaintenance => any_partial_maint = true,
                SubsystemStatus::Live => {}
            }
        }
        if any_offline {
            SubsystemStatus::Offline
        } else if any_degraded {
            SubsystemStatus::Degraded
        } else if maint_count == 7 {
            SubsystemStatus::InMaintenance
        } else if maint_count > 0 || any_partial_maint {
            SubsystemStatus::PartialMaintenance
        } else {
            SubsystemStatus::Live
        }
    }
}

/// SSE `event: subsystem_status_changed` on `/api/obs/v1/events`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SubsystemStatusChangedDto {
    pub entry: SubsystemStatusEntryDto,
}

// ---------------------------------------------------------------- Ecosystem-Agnostic CD & A|B Rollback DTOs

/// Ecosystem identifier carried by [`CdRunDto`] (`"cargo"`, `"dotnet"`, `"maven"`, or custom).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum CdEcosystem {
    #[default]
    Cargo,
    DotNet,
    Maven,
    Custom(String),
}

impl CdEcosystem {
    /// Normalize an ecosystem label cleanly (`".net"`/`"nuget"` -> [`Self::DotNet`]).
    #[must_use]
    pub fn from_label(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "cargo" | "rust" => Self::Cargo,
            "dotnet" | ".net" | "nuget" => Self::DotNet,
            "maven" | "java" => Self::Maven,
            other => Self::Custom(other.to_string()),
        }
    }

    /// Canonical lowercase wire slug (`"cargo"`, `"dotnet"`, `"maven"`, or custom slug).
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Cargo => "cargo",
            Self::DotNet => "dotnet",
            Self::Maven => "maven",
            Self::Custom(s) => s.as_str(),
        }
    }

    /// Human-facing badge label (`"Cargo"`, `".NET"`, `"Maven"`, or custom slug).
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Self::Cargo => "Cargo",
            Self::DotNet => ".NET",
            Self::Maven => "Maven",
            Self::Custom(s) => s.as_str(),
        }
    }
}

impl Serialize for CdEcosystem {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CdEcosystem {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::from_label(&raw))
    }
}

/// Lifecycle state of an ecosystem-agnostic delivery run or step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CdRunState {
    #[default]
    Pending,
    Running,
    Succeeded,
    Failed,
    Blocked,
    RolledBack,
}

/// One ordered delivery stage inside [`CdRunDto`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CdStepDto {
    pub step_id: String,
    #[serde(default, deserialize_with = "null_default")]
    pub label: String,
    #[serde(default, deserialize_with = "null_default")]
    pub state: CdRunState,
    #[serde(default, deserialize_with = "null_default")]
    pub duration_ms: u64,
    #[serde(default)]
    pub skip_reason: Option<SkipReason>,
    #[serde(default)]
    pub error_summary: Option<String>,
    #[serde(default)]
    pub failed_package: Option<String>,
    #[serde(default)]
    pub exit_code: Option<i32>,
}

/// Pinpointed failure diagnosis attached to a failed [`CdRunDto`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CdRunFailurePinpointDto {
    pub step_id: String,
    #[serde(default)]
    pub package_name: Option<String>,
    #[serde(default)]
    pub package_version: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub reason: String,
    #[serde(default)]
    pub log_excerpt: Option<String>,
}

/// Ecosystem-agnostic `GET /api/cd/runs` release/publish record (`Area::Cd`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CdRunDto {
    pub run_id: String,
    #[serde(default, deserialize_with = "null_default")]
    pub ecosystem: CdEcosystem,
    #[serde(default, deserialize_with = "null_default")]
    pub repo: RepoId,
    #[serde(default, deserialize_with = "null_default")]
    pub ref_name: String,
    #[serde(default, deserialize_with = "null_default")]
    pub commit_sha: String,
    #[serde(default, deserialize_with = "null_default")]
    pub state: CdRunState,
    #[serde(default, deserialize_with = "null_default")]
    pub started_epoch_ms: u64,
    #[serde(default)]
    pub finished_epoch_ms: Option<u64>,
    #[serde(default, deserialize_with = "null_default")]
    pub steps: Vec<CdStepDto>,
    #[serde(default)]
    pub failure: Option<CdRunFailurePinpointDto>,
    #[serde(default)]
    pub registry_package: Option<String>,
    #[serde(default)]
    pub registry_version: Option<String>,
    #[serde(default)]
    pub ab_deployment_id: Option<String>,
    #[serde(default)]
    pub artifact_digest: Option<String>,
}

/// `POST /api/cd/deployments/{id}/rollback` JSON body.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AbRollbackRequestDto {
    #[serde(default)]
    pub note: Option<String>,
}

/// `POST /api/cd/deployments/{id}/rollback` response.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AbRollbackResponseDto {
    pub deployment_id: String,
    #[serde(default, deserialize_with = "null_default")]
    pub restored_slot: Slot,
    #[serde(default)]
    pub tainted_digest: Option<String>,
}

// ---------------------------------------------------------------- Model-Runner DTOs

/// One resident model inside `GET /api/mr/v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResidentModelStatusDto {
    pub model_id: String,
    #[serde(default, deserialize_with = "null_default")]
    pub cluster: String,
    #[serde(default, deserialize_with = "null_default")]
    pub is_alive: bool,
    #[serde(default, deserialize_with = "null_default")]
    pub n_ctx: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub mlock_bytes: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub memlock_ceiling_bytes: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub queue_depth: u32,
}

/// `GET /api/mr/v1/status` response (`folio:mr:read`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ModelRunnerStatusDto {
    #[serde(default, deserialize_with = "null_default")]
    pub total_queue_depth: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub is_executing: bool,
    #[serde(default, deserialize_with = "null_default")]
    pub estimated_wait_ms: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub mlock_used_bytes: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub memlock_ceiling_bytes: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub models: Vec<ResidentModelStatusDto>,
}

/// Sanitized WireGuard peer handshake summary inside [`ModelRunnerConnectionDto`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WireGuardPeerSummaryDto {
    pub public_key_prefix: String,
    #[serde(default, deserialize_with = "null_default")]
    pub allowed_ips: String,
    #[serde(default)]
    pub latest_handshake_epoch_ms: Option<u64>,
    #[serde(default, deserialize_with = "null_default")]
    pub rx_bytes: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub tx_bytes: u64,
}

/// `GET /api/mr/v1/connection` response (`folio:mr:connect`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ModelRunnerConnectionDto {
    #[serde(default, deserialize_with = "null_default")]
    pub openai_base_url: String,
    #[serde(default, deserialize_with = "null_default")]
    pub openai_routes: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub auth_header_guide: String,
    #[serde(default, deserialize_with = "null_default")]
    pub wireguard_endpoint: String,
    #[serde(default, deserialize_with = "null_default")]
    pub tunnel_cidr: String,
    #[serde(default, deserialize_with = "null_default")]
    pub interface_state: String,
    #[serde(default, deserialize_with = "null_default")]
    pub peers: Vec<WireGuardPeerSummaryDto>,
}

/// Dynamic reverse-proxy route definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngressRouteDto {
    pub route_id: String,
    pub path_prefix: String,
    pub upstream_url: String,
    #[serde(default, deserialize_with = "null_default")]
    pub service_name: String,
    #[serde(default, deserialize_with = "null_default")]
    pub strip_prefix: bool,
    #[serde(default, deserialize_with = "null_default")]
    pub auth_required: bool,
    #[serde(default, deserialize_with = "null_default")]
    pub request_count: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub request_rate_rps: f64,
    #[serde(default, deserialize_with = "null_default")]
    pub error_rate_pct: f64,
    #[serde(default, deserialize_with = "null_default")]
    pub p95_latency_ms: f64,
}

impl Eq for IngressRouteDto {}

/// Upstream target host and health telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngressUpstreamDto {
    pub upstream_id: String,
    pub target_url: String,
    #[serde(default, deserialize_with = "null_default")]
    pub service_name: String,
    #[serde(default, deserialize_with = "null_default")]
    pub health_state: String, // "HEALTHY", "DEGRADED", "UNHEALTHY"
    #[serde(default, deserialize_with = "null_default")]
    pub latency_ms: f64,
    #[serde(default, deserialize_with = "null_default")]
    pub success_rate_pct: f64,
    #[serde(default, deserialize_with = "null_default")]
    pub active_connections: u32,
    #[serde(default, deserialize_with = "null_default")]
    pub last_check_ms: i64,
}

impl Eq for IngressUpstreamDto {}

/// TLS termination and certificate health status.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TlsHealthDto {
    pub domain: String,
    pub certificate_issuer: String,
    #[serde(default, deserialize_with = "null_default")]
    pub valid_until_epoch_ms: i64,
    #[serde(default, deserialize_with = "null_default")]
    pub days_remaining: i32,
    #[serde(default, deserialize_with = "null_default")]
    pub alpn_protocols: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub ocsp_stapling: bool,
    #[serde(default, deserialize_with = "null_default")]
    pub mutual_tls: bool,
}

/// Aggregate Ingress overview bundle.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct IngressOverviewDto {
    #[serde(default, deserialize_with = "null_default")]
    pub routes: Vec<IngressRouteDto>,
    #[serde(default, deserialize_with = "null_default")]
    pub upstreams: Vec<IngressUpstreamDto>,
    #[serde(default)]
    pub tls_health: Option<TlsHealthDto>,
}

impl Eq for IngressOverviewDto {}

/// REST paths (relative to the configured API base).
pub mod paths {
    use alloc::format;
    use alloc::string::String;

    use super::SubsystemId;

    /// CI event stream (existing endpoint, new event kinds).
    pub const CI_EVENTS: &str = "/api/events";
    /// CD event stream.
    pub const CD_EVENTS: &str = "/api/cd/events";
    /// Ecosystem-agnostic CD release/publish runs (`MuConDe-controller`).
    pub const CD_RUNS: &str = "/api/cd/runs";
    /// Repository list.
    pub const REPOS: &str = "/api/repos";
    /// Cluster fabric worker nodes (`ActionRunner-controller`).
    pub const CLUSTER_NODES: &str = "/api/cluster/nodes";
    /// Declarative `MuIsolation` sandbox profiles (`mu-ci-controller`).
    pub const CI_SANDBOXES: &str = "/api/sandboxes";
    /// Cluster-wide CI job queue & recent execution records (`ActionRunner-controller`).
    pub const CI_QUEUE: &str = "/api/queue";
    /// Active CD deployment leases.
    pub const LEASES: &str = "/api/cd/leases";
    /// Operator authentication session probe.
    pub const AUTH_SESSION: &str = "/api/auth/session";
    /// One-time invite token redemption endpoint.
    pub const AUTH_REDEEM: &str = "/api/auth/redeem";
    /// Signed-in user profile and synced skin/font preferences.
    pub const AUTH_PROFILE: &str = "/api/auth/profile";
    /// User Passkey credential list.
    pub const AUTH_PASSKEYS: &str = "/api/auth/passkeys";
    /// Begin WebAuthn Passkey enrollment ceremony.
    pub const AUTH_PASSKEYS_REGISTER_START: &str = "/api/auth/passkeys/register/start";
    /// Complete WebAuthn Passkey enrollment ceremony.
    pub const AUTH_PASSKEYS_REGISTER_FINISH: &str = "/api/auth/passkeys/register/finish";
    /// Begin Passkey step-up challenge for `Timed` role elevation.
    pub const AUTH_ELEVATE_START: &str = "/api/auth/elevate/start";
    /// Complete Passkey step-up verification for `Timed` role elevation.
    pub const AUTH_ELEVATE_FINISH: &str = "/api/auth/elevate/finish";
    /// Lock all active `Timed` elevated roles on the current session.
    pub const AUTH_ROLE_LOCK: &str = "/api/auth/roles/lock";
    /// Explicit user activity touch resetting active `Timed` `idle_timer`s.
    pub const AUTH_ACTIVITY: &str = "/api/auth/activity";
    /// Platform `RoleCatalog` management endpoint.
    pub const AUTH_ROLES: &str = "/api/auth/roles";
    /// Platform `PolicyFolio` catalog endpoint.
    pub const AUTH_FOLIOS: &str = "/api/auth/folios";
    /// Platform `RoleFolioIndex` endpoint.
    pub const AUTH_ROLE_FOLIO_INDEX: &str = "/api/auth/role-folio-index";
    /// Bound platform user directory endpoint.
    pub const AUTH_USERS: &str = "/api/auth/users";
    /// Platform onboarding invites endpoint.
    pub const AUTH_INVITES: &str = "/api/auth/invites";

    /// Registry package catalog (`MuRegist`).
    pub const REG_PACKAGES: &str = "/api/reg/v1/packages";
    /// Registry canary bundles & taint provenance (`MuRegist`).
    pub const REG_CANARIES: &str = "/api/reg/v1/canaries";
    /// Registry CAS storage health (`MuRegist`).
    pub const REG_CAS_STATUS: &str = "/api/reg/v1/cas/status";

    /// Model-Runner resident model & queue telemetry (`jero-manager`).
    pub const MR_STATUS: &str = "/api/mr/v1/status";
    /// Model-Runner OpenAI API & rootless WireGuard connection details (`jero-manager`).
    pub const MR_CONNECTION: &str = "/api/mr/v1/connection";

    /// Observe Smartscape 3-tier topology (`MuObserve`).
    pub const OBS_SMARTSCAPE: &str = "/api/obs/v1/smartscape";
    /// Observe causal SLO problems (`MuObserve`).
    pub const OBS_PROBLEMS: &str = "/api/obs/v1/problems";
    /// Observe recent PurePath traces (`MuObserve`).
    pub const OBS_TRACES: &str = "/api/obs/v1/traces";
    /// Observe sanitized OTel log stream (`MuObserve`).
    pub const OBS_LOGS: &str = "/api/obs/v1/logs";
    /// Observe golden-signal & hardware metric series (`MuObserve`).
    pub const OBS_METRICS: &str = "/api/obs/v1/metrics/timeseries";
    /// Observe DuckDB + Parquet storage health (`MuObserve`).
    pub const OBS_STORE_STATUS: &str = "/api/obs/v1/store/status";
    /// Observe persistent SSE stream (`MuObserve`).
    pub const OBS_EVENTS: &str = "/api/obs/v1/events";
    /// Unified 7-subsystem operational health & maintenance feed (`MuObserve`).
    pub const OBS_SUBSYSTEM_STATUS: &str = "/api/obs/v1/status/subsystems";
    /// Observe ingress overview (`MuObserve`).
    pub const OBS_INGRESS_OVERVIEW: &str = "/api/obs/v1/ingress/overview";
    /// Observe dynamic ingress routes (`MuObserve`).
    pub const OBS_INGRESS_ROUTES: &str = "/api/obs/v1/ingress/routes";
    /// Observe ingress upstreams health (`MuObserve`).
    pub const OBS_INGRESS_UPSTREAMS: &str = "/api/obs/v1/ingress/upstreams";

    pub(crate) fn percent_encode_query(input: &str) -> String {
        percent_encode_with_slash(input, false)
    }

    pub(crate) fn percent_encode_hash_query_value(input: &str) -> String {
        percent_encode_with_slash(input, true)
    }

    fn percent_encode_with_slash(input: &str, keep_slash: bool) -> String {
        let mut out = String::with_capacity(input.len());
        for b in input.bytes() {
            if b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'_' | b'.' | b'~')
                || (keep_slash && b == b'/')
            {
                out.push(b as char);
            } else {
                use core::fmt::Write;
                let _ = write!(out, "%{:02X}", b);
            }
        }
        out
    }

    /// `/api/obs/v1/logs?limit={limit}[&before={before}]` with RFC 3986 percent-encoding.
    #[must_use]
    pub fn obs_logs_page(before: Option<&str>, limit: usize) -> String {
        match before.map(str::trim).filter(|c| !c.is_empty()) {
            Some(cursor) => format!(
                "/api/obs/v1/logs?limit={limit}&before={}",
                percent_encode_query(cursor)
            ),
            None => format!("/api/obs/v1/logs?limit={limit}"),
        }
    }

    /// `/api/obs/v1/logs?q={q}&limit={limit}` with RFC 3986 percent-encoding.
    #[must_use]
    pub fn obs_logs_query(q: &str, limit: usize) -> String {
        format!(
            "/api/obs/v1/logs?q={}&limit={}",
            percent_encode_query(q),
            limit
        )
    }

    /// `/api/obs/v1/logs?q={q}&limit={limit}[&before={before}]` with RFC 3986 percent-encoding.
    #[must_use]
    pub fn obs_logs_query_page(q: &str, before: Option<&str>, limit: usize) -> String {
        obs_logs_filtered(Some(q), None, None, before, limit)
    }

    /// `/api/obs/v1/logs?...` combining optional `q`, `service`, `severity`, `limit`, and `before`
    /// parameters for server-side pre-pagination filtering with RFC 3986 percent-encoding.
    #[must_use]
    pub fn obs_logs_filtered(
        query: Option<&str>,
        service: Option<&str>,
        severity: Option<crate::view::LogSeverity>,
        before: Option<&str>,
        limit: usize,
    ) -> String {
        let mut params: alloc::vec::Vec<String> = alloc::vec::Vec::new();
        if let Some(q) = query.map(str::trim).filter(|s| !s.is_empty()) {
            params.push(format!("q={}", percent_encode_query(q)));
        }
        if let Some(svc) = service.map(str::trim).filter(|s| !s.is_empty()) {
            params.push(format!("service={}", percent_encode_query(svc)));
        }
        if let Some(sev) = severity {
            let sev_str = match sev {
                crate::view::LogSeverity::Info => "info",
                crate::view::LogSeverity::Warn => "warn",
                crate::view::LogSeverity::Error => "error",
            };
            params.push(format!("severity={sev_str}"));
        }
        params.push(format!("limit={limit}"));
        if let Some(cursor) = before.map(str::trim).filter(|c| !c.is_empty()) {
            params.push(format!("before={}", percent_encode_query(cursor)));
        }
        format!("/api/obs/v1/logs?{}", params.join("&"))
    }

    /// `/api/obs/v1/traces?[service={svc}&]limit={limit}` with RFC 3986 percent-encoding.
    #[must_use]
    pub fn obs_traces_filtered(service: Option<&str>, limit: usize) -> String {
        match service.map(str::trim).filter(|s| !s.is_empty()) {
            Some(svc) => format!(
                "/api/obs/v1/traces?service={}&limit={limit}",
                percent_encode_query(svc)
            ),
            None => format!("/api/obs/v1/traces?limit={limit}"),
        }
    }

    /// `/api/repos/{owner}/{repo}/summary`.
    #[must_use]
    pub fn summary(owner: &str, repo: &str) -> String {
        format!("/api/repos/{owner}/{repo}/summary")
    }

    /// `/api/repos/{owner}/{repo}/topology`.
    #[must_use]
    pub fn topology(owner: &str, repo: &str) -> String {
        format!("/api/repos/{owner}/{repo}/topology")
    }

    /// `/api/cd/deployments?repo={owner}/{repo}&limit={limit}`.
    #[must_use]
    pub fn deployments(owner: &str, repo: &str, limit: u32) -> String {
        format!("/api/cd/deployments?repo={owner}/{repo}&limit={limit}")
    }

    /// `/api/cd/deployments?limit={limit}` (repo-agnostic deployed applications list).
    #[must_use]
    pub fn deployments_all(limit: u32) -> String {
        format!("/api/cd/deployments?limit={limit}")
    }

    /// `/api/cd/runs?repo={owner}/{repo}&limit={limit}[&ecosystem={eco}]`.
    #[must_use]
    pub fn cd_runs(owner: &str, repo: &str, ecosystem: Option<&str>, limit: u32) -> String {
        let repo_param = format!("{owner}/{repo}");
        match ecosystem {
            Some(eco) if !eco.is_empty() => format!(
                "/api/cd/runs?repo={}&ecosystem={}&limit={}",
                percent_encode_query(&repo_param),
                percent_encode_query(eco),
                limit
            ),
            _ => format!(
                "/api/cd/runs?repo={}&limit={}",
                percent_encode_query(&repo_param),
                limit
            ),
        }
    }

    /// `/api/cd/deployments/{id}/gate`.
    #[must_use]
    pub fn gate(deployment_id: &str) -> String {
        format!("/api/cd/deployments/{deployment_id}/gate")
    }

    /// `/api/cd/deployments/{id}/rollback` (`POST` emergency symmetric Btrfs rollback).
    #[must_use]
    pub fn ab_rollback(deployment_id: &str) -> String {
        format!("/api/cd/deployments/{deployment_id}/rollback")
    }

    /// `/api/obs/v1/status/subsystems/{subsystem}/maintenance`.
    #[must_use]
    pub fn subsystem_maintenance(subsystem: SubsystemId) -> String {
        format!(
            "/api/obs/v1/status/subsystems/{}/maintenance",
            subsystem.as_str()
        )
    }

    /// `/api/auth/roles/{role_id}/enable`.
    #[must_use]
    pub fn role_enable(role_id: &str) -> String {
        format!("/api/auth/roles/{role_id}/enable")
    }

    /// `/api/auth/roles/{role_id}/disable`.
    #[must_use]
    pub fn role_disable(role_id: &str) -> String {
        format!("/api/auth/roles/{role_id}/disable")
    }

    /// `/api/auth/roles/{role_id}/renew/start`.
    #[must_use]
    pub fn role_renew_start(role_id: &str) -> String {
        format!("/api/auth/roles/{role_id}/renew/start")
    }

    /// `/api/auth/roles/{role_id}/renew`.
    #[must_use]
    pub fn role_renew(role_id: &str) -> String {
        format!("/api/auth/roles/{role_id}/renew")
    }

    /// `/api/auth/passkeys/{credential_id}`.
    #[must_use]
    pub fn auth_passkey(credential_id: &str) -> String {
        format!("/api/auth/passkeys/{credential_id}")
    }

    /// `/api/auth/users/{login}/roles`.
    #[must_use]
    pub fn auth_user_roles(login: &str) -> String {
        format!("/api/auth/users/{login}/roles")
    }

    /// `/api/auth/users/{login}/passkeys/reset`.
    #[must_use]
    pub fn auth_user_passkeys_reset(login: &str) -> String {
        format!("/api/auth/users/{login}/passkeys/reset")
    }

    /// `/api/auth/users/{login}`.
    #[must_use]
    pub fn auth_user(login: &str) -> String {
        format!("/api/auth/users/{login}")
    }

    /// `/api/auth/invites/{invite_id}`.
    #[must_use]
    pub fn auth_invite(invite_id: &str) -> String {
        format!("/api/auth/invites/{invite_id}")
    }

    /// `/api/obs/v1/traces/{trace_id}`.
    #[must_use]
    pub fn obs_trace(trace_id: &str) -> String {
        format!("/api/obs/v1/traces/{trace_id}")
    }

    /// `/api/jobs/{job_id}/restart` (`POST` on `ActionRunner-controller`).
    #[must_use]
    pub fn job_restart(job_id: u64) -> String {
        format!("/api/jobs/{job_id}/restart")
    }

    /// `/api/jobs/{job_id}/restart` using the canonical string job ID (`"job-{ts}-{sha8}"`).
    #[must_use]
    pub fn job_restart_id(job_id: &str) -> String {
        format!("/api/jobs/{job_id}/restart")
    }

    /// `/api/jobs/{job_id}/resume` (`POST` on `ActionRunner-controller`, preserving completed stages).
    #[must_use]
    pub fn job_resume_id(job_id: &str) -> String {
        format!("/api/jobs/{job_id}/resume")
    }

    /// `/api/jobs/{job_id}/cancel` (`POST` on `mu-ci-controller`).
    #[must_use]
    pub fn job_cancel_id(job_id: &str) -> String {
        format!("/api/jobs/{}/cancel", percent_encode_query(job_id))
    }

    /// `/api/obs/v1/metrics/timeseries?window={5m|1h|24h}`.
    #[must_use]
    pub fn obs_metrics_window(window: &str) -> String {
        let w = match window.trim() {
            "5m" => "5m",
            "24h" => "24h",
            _ => "1h",
        };
        format!("{OBS_METRICS}?window={w}")
    }

    /// `/api/jobs/{job_id}` (`GET` structured job detail & per-stage statuses).
    #[must_use]
    pub fn job_detail_id(job_id: &str) -> String {
        format!("/api/jobs/{job_id}")
    }

    /// `/api/jobs/{job_id}/log` (`GET` raw build log text).
    #[must_use]
    pub fn job_log_id(job_id: &str) -> String {
        format!("/api/jobs/{job_id}/log")
    }

    /// `/api/obs/v1/jobs/{job_id}/log` (`GET` sanitized public build log text).
    #[must_use]
    pub fn job_obs_log_id(job_id: &str) -> String {
        format!("/api/obs/v1/jobs/{job_id}/log")
    }
}

#[cfg(test)]
pub(crate) mod null_safe_tests {
    use super::*;
    use alloc::vec;
    use serde::de::{
        self, EnumAccess, IntoDeserializer, MapAccess, SeqAccess, VariantAccess, Visitor,
    };

    #[derive(Debug, Clone, PartialEq)]
    enum JsonValue {
        Null,
        Bool(bool),
        UInt(u64),
        Int(i64),
        Float(f64),
        Str(String),
        Array(Vec<JsonValue>),
        Object(Vec<(String, JsonValue)>),
    }

    #[derive(Debug)]
    struct JsonError(String);

    impl fmt::Display for JsonError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl std::error::Error for JsonError {}

    impl de::Error for JsonError {
        fn custom<T: fmt::Display>(msg: T) -> Self {
            Self(msg.to_string())
        }
    }

    struct JsonParser<'a> {
        bytes: &'a [u8],
        pos: usize,
    }

    impl<'a> JsonParser<'a> {
        fn new(input: &'a str) -> Self {
            Self {
                bytes: input.as_bytes(),
                pos: 0,
            }
        }

        fn skip_ws(&mut self) {
            while let Some(&b) = self.bytes.get(self.pos) {
                if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }

        fn peek(&mut self) -> Option<u8> {
            self.skip_ws();
            self.bytes.get(self.pos).copied()
        }

        fn expect_literal(&mut self, lit: &[u8]) -> Result<(), JsonError> {
            if self.bytes[self.pos..].starts_with(lit) {
                self.pos += lit.len();
                Ok(())
            } else {
                Err(JsonError(format!(
                    "expected literal at offset {}",
                    self.pos
                )))
            }
        }

        fn parse_string(&mut self) -> Result<String, JsonError> {
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err(JsonError(format!("expected '\"' at offset {}", self.pos)));
            }
            self.pos += 1;
            let mut out = String::new();
            while let Some(&b) = self.bytes.get(self.pos) {
                self.pos += 1;
                match b {
                    b'"' => return Ok(out),
                    b'\\' => {
                        let esc = *self
                            .bytes
                            .get(self.pos)
                            .ok_or_else(|| JsonError("unterminated escape".into()))?;
                        self.pos += 1;
                        match esc {
                            b'"' => out.push('"'),
                            b'\\' => out.push('\\'),
                            b'/' => out.push('/'),
                            b'b' => out.push('\u{0008}'),
                            b'f' => out.push('\u{000C}'),
                            b'n' => out.push('\n'),
                            b'r' => out.push('\r'),
                            b't' => out.push('\t'),
                            b'u' => {
                                let end = self.pos + 4;
                                let hex = core::str::from_utf8(
                                    self.bytes
                                        .get(self.pos..end)
                                        .ok_or_else(|| JsonError("short \\u escape".into()))?,
                                )
                                .map_err(|_| JsonError("invalid utf-8 escape".into()))?;
                                let code = u32::from_str_radix(hex, 16)
                                    .map_err(|_| JsonError("invalid hex escape".into()))?;
                                let ch = char::from_u32(code)
                                    .ok_or_else(|| JsonError("invalid scalar value".into()))?;
                                out.push(ch);
                                self.pos = end;
                            }
                            _ => {
                                return Err(JsonError(format!("unknown escape \\{}", esc as char)))
                            }
                        }
                    }
                    _ => out.push(b as char),
                }
            }
            Err(JsonError("unterminated string".into()))
        }

        fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
            self.skip_ws();
            let start = self.pos;
            if self.bytes.get(self.pos) == Some(&b'-') {
                self.pos += 1;
            }
            let mut is_float = false;
            while let Some(&b) = self.bytes.get(self.pos) {
                match b {
                    b'0'..=b'9' => self.pos += 1,
                    b'.' | b'e' | b'E' | b'+' | b'-' => {
                        is_float = true;
                        self.pos += 1;
                    }
                    _ => break,
                }
            }
            let raw = core::str::from_utf8(&self.bytes[start..self.pos])
                .map_err(|_| JsonError("invalid number".into()))?;
            if !is_float {
                if let Ok(u) = raw.parse::<u64>() {
                    return Ok(JsonValue::UInt(u));
                }
                if let Ok(i) = raw.parse::<i64>() {
                    return Ok(JsonValue::Int(i));
                }
            }
            raw.parse::<f64>()
                .map(JsonValue::Float)
                .map_err(|_| JsonError(format!("invalid number {raw}")))
        }

        fn parse_value(&mut self) -> Result<JsonValue, JsonError> {
            match self.peek() {
                Some(b'n') => {
                    self.expect_literal(b"null")?;
                    Ok(JsonValue::Null)
                }
                Some(b't') => {
                    self.expect_literal(b"true")?;
                    Ok(JsonValue::Bool(true))
                }
                Some(b'f') => {
                    self.expect_literal(b"false")?;
                    Ok(JsonValue::Bool(false))
                }
                Some(b'"') => self.parse_string().map(JsonValue::Str),
                Some(b'[') => {
                    self.pos += 1;
                    let mut items = Vec::new();
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        return Ok(JsonValue::Array(items));
                    }
                    loop {
                        items.push(self.parse_value()?);
                        match self.peek() {
                            Some(b',') => self.pos += 1,
                            Some(b']') => {
                                self.pos += 1;
                                return Ok(JsonValue::Array(items));
                            }
                            _ => return Err(JsonError("expected ',' or ']'".into())),
                        }
                    }
                }
                Some(b'{') => {
                    self.pos += 1;
                    let mut entries = Vec::new();
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                        return Ok(JsonValue::Object(entries));
                    }
                    loop {
                        let key = self.parse_string()?;
                        if self.peek() != Some(b':') {
                            return Err(JsonError("expected ':'".into()));
                        }
                        self.pos += 1;
                        let val = self.parse_value()?;
                        entries.push((key, val));
                        match self.peek() {
                            Some(b',') => self.pos += 1,
                            Some(b'}') => {
                                self.pos += 1;
                                return Ok(JsonValue::Object(entries));
                            }
                            _ => return Err(JsonError("expected ',' or '}'".into())),
                        }
                    }
                }
                Some(b'-' | b'0'..=b'9') => self.parse_number(),
                _ => Err(JsonError(format!("unexpected byte at offset {}", self.pos))),
            }
        }
    }

    struct JsonSeq(alloc::vec::IntoIter<JsonValue>);

    impl<'de> SeqAccess<'de> for JsonSeq {
        type Error = JsonError;

        fn next_element_seed<T: de::DeserializeSeed<'de>>(
            &mut self,
            seed: T,
        ) -> Result<Option<T::Value>, Self::Error> {
            match self.0.next() {
                Some(val) => seed.deserialize(val).map(Some),
                None => Ok(None),
            }
        }
    }

    struct JsonMap {
        iter: alloc::vec::IntoIter<(String, JsonValue)>,
        value: Option<JsonValue>,
    }

    impl<'de> MapAccess<'de> for JsonMap {
        type Error = JsonError;

        fn next_key_seed<K: de::DeserializeSeed<'de>>(
            &mut self,
            seed: K,
        ) -> Result<Option<K::Value>, Self::Error> {
            match self.iter.next() {
                Some((k, v)) => {
                    self.value = Some(v);
                    seed.deserialize(k.into_deserializer()).map(Some)
                }
                None => Ok(None),
            }
        }

        fn next_value_seed<V: de::DeserializeSeed<'de>>(
            &mut self,
            seed: V,
        ) -> Result<V::Value, Self::Error> {
            let v = self
                .value
                .take()
                .ok_or_else(|| JsonError("missing map value".into()))?;
            seed.deserialize(v)
        }
    }

    struct UnitEnumAccess(String);

    impl<'de> EnumAccess<'de> for UnitEnumAccess {
        type Error = JsonError;
        type Variant = UnitVariant;

        fn variant_seed<V: de::DeserializeSeed<'de>>(
            self,
            seed: V,
        ) -> Result<(V::Value, Self::Variant), Self::Error> {
            let val = seed.deserialize(self.0.into_deserializer())?;
            Ok((val, UnitVariant))
        }
    }

    struct UnitVariant;

    impl<'de> VariantAccess<'de> for UnitVariant {
        type Error = JsonError;

        fn unit_variant(self) -> Result<(), Self::Error> {
            Ok(())
        }

        fn newtype_variant_seed<T: de::DeserializeSeed<'de>>(
            self,
            _seed: T,
        ) -> Result<T::Value, Self::Error> {
            Err(JsonError("unexpected newtype variant".into()))
        }

        fn tuple_variant<V: Visitor<'de>>(
            self,
            _len: usize,
            _visitor: V,
        ) -> Result<V::Value, Self::Error> {
            Err(JsonError("unexpected tuple variant".into()))
        }

        fn struct_variant<V: Visitor<'de>>(
            self,
            _fields: &'static [&'static str],
            _visitor: V,
        ) -> Result<V::Value, Self::Error> {
            Err(JsonError("unexpected struct variant".into()))
        }
    }

    struct ObjEnumAccess(String, JsonValue);

    impl<'de> EnumAccess<'de> for ObjEnumAccess {
        type Error = JsonError;
        type Variant = ObjVariant;

        fn variant_seed<V: de::DeserializeSeed<'de>>(
            self,
            seed: V,
        ) -> Result<(V::Value, Self::Variant), Self::Error> {
            let val = seed.deserialize(self.0.into_deserializer())?;
            Ok((val, ObjVariant(self.1)))
        }
    }

    struct ObjVariant(JsonValue);

    impl<'de> VariantAccess<'de> for ObjVariant {
        type Error = JsonError;

        fn unit_variant(self) -> Result<(), Self::Error> {
            Err(JsonError("expected unit variant".into()))
        }

        fn newtype_variant_seed<T: de::DeserializeSeed<'de>>(
            self,
            seed: T,
        ) -> Result<T::Value, Self::Error> {
            seed.deserialize(self.0)
        }

        fn tuple_variant<V: Visitor<'de>>(
            self,
            _len: usize,
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            de::Deserializer::deserialize_seq(self.0, visitor)
        }

        fn struct_variant<V: Visitor<'de>>(
            self,
            _fields: &'static [&'static str],
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            de::Deserializer::deserialize_map(self.0, visitor)
        }
    }

    impl<'de> Deserializer<'de> for JsonValue {
        type Error = JsonError;

        fn is_human_readable(&self) -> bool {
            true
        }

        fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            match self {
                Self::Null => visitor.visit_unit(),
                Self::Bool(b) => visitor.visit_bool(b),
                Self::UInt(u) => visitor.visit_u64(u),
                Self::Int(i) => visitor.visit_i64(i),
                Self::Float(f) => visitor.visit_f64(f),
                Self::Str(s) => visitor.visit_string(s),
                Self::Array(items) => visitor.visit_seq(JsonSeq(items.into_iter())),
                Self::Object(entries) => visitor.visit_map(JsonMap {
                    iter: entries.into_iter(),
                    value: None,
                }),
            }
        }

        fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            match self {
                Self::Null => visitor.visit_none(),
                other => visitor.visit_some(other),
            }
        }

        #[allow(clippy::cast_precision_loss)]
        fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            match self {
                Self::Float(f) => visitor.visit_f64(f),
                Self::UInt(u) => visitor.visit_f64(u as f64),
                Self::Int(i) => visitor.visit_f64(i as f64),
                other => other.deserialize_any(visitor),
            }
        }

        fn deserialize_enum<V: Visitor<'de>>(
            self,
            _name: &'static str,
            _variants: &'static [&'static str],
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            match self {
                Self::Str(s) => visitor.visit_enum(UnitEnumAccess(s)),
                Self::Object(mut entries) if entries.len() == 1 => {
                    let (k, v) = entries.remove(0);
                    visitor.visit_enum(ObjEnumAccess(k, v))
                }
                other => Err(JsonError(format!("expected enum, got {other:?}"))),
            }
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 char str string
            bytes byte_buf unit unit_struct newtype_struct seq tuple
            tuple_struct map struct identifier ignored_any
        }
    }

    pub(crate) fn from_json<T: de::DeserializeOwned>(input: &str) -> T {
        let mut parser = JsonParser::new(input);
        let value = parser.parse_value().expect("valid JSON");
        parser.skip_ws();
        assert_eq!(parser.pos, parser.bytes.len(), "trailing JSON bytes");
        T::deserialize(value).expect("DTO deserialize")
    }

    #[test]
    fn ci_queue_json_accepts_explicit_null_metrics_and_scalars() {
        let json = r#"{
            "queue_depth": null,
            "concurrency": null,
            "active_jobs": null,
            "queued_jobs": null,
            "recent_jobs": [{
                "job": {
                    "id": null,
                    "repo_name": null,
                    "ref_name": null,
                    "commit_sha": null,
                    "event_type": null,
                    "queued_at": null
                },
                "status": {
                    "state": null,
                    "details": {
                        "duration_secs": null,
                        "exit_code": null,
                        "skip_reason": null
                    }
                },
                "metrics": {
                    "quality_score": null,
                    "letter_grade": null,
                    "coverage_pct": null,
                    "tests_passed": null,
                    "tests_total": null,
                    "clippy_warnings": null,
                    "advisories_count": null,
                    "benchmark_summary": null
                },
                "stages": [{
                    "id": null,
                    "name": null,
                    "assigned_node": null,
                    "threads": null,
                    "status": null,
                    "skip_reason": null
                }],
                "elapsed_secs": null,
                "wait_secs": null,
                "position": null,
                "record": null
            }]
        }"#;

        let dto: CiQueueDto = from_json(json);
        assert_eq!(dto.queue_depth, 0);
        assert_eq!(dto.concurrency, 0);
        assert!(dto.active_jobs.is_empty());
        assert!(dto.queued_jobs.is_empty());
        assert_eq!(dto.recent_jobs.len(), 1);
        let job = &dto.recent_jobs[0];
        let metrics = job.metrics.as_ref().expect("metrics object");
        assert!((metrics.coverage_pct - 0.0).abs() < f64::EPSILON);
        assert_eq!(metrics.quality_score, 0);
        assert_eq!(metrics.tests_passed, 0);
        assert_eq!(metrics.tests_total, 0);
        assert_eq!(metrics.clippy_warnings, 0);
        assert_eq!(metrics.advisories_count, 0);
        assert_eq!(job.status.details.duration_secs, 0);
        assert_eq!(job.status.details.exit_code, 0);
        assert_eq!(job.stages[0].threads, 0);
        assert_eq!(job.elapsed_secs, 0);
        assert_eq!(job.wait_secs, 0);
        assert_eq!(job.position, 0);
    }

    #[test]
    fn sibling_dtos_accept_explicit_nulls_and_null_true_defaults() {
        let auth: AuthSessionDto = from_json(
            r#"{
                "authenticated": null,
                "invite_bound": null,
                "passkey_count": null,
                "passkey_enrollment_required": null,
                "anonymous_lockdown": null,
                "bound_roles": null,
                "bound_role_specs": null,
                "catalog_role_specs": null,
                "active_roles": null,
                "leases": null,
                "active_folios": null,
                "active_policies": null
            }"#,
        );
        assert!(!auth.authenticated);
        assert_eq!(auth.passkey_count, 0);
        assert!(auth.active_policies.is_empty());

        let smartscape: SmartscapeDto = from_json(
            r#"{
                "nodes": [{
                    "id": "svc-api",
                    "label": null,
                    "layer": null,
                    "req_per_sec_bp": null,
                    "request_rate_rps": null,
                    "error_rate_bp": null,
                    "error_rate_pct": null,
                    "p95_ms": null,
                    "p95_latency_ms": null,
                    "healthy": null,
                    "health_state": null
                }],
                "edges": [{
                    "from_id": "svc-api",
                    "to_id": "svc-db",
                    "protocol": null,
                    "call_rate_rps": null,
                    "request_rate_rps": null,
                    "error_rate_bp": null,
                    "error_rate_pct": null,
                    "p95_ms": null,
                    "p95_latency_ms": null
                }]
            }"#,
        );
        assert!(smartscape.nodes[0].healthy);
        assert!((smartscape.nodes[0].request_rate_rps - 0.0).abs() < f64::EPSILON);
        assert_eq!(smartscape.edges[0].call_rate_rps, 0);

        let problem: ProblemDto = from_json(
            r#"{
                "problem_id": "prob-1",
                "title": "Latency spike",
                "category": null,
                "severity": null,
                "burn_rate_bp": null,
                "impacted_entity": null,
                "root_cause_trace_id": null,
                "active": null,
                "status": null,
                "causal_chain": null,
                "confidence_score": null,
                "root_cause_service": null,
                "summary": null,
                "affected_services": null
            }"#,
        );
        assert!(problem.active);
        assert!((problem.confidence_score - 0.0).abs() < f64::EPSILON);
        assert!(problem.causal_chain.is_empty());
        assert!(problem.affected_services.is_empty());

        let branch: BranchDto = from_json(
            r#"{
                "ref": "feat/demo",
                "base_ref": "main",
                "fork_stage": null,
                "pr_state": null,
                "head_sha": null,
                "live": null,
                "push_count": null,
                "updated_at_ms": null
            }"#,
        );
        assert!(branch.live);
        assert_eq!(branch.push_count, 0);
        assert_eq!(branch.updated_at_ms, 0);

        let ingress: IngressOverviewDto = from_json(
            r#"{
                "routes": [{
                    "route_id": "r1",
                    "path_prefix": "/api",
                    "upstream_url": "http://node-a:8080",
                    "service_name": null,
                    "strip_prefix": null,
                    "auth_required": null,
                    "request_count": null,
                    "request_rate_rps": null,
                    "error_rate_pct": null,
                    "p95_latency_ms": null
                }],
                "upstreams": [{
                    "upstream_id": "u1",
                    "target_url": "http://node-a:8080",
                    "service_name": null,
                    "health_state": null,
                    "latency_ms": null,
                    "success_rate_pct": null,
                    "active_connections": null,
                    "last_check_ms": null
                }],
                "tls_health": {
                    "domain": "example.invalid",
                    "certificate_issuer": "ca",
                    "valid_until_epoch_ms": null,
                    "days_remaining": null,
                    "alpn_protocols": null,
                    "ocsp_stapling": null,
                    "mutual_tls": null
                }
            }"#,
        );
        assert!(!ingress.routes[0].strip_prefix);
        assert!((ingress.routes[0].p95_latency_ms - 0.0).abs() < f64::EPSILON);
        assert_eq!(ingress.upstreams[0].active_connections, 0);
        assert!(ingress
            .tls_health
            .as_ref()
            .unwrap()
            .alpn_protocols
            .is_empty());

        let cd_run: CdRunDto = from_json(
            r#"{
                "run_id": "run-1",
                "ecosystem": null,
                "repo": null,
                "ref_name": null,
                "commit_sha": null,
                "state": null,
                "started_epoch_ms": null,
                "steps": [{
                    "step_id": "publish",
                    "label": null,
                    "state": null,
                    "duration_ms": null
                }]
            }"#,
        );
        assert_eq!(cd_run.ecosystem, CdEcosystem::Cargo);
        assert_eq!(cd_run.state, CdRunState::Pending);
        assert_eq!(cd_run.steps[0].duration_ms, 0);

        let mr: ModelRunnerStatusDto = from_json(
            r#"{
                "total_queue_depth": null,
                "is_executing": null,
                "estimated_wait_ms": null,
                "mlock_used_bytes": null,
                "memlock_ceiling_bytes": null,
                "models": [{
                    "model_id": "m1",
                    "cluster": null,
                    "is_alive": null,
                    "n_ctx": null,
                    "mlock_bytes": null,
                    "memlock_ceiling_bytes": null,
                    "queue_depth": null
                }]
            }"#,
        );
        assert_eq!(mr.total_queue_depth, 0);
        assert!(!mr.is_executing);
        assert!(!mr.models[0].is_alive);
        assert_eq!(mr.models[0].queue_depth, 0);
    }

    #[test]
    fn postcard_binary_format_unchanged_for_null_safe_helpers() {
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct Plain {
            ratio: f64,
            flag_true: bool,
            items: Vec<u32>,
        }

        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct NullSafe {
            #[serde(default, deserialize_with = "null_default")]
            ratio: f64,
            #[serde(default = "default_true", deserialize_with = "null_true")]
            flag_true: bool,
            #[serde(default, deserialize_with = "null_default")]
            items: Vec<u32>,
        }

        for flag in [false, true] {
            let plain = Plain {
                ratio: 84.5,
                flag_true: flag,
                items: vec![1, 2, 3],
            };
            let null_safe = NullSafe {
                ratio: 84.5,
                flag_true: flag,
                items: vec![1, 2, 3],
            };
            let plain_bytes = postcard::to_allocvec(&plain).expect("encode plain");
            let safe_bytes = postcard::to_allocvec(&null_safe).expect("encode null_safe");
            assert_eq!(plain_bytes, safe_bytes);
            assert_eq!(
                postcard::from_bytes::<NullSafe>(&plain_bytes).expect("decode plain as null_safe"),
                null_safe
            );
            assert_eq!(
                postcard::from_bytes::<Plain>(&safe_bytes).expect("decode null_safe as plain"),
                plain
            );
        }

        let queue = CiQueueDto {
            queue_depth: 1,
            concurrency: 2,
            stats: CiQueueStatsDto::default(),
            active_jobs: vec![],
            queued_jobs: vec![],
            recent_jobs: vec![CiQueueJobRecordDto {
                metrics: Some(CiQueueMetricsDto {
                    quality_score: 91,
                    letter_grade: "A".into(),
                    coverage_pct: 82.25,
                    tests_passed: 42,
                    tests_total: 42,
                    clippy_warnings: 0,
                    advisories_count: 0,
                    benchmark_summary: "ok".into(),
                }),
                ..CiQueueJobRecordDto::default()
            }],
        };
        let queue_bytes = postcard::to_allocvec(&queue).expect("encode queue");
        assert_eq!(
            postcard::from_bytes::<CiQueueDto>(&queue_bytes).expect("decode queue"),
            queue
        );

        let node = SmartscapeNodeDto {
            id: "svc-a".into(),
            label: "API".into(),
            layer: SmartscapeLayer::Service,
            req_per_sec_bp: 1200,
            request_rate_rps: 12.0,
            error_rate_bp: 5,
            error_rate_pct: 0.05,
            p95_ms: 18,
            p95_latency_ms: 18.0,
            healthy: false,
            health_state: String::new(),
        };
        let node_bytes = postcard::to_allocvec(&node).expect("encode node");
        assert_eq!(
            postcard::from_bytes::<SmartscapeNodeDto>(&node_bytes).expect("decode node"),
            node
        );

        let problem = ProblemDto {
            problem_id: "p1".into(),
            title: "Degraded".into(),
            active: false,
            confidence_score: 0.75,
            causal_chain: vec!["a".into(), "b".into()],
            ..ProblemDto::default()
        };
        let prob_bytes = postcard::to_allocvec(&problem).expect("encode problem");
        assert_eq!(
            postcard::from_bytes::<ProblemDto>(&prob_bytes).expect("decode problem"),
            problem
        );

        let auth = AuthSessionDto {
            authenticated: true,
            passkey_count: 1,
            active_policies: vec!["ci:read".into()],
            ..AuthSessionDto::default()
        };
        let auth_bytes = postcard::to_allocvec(&auth).expect("encode auth");
        assert_eq!(
            postcard::from_bytes::<AuthSessionDto>(&auth_bytes).expect("decode auth"),
            auth
        );

        let ingress = IngressOverviewDto {
            routes: vec![IngressRouteDto {
                route_id: "r1".into(),
                path_prefix: "/".into(),
                upstream_url: "http://node-a:8080".into(),
                service_name: "svc".into(),
                strip_prefix: false,
                auth_required: true,
                request_count: 10,
                request_rate_rps: 1.5,
                error_rate_pct: 0.0,
                p95_latency_ms: 4.2,
            }],
            upstreams: vec![IngressUpstreamDto {
                upstream_id: "u1".into(),
                target_url: "http://node-a:8080".into(),
                service_name: "svc".into(),
                health_state: "HEALTHY".into(),
                latency_ms: 2.1,
                success_rate_pct: 100.0,
                active_connections: 3,
                last_check_ms: 1_700_000_000_000,
            }],
            tls_health: Some(TlsHealthDto {
                domain: "example.invalid".into(),
                certificate_issuer: "ca".into(),
                valid_until_epoch_ms: 1_800_000_000_000,
                days_remaining: 90,
                alpn_protocols: vec!["h2".into()],
                ocsp_stapling: true,
                mutual_tls: false,
            }),
        };
        let ingress_bytes = postcard::to_allocvec(&ingress).expect("encode ingress");
        assert_eq!(
            postcard::from_bytes::<IngressOverviewDto>(&ingress_bytes).expect("decode ingress"),
            ingress
        );

        let cd_run = CdRunDto {
            run_id: "run-1".into(),
            ecosystem: CdEcosystem::DotNet,
            state: CdRunState::Running,
            started_epoch_ms: 100,
            steps: vec![CdStepDto {
                step_id: "build".into(),
                label: "Build".into(),
                state: CdRunState::Succeeded,
                duration_ms: 500,
                ..CdStepDto::default()
            }],
            ..CdRunDto::default()
        };
        let cd_bytes = postcard::to_allocvec(&cd_run).expect("encode cd run");
        assert_eq!(
            postcard::from_bytes::<CdRunDto>(&cd_bytes).expect("decode cd run"),
            cd_run
        );

        let mr = ModelRunnerStatusDto {
            total_queue_depth: 2,
            is_executing: true,
            models: vec![ResidentModelStatusDto {
                model_id: "m1".into(),
                cluster: "a100".into(),
                is_alive: true,
                n_ctx: 64,
                mlock_bytes: 1024,
                memlock_ceiling_bytes: 4096,
                queue_depth: 1,
            }],
            ..ModelRunnerStatusDto::default()
        };
        let mr_bytes = postcard::to_allocvec(&mr).expect("encode mr");
        assert_eq!(
            postcard::from_bytes::<ModelRunnerStatusDto>(&mr_bytes).expect("decode mr"),
            mr
        );

        let vm = crate::ViewModel::default();
        let event = crate::DataEvent::Snapshot(vm);
        let frame = crate::encode(&event).expect("encode snapshot");
        assert_eq!(crate::decode::<crate::DataEvent>(&frame), Ok(event));
    }

    #[test]
    fn trace_and_log_dtos_accept_dual_canonical_and_alias_keys() {
        let trace: TraceDto = from_json(
            r#"{
                "trace_id": "tr-dual-1",
                "root_service": "api-gw",
                "root_operation": "GET /api/obs/v1/traces",
                "domain": null,
                "duration_ms": 42,
                "duration_us": 42000,
                "error": null,
                "error_count": 0,
                "status": "ok",
                "slow_p99": false,
                "started_epoch_ms": 1700000000123,
                "start_epoch_ms": 1700000000000,
                "spans": [
                    {
                        "span_id": "sp-1",
                        "parent_span_id": null,
                        "service": "api-gw",
                        "service_name": "api-gw-alias",
                        "operation": "GET /api",
                        "span_name": "legacy-op",
                        "start_offset_us": 0,
                        "duration_us": 42000,
                        "self_time_us": 12000,
                        "critical_path": true,
                        "is_critical_path": false,
                        "error": false,
                        "status": "ok",
                        "status_code": "OK",
                        "hardware_class": "x86_64",
                        "node_id": "node-a"
                    },
                    {
                        "span_id": "sp-2",
                        "parent_span_id": "sp-1",
                        "service": "",
                        "service_name": "worker-svc",
                        "operation": null,
                        "span_name": "run_stage",
                        "start_offset_us": 1000,
                        "duration_us": 30000,
                        "self_time_us": 30000,
                        "critical_path": null,
                        "is_critical_path": true,
                        "error": null,
                        "status": null,
                        "status_code": null,
                        "hardware_class": "",
                        "node_id": "worker-riscv64"
                    }
                ],
                "correlated_logs": [
                    {
                        "timestamp_unix_nano": 1700000000456789000,
                        "severity_text": "warn",
                        "service": "api-gw",
                        "service_name": "api-gw-alias",
                        "span_id": "sp-1",
                        "trace_id": "tr-dual-1",
                        "body": "slow downstream call"
                    },
                    {
                        "timestamp_ns": 1700000000789000000,
                        "severity": "error",
                        "severity_text": "info",
                        "service": "",
                        "service_name": "worker-svc",
                        "span_id": "sp-2",
                        "trace_id": "tr-dual-1",
                        "message": "primary msg",
                        "body": "alias body"
                    }
                ]
            }"#,
        );

        assert_eq!(trace.trace_id, "tr-dual-1");
        assert_eq!(trace.started_epoch_ms, 1_700_000_000_123);
        assert_eq!(trace.spans.len(), 2);

        let sp1 = &trace.spans[0];
        assert_eq!(sp1.service, "api-gw");
        assert_eq!(sp1.operation, "GET /api");
        assert!(sp1.critical_path);
        assert_eq!(sp1.hardware_class, "x86_64");

        let sp2 = &trace.spans[1];
        assert_eq!(sp2.service, "worker-svc");
        assert_eq!(sp2.operation, "run_stage");
        assert!(sp2.critical_path);
        assert_eq!(sp2.hardware_class, "worker-riscv64");

        assert_eq!(trace.correlated_logs.len(), 2);
        let l1 = &trace.correlated_logs[0];
        assert_eq!(l1.timestamp_ms, 1_700_000_000_456);
        assert_eq!(l1.severity, LogSeverity::Warn);
        assert_eq!(l1.service, "api-gw");
        assert_eq!(l1.message, "slow downstream call");

        let l2 = &trace.correlated_logs[1];
        assert_eq!(l2.timestamp_ms, 1_700_000_000_789);
        assert_eq!(l2.severity, LogSeverity::Error);
        assert_eq!(l2.service, "worker-svc");
        assert_eq!(l2.message, "primary msg");

        let trace_alias_ts: TraceDto = from_json(
            r#"{
                "trace_id": "tr-alias-ts",
                "root_service": "svc",
                "root_operation": "op",
                "start_epoch_ms": 1700000009999
            }"#,
        );
        assert_eq!(trace_alias_ts.started_epoch_ms, 1_700_000_009_999);

        let log_direct_ts: OtelLogDto = from_json(
            r#"{
                "timestamp_ms": 1700000001111,
                "timestamp_unix_nano": 1700000009999000000,
                "severity": "info",
                "service": "obs",
                "message": "direct"
            }"#,
        );
        assert_eq!(log_direct_ts.timestamp_ms, 1_700_000_001_111);
        assert_eq!(log_direct_ts.message, "direct");

        // Negative nanosecond fallback clamps cleanly to 0 without underflow.
        let log_neg_ts: OtelLogDto = from_json(
            r#"{
                "timestamp_unix_nano": -500,
                "service_name": "obs"
            }"#,
        );
        assert_eq!(log_neg_ts.timestamp_ms, 0);
        assert_eq!(log_neg_ts.service, "obs");
    }

    #[test]
    fn trace_and_log_dtos_preserve_postcard_binary_layout() {
        let span = TraceSpanDto {
            span_id: "sp-1".into(),
            parent_span_id: Some("sp-0".into()),
            service: "svc-a".into(),
            operation: "GET /health".into(),
            start_offset_us: 100,
            duration_us: 2500,
            self_time_us: 900,
            critical_path: true,
            error: false,
            status: "ok".into(),
            status_code: "OK".into(),
            hardware_class: "rvv-256".into(),
        };
        let log = OtelLogDto {
            timestamp_ms: 1_700_000_000_456,
            severity: LogSeverity::Warn,
            service: "svc-a".into(),
            span_id: Some("sp-1".into()),
            trace_id: "tr-1".into(),
            message: "retry attempt 1".into(),
        };
        let trace = TraceDto {
            trace_id: "tr-1".into(),
            root_service: "svc-a".into(),
            root_operation: "GET /health".into(),
            domain: "api".into(),
            duration_ms: 3,
            duration_us: 2500,
            error: false,
            error_count: 0,
            status: "ok".into(),
            slow_p99: false,
            started_epoch_ms: 1_700_000_000_123,
            spans: vec![span.clone()],
            correlated_logs: vec![log.clone()],
        };

        let span_bytes = postcard::to_allocvec(&span).expect("encode span");
        assert_eq!(
            postcard::from_bytes::<TraceSpanDto>(&span_bytes).expect("decode span"),
            span
        );

        let log_bytes = postcard::to_allocvec(&log).expect("encode log");
        assert_eq!(
            postcard::from_bytes::<OtelLogDto>(&log_bytes).expect("decode log"),
            log
        );

        let trace_bytes = postcard::to_allocvec(&trace).expect("encode trace");
        assert_eq!(
            postcard::from_bytes::<TraceDto>(&trace_bytes).expect("decode trace"),
            trace
        );

        // Verify byte-for-byte identity with plain positional struct encoding.
        #[derive(Serialize)]
        struct PlainSpan<'a> {
            span_id: &'a str,
            parent_span_id: Option<&'a str>,
            service: &'a str,
            operation: &'a str,
            start_offset_us: u64,
            duration_us: u64,
            self_time_us: u64,
            critical_path: bool,
            error: bool,
            status: &'a str,
            status_code: &'a str,
            hardware_class: &'a str,
        }
        let plain_span_bytes = postcard::to_allocvec(&PlainSpan {
            span_id: &span.span_id,
            parent_span_id: span.parent_span_id.as_deref(),
            service: &span.service,
            operation: &span.operation,
            start_offset_us: span.start_offset_us,
            duration_us: span.duration_us,
            self_time_us: span.self_time_us,
            critical_path: span.critical_path,
            error: span.error,
            status: &span.status,
            status_code: &span.status_code,
            hardware_class: &span.hardware_class,
        })
        .expect("encode plain span");
        assert_eq!(span_bytes, plain_span_bytes);

        let vm = crate::ViewModel::default();
        let event = crate::DataEvent::Snapshot(vm);
        let frame = crate::encode(&event).expect("encode snapshot");
        assert_eq!(crate::decode::<crate::DataEvent>(&frame), Ok(event));
    }

    #[test]
    fn remaining_nine_dtos_accept_dual_canonical_and_alias_keys() {
        let station_both: StationDto =
            from_json(r#"{ "id": "build", "label": "Build Stage", "name": "Legacy Name" }"#);
        assert_eq!(station_both.id, "build");
        assert_eq!(station_both.label, "Build Stage");
        let station_alias: StationDto =
            from_json(r#"{ "id": "lint", "label": "", "name": "Clippy" }"#);
        assert_eq!(station_alias.label, "Clippy");

        let pkg_both: PackageDto = from_json(
            r#"{
                "ecosystem": null,
                "name": "mu-console-protocol",
                "deps_count": 0,
                "dependency_count": 5,
                "versions": null
            }"#,
        );
        assert_eq!(pkg_both.deps_count, 0);
        assert!(pkg_both.versions.is_empty());
        let pkg_alias: PackageDto = from_json(
            r#"{
                "name": "mu-console-data",
                "deps_count": null,
                "dependency_count": 4
            }"#,
        );
        assert_eq!(pkg_alias.deps_count, 4);

        let canary_both: CanaryBundleDto = from_json(
            r#"{
                "bundle_id": "b-1",
                "service": "api",
                "service_name": "api-alias",
                "artifact_digest": "sha256:canon",
                "binary_digest": "sha256:alias",
                "state": "promoted",
                "status": "tainted"
            }"#,
        );
        assert_eq!(canary_both.service, "api");
        assert_eq!(canary_both.artifact_digest, "sha256:canon");
        assert_eq!(canary_both.state, CanaryBundleState::Promoted);
        let canary_alias: CanaryBundleDto = from_json(
            r#"{
                "bundle_id": "b-2",
                "service": "",
                "service_name": "worker",
                "artifact_digest": null,
                "binary_digest": "sha256:fallback",
                "state": null,
                "status": "TAINTED"
            }"#,
        );
        assert_eq!(canary_alias.service, "worker");
        assert_eq!(canary_alias.artifact_digest, "sha256:fallback");
        assert_eq!(canary_alias.state, CanaryBundleState::Tainted);

        let taint_both: TaintedDigestDto = from_json(
            r#"{ "digest": "sha256:bad", "service": "svc", "service_name": "svc-alias", "reason": null }"#,
        );
        assert_eq!(taint_both.service, "svc");
        let taint_alias: TaintedDigestDto = from_json(
            r#"{ "digest": "sha256:bad2", "service": null, "service_name": "svc-alias" }"#,
        );
        assert_eq!(taint_alias.service, "svc-alias");

        let cas_both: CasStatusDto = from_json(
            r#"{
                "blob_count": 100,
                "total_blobs": 200,
                "dedup_bytes": 1024,
                "total_bytes": 2048,
                "dedup_ratio_bp": 0,
                "dedup_ratio_bps": 450,
                "corrupt_blobs": 0,
                "corrupted_blobs": 3
            }"#,
        );
        assert_eq!(cas_both.blob_count, 100);
        assert_eq!(cas_both.dedup_bytes, 1024);
        assert_eq!(cas_both.dedup_ratio_bp, 0);
        assert_eq!(cas_both.corrupt_blobs, 0);
        let cas_alias: CasStatusDto = from_json(
            r#"{
                "blob_count": null,
                "total_blobs": 200,
                "dedup_bytes": null,
                "total_bytes": 2048,
                "dedup_ratio_bp": null,
                "dedup_ratio_bps": 450,
                "corrupt_blobs": null,
                "corrupted_blobs": 3
            }"#,
        );
        assert_eq!(cas_alias.blob_count, 200);
        assert_eq!(cas_alias.dedup_bytes, 2048);
        assert_eq!(cas_alias.dedup_ratio_bp, 450);
        assert_eq!(cas_alias.corrupt_blobs, 3);

        let node_both: SmartscapeNodeDto = from_json(
            r#"{
                "id": "n-1",
                "label": "Gateway",
                "name": "Legacy",
                "healthy": null
            }"#,
        );
        assert_eq!(node_both.label, "Gateway");
        assert!(node_both.healthy);
        let node_omitted_healthy: SmartscapeNodeDto =
            from_json(r#"{ "id": "n-2", "label": "", "name": "Worker" }"#);
        assert_eq!(node_omitted_healthy.label, "Worker");
        assert!(node_omitted_healthy.healthy);
        let node_false_healthy: SmartscapeNodeDto =
            from_json(r#"{ "id": "n-3", "healthy": false }"#);
        assert!(!node_false_healthy.healthy);

        let edge_both: SmartscapeEdgeDto = from_json(
            r#"{
                "from_id": "a",
                "source": "x",
                "to_id": "b",
                "target": "y",
                "protocol": "grpc",
                "relation": "calls"
            }"#,
        );
        assert_eq!(edge_both.from_id, "a");
        assert_eq!(edge_both.to_id, "b");
        assert_eq!(edge_both.protocol, "grpc");
        let edge_alias: SmartscapeEdgeDto = from_json(
            r#"{
                "from_id": "",
                "source": "x",
                "to_id": null,
                "target": "y",
                "protocol": "",
                "relation": "calls"
            }"#,
        );
        assert_eq!(edge_alias.from_id, "x");
        assert_eq!(edge_alias.to_id, "y");
        assert_eq!(edge_alias.protocol, "calls");

        let store_both: StoreStatusDto = from_json(
            r#"{
                "cold_parquet_partitions": 12,
                "parquet_segments": 99
            }"#,
        );
        assert_eq!(store_both.cold_parquet_partitions, 12);
        let store_alias: StoreStatusDto = from_json(
            r#"{
                "cold_parquet_partitions": null,
                "parquet_segments": 99
            }"#,
        );
        assert_eq!(store_alias.cold_parquet_partitions, 99);

        let cn_both: ClusterNodeDto =
            from_json(r#"{ "node_id": "node-a", "is_online": false, "online": true }"#);
        assert!(!cn_both.is_online);
        let cn_alias: ClusterNodeDto =
            from_json(r#"{ "node_id": "node-b", "is_online": null, "online": true }"#);
        assert!(cn_alias.is_online);
    }

    #[test]
    fn remaining_nine_dtos_preserve_postcard_binary_layout() {
        let station = StationDto {
            id: "test".into(),
            label: "Tests".into(),
        };
        assert_eq!(
            postcard::from_bytes::<StationDto>(&postcard::to_allocvec(&station).unwrap()).unwrap(),
            station
        );

        let pkg = PackageDto {
            ecosystem: PackageEcosystem::Cargo,
            name: "demo".into(),
            latest_version: "0.1.5".into(),
            versions_count: 5,
            sha256_prefix: "abcdef01".into(),
            sha256: "abcdef0123456789".into(),
            deps_count: 2,
            yanked: false,
            tainted: false,
            taint_reason: None,
            versions: vec!["0.1.4".into(), "0.1.5".into()],
        };
        assert_eq!(
            postcard::from_bytes::<PackageDto>(&postcard::to_allocvec(&pkg).unwrap()).unwrap(),
            pkg
        );

        let canary = CanaryBundleDto {
            bundle_id: "cb-1".into(),
            owner: "LMA1980".into(),
            repo: "demo".into(),
            service: "svc".into(),
            artifact_digest: "sha256:abc".into(),
            state: CanaryBundleState::Candidate,
            taint_reason: Some("note".into()),
            deployment_id: "dep-1".into(),
            trace_id: "tr-1".into(),
        };
        assert_eq!(
            postcard::from_bytes::<CanaryBundleDto>(&postcard::to_allocvec(&canary).unwrap())
                .unwrap(),
            canary
        );

        let taint = TaintedDigestDto {
            digest: "sha256:dead".into(),
            service: "svc".into(),
            reason: "timeout".into(),
            trace_id: "tr-2".into(),
        };
        assert_eq!(
            postcard::from_bytes::<TaintedDigestDto>(&postcard::to_allocvec(&taint).unwrap())
                .unwrap(),
            taint
        );

        let cas = CasStatusDto {
            blob_count: 372,
            dedup_bytes: 1_000_000,
            raw_bytes: 2_000_000,
            dedup_savings_bytes: 1_000_000,
            dedup_ratio_bp: 5_000,
            gc_watermark_pct: 80,
            last_scrub_epoch_ms: 1_700_000_000_000,
            corrupt_blobs: 0,
        };
        assert_eq!(
            postcard::from_bytes::<CasStatusDto>(&postcard::to_allocvec(&cas).unwrap()).unwrap(),
            cas
        );

        let node = SmartscapeNodeDto {
            id: "node-a".into(),
            label: "API".into(),
            layer: SmartscapeLayer::Service,
            req_per_sec_bp: 250,
            request_rate_rps: 2.5,
            error_rate_bp: 10,
            error_rate_pct: 0.1,
            p95_ms: 14,
            p95_latency_ms: 14.0,
            healthy: true,
            health_state: "healthy".into(),
        };
        assert_eq!(
            postcard::from_bytes::<SmartscapeNodeDto>(&postcard::to_allocvec(&node).unwrap())
                .unwrap(),
            node
        );

        let edge = SmartscapeEdgeDto {
            from_id: "gw".into(),
            to_id: "api".into(),
            protocol: "https".into(),
            call_rate_rps: 42,
            request_rate_rps: 42.0,
            error_rate_bp: 0,
            error_rate_pct: 0.0,
            p95_ms: 8,
            p95_latency_ms: 8.0,
        };
        assert_eq!(
            postcard::from_bytes::<SmartscapeEdgeDto>(&postcard::to_allocvec(&edge).unwrap())
                .unwrap(),
            edge
        );

        let store = StoreStatusDto {
            hot_duckdb_rows: 100,
            cold_parquet_partitions: 7,
            estimated_compression_ratio: 4.2,
            retention_days: 30,
            oldest_watermark_iso: "2026-11-24T00:00:00Z".into(),
            ..StoreStatusDto::default()
        };
        assert_eq!(
            postcard::from_bytes::<StoreStatusDto>(&postcard::to_allocvec(&store).unwrap())
                .unwrap(),
            store
        );

        let cn = ClusterNodeDto {
            node_id: "worker-riscv64".into(),
            is_online: true,
            arch: "riscv64".into(),
            active_slots: 1,
            max_slots: 1,
            cpu_load_pct: 25.5,
            ram_used_mb: 1024,
            ram_total_mb: 32768,
            btrfs_enabled: true,
            exclusive_locked: false,
            last_seen_secs_ago: 3,
            tags: vec!["riscv64".into()],
            toolchains: vec!["stable".into()],
        };
        assert_eq!(
            postcard::from_bytes::<ClusterNodeDto>(&postcard::to_allocvec(&cn).unwrap()).unwrap(),
            cn
        );

        #[derive(Serialize)]
        struct PlainStation<'a> {
            id: &'a str,
            label: &'a str,
        }
        assert_eq!(
            postcard::to_allocvec(&station).unwrap(),
            postcard::to_allocvec(&PlainStation {
                id: &station.id,
                label: &station.label,
            })
            .unwrap()
        );
    }
}
