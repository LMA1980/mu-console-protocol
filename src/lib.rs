// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
//! MuConsole worker protocol.
//!
//! The UI module (main thread) and the data module (dedicated Web Worker)
//! exchange [`UiCommand`] and [`DataEvent`] messages as postcard bytes in
//! transferable `ArrayBuffer`s. Every frame starts with the protocol version
//! ([`PROTOCOL_VERSION`], a `u32`) so a stale worker or UI bundle is detected
//! and surfaced as a "reload required" banner instead of a decode panic.
//!
//! - [`model`]: identifiers, routes, commands and events;
//! - [`view`]: skin-agnostic view models with [`view::diff`] / [`view::apply`];
//! - [`dto`]: JSON DTOs of the REST + SSE API (`docs/api-contract.md`);
//! - [`config`]: `?api=` / `?scenario=` query parsing.
//!
//! This crate is `no_std` + `alloc` so it builds for `wasm32-unknown-unknown`
//! without pulling any browser bindings.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(not(target_arch = "wasm32"))]
extern crate std;

pub mod codec;
pub mod config;
pub mod dto;
pub mod m12;
pub mod model;
pub mod view;

#[cfg(test)]
mod tests;

pub use codec::{decode, encode, peek_version, CodecError, PROTOCOL_VERSION};
pub use config::{WorkerConfig, LIVE_SCENARIO};
pub use dto::{
    format_job_id, AbRollbackRequestDto, AbRollbackResponseDto, AuditActivityEntryDto, CdEcosystem,
    CdRunDto, CdRunFailurePinpointDto, CdRunState, CdStepDto, CreatedInviteResponseDto,
    FolioOrigin, InviteRecordDto, MaintenanceMode, MaintenanceOverride, MaintenanceOverrideDto,
    ModelRunnerConnectionDto, ModelRunnerStatusDto, PasskeySummaryDto, PlatformSnapshotDto,
    PlatformUserDto, PolicyDto, PolicyFolio, PolicyFolioDto, PushRunDto, ResidentModelStatusDto,
    RoleActivation, RoleActivationDto, RoleActivationKind, RoleFolioIndex, RoleFolioIndexDto,
    RoleSpec, RoleSpecDto, StepUpRequirement, SubsystemHealthEntry, SubsystemHealthSummary,
    SubsystemId, SubsystemSecurityManifestDto, SubsystemStatus, SubsystemStatusChangedDto,
    SubsystemStatusEntryDto, UserPreferencesDto, UserProfileDto, WireGuardPeerSummaryDto,
    POLICY_AB_UNREDACTED_READ, POLICY_CD_UNREDACTED_READ, POLICY_CI_UNREDACTED_READ,
    POLICY_MR_UNREDACTED_READ, POLICY_OBS_UNREDACTED_READ, POLICY_REG_UNREDACTED_READ,
    POLICY_SYSTEM_UNREDACTED_READ,
};
pub use m12::*;
pub use model::*;
pub use view::*;
