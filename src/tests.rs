// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
//! Property tests: codec round trips and `apply(old, diff(old, new)) == new`.
//!
//! A small deterministic xorshift generator stands in for a property-testing
//! framework so the crate keeps zero dev-dependencies.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::*;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u32) -> u32 {
        u32::try_from(self.next() % u64::from(n.max(1))).unwrap_or(0)
    }
    fn len(&mut self, max: u32) -> usize {
        usize::try_from(self.below(max + 1)).unwrap_or(0)
    }
    fn coin(&mut self) -> bool {
        self.next() & 1 == 1
    }
    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        let i = usize::try_from(self.next() % items.len() as u64).unwrap_or(0);
        items[i]
    }
    fn name(&mut self, prefix: &str, space: u32) -> String {
        format!("{prefix}{}", self.below(space))
    }
}

const STAGES: [StageState; 5] = [
    StageState::Pending,
    StageState::Running,
    StageState::Passed,
    StageState::Failed,
    StageState::Skipped,
];
const TESTS: [TestState; 4] = [
    TestState::Pending,
    TestState::Running,
    TestState::Passed,
    TestState::Failed,
];
const OUTCOMES: [GateOutcome; 4] = [
    GateOutcome::Pending,
    GateOutcome::Promoted,
    GateOutcome::RolledBack,
    GateOutcome::Tainted,
];

fn sort_dedup<T, K: Ord + Clone>(mut v: Vec<T>, key: impl Fn(&T) -> K) -> Vec<T> {
    v.sort_by_key(|x| key(x));
    v.dedup_by_key(|x| key(x));
    v
}

fn gen_repo(r: &mut Rng) -> RepoScore {
    let mut s = RepoScore::new(RepoId::new(&r.name("o", 2), &r.name("r", 6)));
    s.status = r.pick(&[
        RepoStatus::Unknown,
        RepoStatus::Passing,
        RepoStatus::Running,
        RepoStatus::Failing,
    ]);
    s.score = r.below(101);
    s.coverage_bp = r.below(10_001);
    s.bench_delta_bp = i32::try_from(r.below(400)).unwrap_or(0) - 200;
    s.latest_job_id = r.coin().then(|| r.next() % 10_000);
    for _ in 0..r.len(2) {
        s.submodules.push(SubmoduleRef {
            path: r.name("code/m", 9),
            repo: RepoId::new("o0", &r.name("sub", 9)),
            pinned_sha: r.name("sha", 99),
        });
    }
    if r.coin() {
        s.cd = Some(CdScore {
            deployment_id: r.name("d", 9),
            active_slot: r.pick(&[Slot::A, Slot::B]),
            outcome: r.pick(&OUTCOMES),
            it_passed: r.below(5),
            it_total: 5,
        });
    }
    s
}

fn gen_topology(r: &mut Rng) -> RepoTopology {
    let stations: Vec<Station> = (0..r.pick(&[3_u32, 8]))
        .map(|i| Station {
            id: format!("s{i}"),
            label: format!("S{i}"),
        })
        .collect();
    let n_st = u32::try_from(stations.len()).unwrap_or(1);
    let branches = (0..r.len(4))
        .map(|_| Branch {
            ref_name: r.name("feat/b", 8),
            base_ref: "main".into(),
            fork_stage: r.below(n_st),
            pr_state: r.pick(&[
                PrState::None,
                PrState::Draft,
                PrState::Open,
                PrState::Merged,
            ]),
            pr_number: r.coin().then(|| 10 + r.below(90)),
            last_job: r.coin().then(|| r.next() % 100),
            phase: match r.below(3) {
                0 => SidingPhase::UnderConstruction,
                1 => SidingPhase::Active,
                _ => SidingPhase::Fading {
                    reason: FadeReason::Merged,
                    since_epoch_ms: r.next() % 1_000,
                },
            },
            live: r.coin(),
            push_count: 1 + r.below(5),
            updated_at_ms: r.next() % 10_000,
        })
        .collect();
    let trains = (0..r.len(4))
        .map(|_| Train {
            job_id: u64::from(r.below(12)),
            ref_name: r.name("feat/b", 8),
            stage: r.below(n_st),
            stage_states: stations.iter().map(|_| r.pick(&STAGES)).collect(),
            stage_nodes: stations
                .iter()
                .map(|_| r.coin().then(|| r.name("node-", 3)))
                .collect(),
            node_id: r.coin().then(|| r.name("node-", 3)),
            node_lost: r.coin(),
            commit_sha: r.name("sha", 4),
            queued_at_ms: r.next() % 10_000,
        })
        .collect();
    let push_history = (0..r.len(4))
        .map(|i| PushRunSummary {
            job_id: 100 + u64::try_from(i).unwrap_or(0),
            ref_name: r.name("feat/b", 8),
            commit_sha: r.name("sha", 4),
            status: r.pick(&STAGES),
            pr_number: r.coin().then(|| 10 + r.below(90)),
            queued_at_ms: r.next() % 10_000,
        })
        .collect();
    RepoTopology {
        repo: RepoId::new("o0", &r.name("r", 2)),
        submodule: r.coin().then(|| SubmoduleId {
            path: r.name("code/m", 2),
        }),
        default_branch: "main".into(),
        stations,
        branches: sort_dedup(branches, |b| b.ref_name.clone()),
        trains: sort_dedup(trains, |t| t.job_id),
        push_history,
        submodules: Vec::new(),
        fabric_rev: r.next() % 500,
        submodule_bump_pending: r.coin(),
    }
}

fn gen_gate(r: &mut Rng) -> DeploymentGate {
    let tests = (0..r.len(6))
        .map(|i| GateTest {
            name: format!("it_{i}"),
            critical: r.coin(),
            state: r.pick(&TESTS),
            duration_ms: r.next() % 5_000,
            crate_name: r.coin().then(|| r.name("k3-", 3)),
            log_excerpt: r.coin().then(|| r.name("log ", 9)),
        })
        .collect();
    DeploymentGate {
        deployment_id: r.name("d", 2),
        repo: RepoId::new("o0", "r0"),
        service: "svc".into(),
        artifact_digest: r.name("sha256:", 2),
        target_node: r.name("node-", 2),
        staged_slot: r.pick(&[Slot::A, Slot::B]),
        restore_slot: r.pick(&[Slot::A, Slot::B]),
        lease_expires_epoch_ms: r.next() % 10_000,
        outcome: r.pick(&OUTCOMES),
        rollback_reason: r.coin().then(|| {
            r.pick(&[
                RollbackReason::CriticalTestFailed,
                RollbackReason::LeaseExpired,
                RollbackReason::Manual,
            ])
        }),
        tainted: r.coin(),
        tests,
    }
}

fn gen_auth(r: &mut Rng) -> AuthState {
    match r.below(4) {
        0 => AuthState::unresolved(),
        1 => AuthState::anonymous(if r.coin() {
            alloc::vec!["folio:ci:read".into()]
        } else {
            Vec::new()
        }),
        2 => AuthState::from_session(&crate::dto::AuthSessionDto {
            authenticated: true,
            github_login: Some(r.name("pending-", 4)),
            invite_bound: true,
            passkey_count: 0,
            passkey_enrollment_required: true,
            ..crate::dto::AuthSessionDto::default()
        }),
        _ => AuthState::from_session(&crate::dto::AuthSessionDto {
            authenticated: true,
            github_login: Some(r.name("op-", 4)),
            invite_bound: true,
            passkey_count: 1,
            baseline_role: Some("operator".into()),
            bound_roles: alloc::vec!["operator".into(), "admin".into()],
            catalog_role_specs: if r.coin() {
                alloc::vec![RoleSpecDto {
                    id: "admin".into(),
                    display_name: Some("Platform Administrator".into()),
                    description: "Timed Passkey role.".into(),
                    activation: RoleActivationDto::timed(900, 300),
                    step_up: StepUpRequirement::Passkey,
                }]
            } else {
                Vec::new()
            },
            active_roles: alloc::vec![RoleSpecDto {
                id: "operator".into(),
                display_name: Some("Operator".into()),
                description: String::new(),
                activation: RoleActivationDto::pinned_baseline(),
                step_up: StepUpRequirement::None,
            }],
            leases: if r.coin() {
                alloc::vec![RoleLeaseView {
                    role_id: "admin".into(),
                    seconds_remaining: 900,
                    idle_timer: 450,
                    ..RoleLeaseView::default()
                }]
            } else {
                Vec::new()
            },
            active_folios: alloc::vec!["folio:ops".into()],
            active_policies: alloc::vec!["ci:jobs:read".into(), "cd:runs:read".into()],
            ..crate::dto::AuthSessionDto::default()
        }),
    }
}

fn gen_view(r: &mut Rng) -> ViewModel {
    let repos = (0..r.len(6)).map(|_| gen_repo(r)).collect();
    let nodes = (0..r.len(3))
        .map(|_| FabricNode::new(r.name("node-", 4), r.coin()))
        .collect();
    let mut subsystem_health = SubsystemHealthSummary::default();
    if r.coin() {
        subsystem_health.cd.status = SubsystemStatus::InMaintenance;
        subsystem_health.updated_at_ms = 1_700_000_000_000;
    }
    ViewModel {
        source: match r.below(3) {
            0 => DataSource::Live,
            1 => DataSource::Scenario("x".into()),
            _ => DataSource::OfflineCache,
        },
        repos: sort_dedup(repos, |x: &RepoScore| x.id.clone()),
        selection: r.coin().then(|| Selection {
            repo: RepoId::new("o0", &r.name("r", 2)),
            submodule: None,
        }),
        topology: r.coin().then(|| gen_topology(r)),
        gate: r.coin().then(|| gen_gate(r)),
        ab_deployments: (0..r.len(3)).map(|_| gen_gate(r)).collect(),
        selected_application: r.coin().then(|| r.name("svc-", 3)),
        history: (0..r.len(3)).map(|_| gen_gate(r).summary()).collect(),
        nodes: sort_dedup(nodes, |n: &FabricNode| n.id.clone()),
        stale_since_epoch_ms: r.coin().then(|| r.next() % 100),
        leases: Vec::new(),
        sandboxes: Vec::new(),
        registry: RegistryView::default(),
        observe: ObserveView::default(),
        auth: gen_auth(r),
        max_active_roles_header_chars: if r.coin() { 120 } else { 80 },
        user_profile: r.coin().then(|| UserProfileDto {
            github_login: r.name("u-", 3),
            display_name: Some("Operator".into()),
            preferences: UserPreferencesDto::default(),
            bound_roles: alloc::vec!["operator".into()],
            passkeys: alloc::vec![PasskeySummaryDto {
                credential_id: "cred-1".into(),
                label: Some("Touch ID".into()),
                sign_count: 1,
                created_at_ms: 1_700_000_000_000,
                last_used_at_ms: None,
            }],
            passkey_count: 1,
        }),
        active_dialog: match r.below(4) {
            0 => None,
            1 => Some(DialogModel::PasskeyEnrollmentGate(
                PasskeyEnrollmentGateModel {
                    github_login: "u1".into(),
                    passkey_count: 0,
                    reason_code: Some(AuthReasonCode::PasskeyEnrollmentRequired),
                },
            )),
            2 => Some(DialogModel::UserProfile(UserProfileDialogModel::default())),
            _ => Some(DialogModel::SessionRoles(SessionRolesDialogModel {
                github_login: "u1".into(),
                roles: alloc::vec![SessionRoleDescriptor {
                    role_id: "admin".into(),
                    display_name: Some("Admin".into()),
                    description: "Timed admin role".into(),
                    activation: RoleActivationDto::timed(900, 300),
                    step_up: StepUpRequirement::Passkey,
                    active: false,
                    lease: None,
                    step_up_verified: false,
                    unassigned: r.coin(),
                }],
                lock_all_enabled: r.coin(),
                error_message: r.coin().then(|| "Passkey assertion cancelled".into()),
            })),
        },
        ci_jobs: Vec::new(),
        ci_queue_stats: CiQueueStats::default(),
        live_paused: false,
        last_synced_epoch_ms: 0,
        metrics_window: "1h".into(),
        subsystem_health,
        cd_runs: if r.coin() {
            alloc::vec![CdRunDto {
                run_id: "run-1".into(),
                ecosystem: CdEcosystem::Cargo,
                repo: RepoId::new("o0", "r1"),
                ref_name: "refs/heads/main".into(),
                commit_sha: "abc1234".into(),
                state: CdRunState::Succeeded,
                started_epoch_ms: 100,
                finished_epoch_ms: Some(250),
                steps: alloc::vec![CdStepDto {
                    step_id: "publish".into(),
                    label: "Publish crate".into(),
                    state: CdRunState::Succeeded,
                    duration_ms: 150,
                    ..CdStepDto::default()
                }],
                ..CdRunDto::default()
            }]
        } else {
            Vec::new()
        },
        model_runner: if r.coin() {
            ModelRunnerView {
                status: Some(ModelRunnerStatusDto {
                    total_queue_depth: 1,
                    is_executing: true,
                    estimated_wait_ms: 120,
                    ..ModelRunnerStatusDto::default()
                }),
                connection: None,
            }
        } else {
            ModelRunnerView::default()
        },
        platform: PlatformSnapshotDto::default(),
        qoe_scorecards: Vec::new(),
        cad_dfm_scorecards: Vec::new(),
        provenance_badges: Vec::new(),
        conformal_intervals: Vec::new(),
        accessibility: AccessibilityPrefs::default(),
        prefetch_status: None,
    }
}

/// Small edit of `vm` so that most diffs exercise the incremental paths.
fn mutate(r: &mut Rng, vm: &ViewModel) -> ViewModel {
    let mut out = vm.clone();
    for _ in 0..=r.below(4) {
        match r.below(8) {
            0 => {
                let repo = gen_repo(r);
                match out.repos.binary_search_by(|x| x.id.cmp(&repo.id)) {
                    Ok(i) => out.repos[i] = repo,
                    Err(i) => out.repos.insert(i, repo),
                }
            }
            1 if !out.repos.is_empty() => {
                let i = r.len(u32::try_from(out.repos.len() - 1).unwrap_or(0));
                out.repos.remove(i);
            }
            2 => {
                if let Some(t) = out.topology.as_mut() {
                    let extra = gen_topology(r);
                    let mut b = t.branches.clone();
                    b.extend(extra.branches);
                    t.branches = sort_dedup(b, |x| x.ref_name.clone());
                    t.fabric_rev += 1;
                }
            }
            3 => {
                if let Some(t) = out.topology.as_mut() {
                    if let Some(tr) = t.trains.first_mut() {
                        tr.node_lost = !tr.node_lost;
                        tr.stage = 0;
                    } else {
                        t.trains.clear();
                    }
                    t.submodule_bump_pending = !t.submodule_bump_pending;
                }
            }
            4 => {
                if let Some(g) = out.gate.as_mut() {
                    if let Some(t) = g.tests.last_mut() {
                        t.state = r.pick(&TESTS);
                        t.duration_ms += 1;
                    }
                    g.tests.push(GateTest {
                        name: format!("it_new_{}", g.tests.len()),
                        critical: true,
                        state: TestState::Running,
                        duration_ms: 0,
                        crate_name: None,
                        log_excerpt: None,
                    });
                    g.outcome = r.pick(&OUTCOMES);
                }
            }
            5 => out.nodes.retain(|n| n.online),
            6 => {
                out.stale_since_epoch_ms = None;
                out.auth = gen_auth(r);
                out.active_dialog = None;
                out.subsystem_health.ab_deploy.status = SubsystemStatus::Degraded;
                out.model_runner.connection = Some(ModelRunnerConnectionDto {
                    openai_base_url: "https://console.example.invalid/mr/v1".into(),
                    ..ModelRunnerConnectionDto::default()
                });
            }
            _ => out = gen_view(r),
        }
    }
    out
}

#[test]
fn diff_then_apply_reconstructs_the_target() {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let cases = if cfg!(miri) { 16 } else { 2_000 };
    for case in 0..cases {
        let old = gen_view(&mut r);
        let new = if case % 3 == 0 {
            gen_view(&mut r)
        } else {
            mutate(&mut r, &old)
        };
        let patch = diff(&old, &new);
        let mut mirror = old.clone();
        apply_all(&mut mirror, &patch);
        assert_eq!(mirror, new, "case {case}: patch {patch:?}");
        assert!(diff(&new, &new).is_empty(), "case {case}: self diff");
    }
}

#[test]
fn incremental_diffs_stay_incremental() {
    let mut r = Rng(7);
    let mut old = gen_view(&mut r);
    old.topology = Some(gen_topology(&mut r));
    let mut new = old.clone();
    if let Some(t) = new.topology.as_mut() {
        t.fabric_rev += 1;
    }
    assert_eq!(
        diff(&old, &new),
        alloc::vec![Delta::FabricRev(
            new.topology.as_ref().map_or(0, |t| t.fabric_rev)
        )]
    );
}

#[test]
fn random_events_round_trip_through_the_codec() {
    let mut r = Rng(42);
    let iterations = if cfg!(miri) { 8 } else { 500 };
    for _ in 0..iterations {
        let a = gen_view(&mut r);
        let b = mutate(&mut r, &a);
        for ev in [
            DataEvent::Snapshot(a.clone()),
            DataEvent::Patch(diff(&a, &b)),
        ] {
            let frame = encode(&ev).expect("encode");
            assert_eq!(decode::<DataEvent>(&frame), Ok(ev.clone()));
            // Every strict prefix fails closed instead of panicking.
            let cut = r.len(u32::try_from(frame.len() - 1).unwrap_or(0));
            assert!(decode::<DataEvent>(&frame[..cut]).is_err());
        }
    }
}

#[test]
fn gate_lamps_follow_critical_tests() {
    let mut r = Rng(3);
    let mut g = gen_gate(&mut r);
    g.outcome = GateOutcome::Pending;
    g.tests = (0..3)
        .map(|i| GateTest {
            name: format!("it_{i}"),
            critical: i != 2,
            state: TestState::Passed,
            duration_ms: 10,
            crate_name: None,
            log_excerpt: None,
        })
        .collect();
    g.tests[2].state = TestState::Failed;
    assert!(g.promote_lit(), "non-critical failure does not block");
    assert!(!g.rollback_lit());
    assert_eq!((g.passed(), g.total()), (2, 3));
    g.tests[0].state = TestState::Failed;
    assert!(!g.promote_lit());
    assert!(g.rollback_lit());
    assert_eq!(g.summary().it_passed, 1);
    assert!(GateOutcome::Tainted.is_final() && !GateOutcome::Pending.is_final());
    assert_eq!(Slot::A.other(), Slot::B);
}

#[test]
fn stop_and_queue_flags() {
    let mut r = Rng(11);
    let mut t = gen_topology(&mut r);
    t.trains = alloc::vec![Train {
        job_id: 1,
        ref_name: "feat/x".into(),
        stage: 0,
        stage_states: alloc::vec![StageState::Passed, StageState::Running],
        stage_nodes: alloc::vec![Some("node-a".into()), None],
        node_id: None,
        node_lost: false,
        commit_sha: "abc1234".into(),
        queued_at_ms: 1_000,
    }];
    assert!(!t.stop());
    assert!(t.trains[0].queued());
    t.trains[0].stage_states[1] = StageState::Failed;
    assert!(t.stop());
}

#[test]
fn deltas_on_absent_targets_are_ignored() {
    let mut vm = ViewModel::default();
    apply_all(
        &mut vm,
        &[
            Delta::FabricRev(9),
            Delta::TrainRemoved(1),
            Delta::GateStatus {
                outcome: GateOutcome::Promoted,
                rollback_reason: None,
                tainted: false,
                lease_expires_epoch_ms: 0,
            },
            Delta::NodeRemoved("node-a".into()),
        ],
    );
    assert_eq!(vm, ViewModel::default());
}

#[test]
fn sanitize_public_log_redacts_private_ips_hosts_and_paths() {
    let raw = "connect 192.0.2.42 on test-node-alpha.internal.local and node-b /var/lib/action-runner/.cargo/bin/cargo";
    let clean = sanitize_public_log(raw);
    assert!(clean.contains("192.0.###.42"), "clean: {clean}");
    assert!(!clean.contains("192.0.2.42"), "clean: {clean}");
    assert!(!clean.contains(".internal.local"), "clean: {clean}");
    assert!(clean.contains(".../bin/cargo"), "clean: {clean}");
}

#[test]
fn subviews_round_trip_and_step_within_area() {
    assert_eq!(Area::ALL.len(), 8);
    let mut total_subviews = 0usize;
    for area in Area::ALL {
        let views = SubView::all_for(area);
        assert!(!views.is_empty());
        total_subviews += views.len();
        assert_eq!(SubView::default_for(area), views[0]);
        for (idx, sv) in views.iter().copied().enumerate() {
            assert_eq!(sv.area(), area);
            assert!(!sv.label().is_empty());
            assert!(!sv.slug().is_empty());
            let next = sv.step(1);
            assert_eq!(next, views[(idx + 1) % views.len()]);
            let prev = next.step(-1);
            assert_eq!(prev, sv);
            let round = SubView::from_area_and_slug(area, sv.slug());
            assert_eq!(round, Some(sv));
        }
    }
    assert_eq!(total_subviews, 27);
}

#[test]
fn auth_state_and_commands_round_trip_through_postcard() {
    use crate::dto::AuthSessionDto;

    let unresolved = AuthState::unresolved();
    assert!(!unresolved.is_resolved());
    assert!(!unresolved.is_operator());
    assert!(!unresolved.can_access_area(Area::Ci));
    assert_eq!(unresolved.badge_label(), "CONNECTING");

    let anon = AuthState::from_session(&AuthSessionDto::default());
    assert_eq!(anon.status, AuthStatus::Anonymous);
    assert!(anon.anonymous_lockdown);
    assert!(!anon.is_operator());
    assert!(!anon.can_access_area(Area::Ci));
    assert_eq!(anon.badge_label(), "READ-ONLY");

    // Zero invite disclosure: authenticated account without bound role is denied cleanly.
    let denied = AuthState::from_session(&AuthSessionDto {
        authenticated: false,
        github_login: Some("guest-dev".into()),
        invite_bound: false,
        reason_code: Some(AuthReasonCode::AuthorizationDenied),
        ..AuthSessionDto::default()
    });
    assert_eq!(denied.status, AuthStatus::AuthorizationDenied);
    assert_eq!(
        denied.reason_code,
        Some(AuthReasonCode::AuthorizationDenied)
    );
    assert!(!denied.is_operator());
    assert!(!denied.can_access_area(Area::Platform));
    assert_eq!(denied.badge_label(), "DENIED (@guest-dev)");

    // Bound account with zero Passkeys preserves baseline public read access unless
    // anonymous_lockdown is enabled, while withholding operator/step-up privileges.
    let enroll_gate = AuthState::from_session(&AuthSessionDto {
        authenticated: true,
        github_login: Some("new-op".into()),
        invite_bound: true,
        passkey_count: 0,
        passkey_enrollment_required: true,
        baseline_role: Some("operator".into()),
        active_policies: alloc::vec!["ci:jobs:read".into()],
        ..AuthSessionDto::default()
    });
    assert_eq!(enroll_gate.status, AuthStatus::PasskeyEnrollmentRequired);
    assert!(enroll_gate.passkey_enrollment_required);
    assert!(!enroll_gate.is_operator());
    assert!(enroll_gate.can_access_area(Area::Dashboard));
    assert!(enroll_gate.can_access_area(Area::Ci));
    assert!(enroll_gate.has_policy("ci:repos.public.read"));
    assert!(!enroll_gate.has_policy("ci:jobs:read"));
    assert!(!enroll_gate.can_access_area(Area::Platform));

    let locked_gate = AuthState::from_session(&AuthSessionDto {
        authenticated: true,
        github_login: Some("new-op".into()),
        invite_bound: true,
        passkey_count: 0,
        passkey_enrollment_required: true,
        anonymous_lockdown: true,
        baseline_role: Some("operator".into()),
        ..AuthSessionDto::default()
    });
    assert_eq!(locked_gate.status, AuthStatus::PasskeyEnrollmentRequired);
    assert!(locked_gate.anonymous_lockdown);
    assert!(locked_gate.active_policies.is_empty());
    assert!(!locked_gate.can_access_area(Area::Ci));

    let op = AuthState::from_session(&AuthSessionDto {
        authenticated: true,
        github_login: Some("LMA1980".into()),
        invite_bound: true,
        passkey_count: 2,
        baseline_role: Some("operator".into()),
        role: Some("admin".into()),
        bound_roles: alloc::vec!["operator".into(), "admin".into()],
        active_policies: alloc::vec!["ci:jobs:read".into(), "mr:status:read".into()],
        ..AuthSessionDto::default()
    });
    assert_eq!(op.status, AuthStatus::Active);
    assert_eq!(op.passkey_count, 2);
    assert!(op.is_operator());
    assert!(op.has_policy("ci:jobs:read"));
    assert!(op.can_access_area(Area::Ci));
    assert!(op.can_access_area(Area::ModelRunner));
    assert!(!op.can_access_area(Area::Platform));
    assert_eq!(op.badge_label(), "@LMA1980");

    for cmd in [
        UiCommand::RedeemInvite {
            token: "inv_019a_secret".into(),
        },
        UiCommand::SetAuthSession(AuthSessionDto {
            authenticated: true,
            github_login: Some("LMA1980".into()),
            invite_bound: true,
            passkey_count: 1,
            role: Some("operator".into()),
            ..AuthSessionDto::default()
        }),
        UiCommand::RestartJob { job_id: 42 },
        UiCommand::ResumeJob { job_id: 42 },
        UiCommand::SelectJob { job_id: 42 },
        UiCommand::EnableRole {
            role_id: "operator".into(),
        },
        UiCommand::ElevateWithPasskey {
            role_id: "admin".into(),
            assertion_json: "{}".into(),
        },
        UiCommand::TriggerAbRollback {
            deployment_id: "dep-1".into(),
            note: None,
        },
    ] {
        let bytes = encode(&cmd).expect("encode cmd");
        assert_eq!(decode::<UiCommand>(&bytes), Ok(cmd));
    }
}

#[test]
fn queue_item_view_unwrapping_ansi_log_sanitization_and_paths() {
    use crate::dto::{
        paths, CiQueueJobInnerDto, CiQueueJobRecordDto, CiQueueJobSpecDto, CiQueueStageDetailsDto,
        CiQueueStageDto, CiQueueStageStatusDto,
    };

    let wrapped = CiQueueJobRecordDto {
        elapsed_secs: 26,
        wait_secs: 3,
        position: 0,
        record: Some(CiQueueJobInnerDto {
            job: CiQueueJobSpecDto {
                id: "job-1794054805-5cec9056".into(),
                repo_name: "LMA1980/mu-console".into(),
                ref_name: "refs/heads/main".into(),
                commit_sha: "5cec90567890".into(),
                event_type: "push".into(),
                queued_at: "2026-11-07T12:00:00Z".into(),
                sender: String::new(),
            },
            status: CiQueueStageStatusDto {
                state: "Running".into(),
                details: CiQueueStageDetailsDto::default(),
            },
            metrics: None,
            stages: alloc::vec![CiQueueStageDto {
                id: "fmt-check".into(),
                name: "Verify Rust Formatting".into(),
                assigned_node: Some("worker-riscv64".into()),
                threads: 6,
                tags: Vec::new(),
                toolchain: None,
                depends_on: Vec::new(),
                exclusive: false,
                skip_reason: None,
                status: CiQueueStageStatusDto {
                    state: "Completed".into(),
                    details: CiQueueStageDetailsDto {
                        duration_secs: 4,
                        exit_code: 0,
                        pid: None,
                        node_id: None,
                        error: None,
                        reason: None,
                        skip_reason: None,
                    },
                },
            }],
        }),
        ..CiQueueJobRecordDto::default()
    };
    let rec = wrapped.into_unwrapped();
    assert_eq!(rec.job.id, "job-1794054805-5cec9056");
    assert_eq!(rec.status.state, "Running");
    assert_eq!(rec.elapsed_secs, 26);
    assert_eq!(rec.wait_secs, 3);
    assert_eq!(rec.stages.len(), 1);
    assert_eq!(
        StageState::from_status_str(&rec.stages[0].status.state, 0),
        StageState::Passed
    );
    assert_eq!(StageState::Passed.label(), "PASSED");

    let ansi = "\x1b[32m   Compiling\x1b[0m mu-console v0.1.0 (/var/lib/action-runner/work/mu-console)\n\x1b[1;31merror\x1b[0m: failed on 192.0.2.15\n";
    let lines = sanitize_ansi_log_lines(ansi, 10);
    assert_eq!(lines.len(), 2);
    assert!(!lines[0].contains("\x1b"));
    assert!(lines[0].contains(".../work/mu-console"));
    assert!(lines[1].contains("192.0.###.15"));

    assert_eq!(
        paths::job_restart_id("job-1794054805-5cec9056"),
        "/api/jobs/job-1794054805-5cec9056/restart"
    );
    assert_eq!(
        paths::job_resume_id("job-1794054805-5cec9056"),
        "/api/jobs/job-1794054805-5cec9056/resume"
    );
    assert_eq!(
        paths::job_detail_id("job-1794054805-5cec9056"),
        "/api/jobs/job-1794054805-5cec9056"
    );
    assert_eq!(
        paths::job_log_id("job-1794054805-5cec9056"),
        "/api/jobs/job-1794054805-5cec9056/log"
    );
    assert_eq!(
        paths::job_obs_log_id("job-1794054805-5cec9056"),
        "/api/obs/v1/jobs/job-1794054805-5cec9056/log"
    );
    assert_eq!(DEFAULT_MAX_JOB_LOG_LINES, 10_000);
}

#[test]
fn job_id_seq_suffix_is_preserved_and_route_roundtrips_string_job_ids() {
    let base = dto::parse_job_id_str("job-1792858126-9ca1c51a");
    let seq2 = dto::parse_job_id_str("job-1792858126-9ca1c51a-2");
    let seq3 = dto::parse_job_id_str("job-1792858126-9ca1c51a-3");
    assert_ne!(base, seq2);
    assert_ne!(seq2, seq3);
    assert_ne!(base, seq3);
    assert_eq!(format_job_id(base), "9ca1c5");
    assert_eq!(format_job_id(seq2), "9ca1c5-2");
    assert_eq!(format_job_id(seq3), "9ca1c5-3");
    assert_eq!(format_job_id(29_612_437_286_333_911), "62add7");
    assert_eq!(format_job_id(104), "104");

    let r = Route::try_from_hash("#/ci/logs?job=job-1792858126-9ca1c51a-2").expect("route");
    assert_eq!(r.job, Some(seq2));
    assert_eq!(r.job_str.as_deref(), Some("job-1792858126-9ca1c51a-2"));
    assert_eq!(r.to_hash(), "#/ci/logs?job=job-1792858126-9ca1c51a-2");

    let numeric = Route::try_from_hash("#/ci/logs?job=42").expect("numeric route");
    assert_eq!(numeric.job, Some(42));
    assert_eq!(numeric.job_str, None);
    assert_eq!(numeric.to_hash(), "#/ci/logs?job=42");
}

#[test]
fn ansi_styled_log_lines_extract_semantic_tones_without_html() {
    let raw = "\x1b[32mPASS ok\x1b[0m\n[1;33mwarning: unused\x1b[0m\n\x1b[38;2;240;40;40mboom\x1b[0m\n\x1b[36m<span>safe</span>\x1b[0m\n";
    let styled = format_ansi_log_styled_lines(raw, 10, true);
    assert_eq!(styled.len(), 4);
    assert_eq!(styled[0].tone, LogTone::Success);
    assert_eq!(styled[1].tone, LogTone::Warn);
    assert!(!styled[1].text.contains("[1;33m"));
    assert_eq!(styled[2].tone, LogTone::Error);
    assert_eq!(styled[3].tone, LogTone::Info);
    assert!(!styled[3].text.contains('\x1b'));
}

#[test]
fn stage_wave_assignment_and_new_paths() {
    let mut stages = alloc::vec![
        CiJobStage {
            id: "fmt".into(),
            ..CiJobStage::default()
        },
        CiJobStage {
            id: "clippy".into(),
            depends_on: alloc::vec!["fmt".into()],
            ..CiJobStage::default()
        },
        CiJobStage {
            id: "test".into(),
            depends_on: alloc::vec!["clippy".into()],
            ..CiJobStage::default()
        },
    ];
    assign_stage_waves(&mut stages);
    assert_eq!(stages[0].wave, 0);
    assert_eq!(stages[1].wave, 1);
    assert_eq!(stages[2].wave, 2);
    assert_eq!(
        dto::paths::job_cancel_id("job-1792858126-9ca1c51a-2"),
        "/api/jobs/job-1792858126-9ca1c51a-2/cancel"
    );
    assert_eq!(
        dto::paths::obs_metrics_window("24h"),
        "/api/obs/v1/metrics/timeseries?window=24h"
    );
    assert_eq!(
        dto::paths::obs_metrics_window("bogus"),
        "/api/obs/v1/metrics/timeseries?window=1h"
    );
    assert_eq!(CiQueueFilter::ALL.len(), 6);
    assert_eq!(
        CiQueueFilter::from_slug("skipped"),
        Some(CiQueueFilter::Skipped)
    );
}

#[test]
fn raw_metric_points_aggregate_into_series_alongside_preaggregated_rows() {
    use crate::dto::{MetricSeriesDto, RawMetricPointDto};

    let raw_points = alloc::vec![
        RawMetricPointDto {
            timestamp_ns: 1_700_000_002_000_000_000,
            service: "muobserve-collector".into(),
            node_id: "worker-riscv64".into(),
            metric_name: "host.psi.memory.some_avg60".into(),
            metric_unit: "%".into(),
            value_f64: 0.42,
            arch: "riscv64".into(),
            cpu_cluster: "X100".into(),
            vlen_bits: 256,
            ..RawMetricPointDto::default()
        },
        RawMetricPointDto {
            timestamp_ns: 1_700_000_001_000_000_000,
            service: "muobserve-collector".into(),
            node_id: "worker-riscv64".into(),
            metric_name: "host.psi.memory.some_avg60".into(),
            metric_unit: "%".into(),
            value_f64: 0.18,
            arch: "riscv64".into(),
            cpu_cluster: "X100".into(),
            vlen_bits: 256,
            ..RawMetricPointDto::default()
        },
        RawMetricPointDto {
            timestamp_ns: 1_700_000_003_000_000_000,
            service: "muobserve-collector".into(),
            node_id: "node-a".into(),
            metric_name: "host.load1".into(),
            metric_unit: String::new(),
            value_f64: 1.75,
            arch: "x86_64".into(),
            cpu_cluster: "unknown".into(),
            vlen_bits: 0,
            ..RawMetricPointDto::default()
        },
        RawMetricPointDto {
            service: "k3-kernels-rvv".into(),
            hardware_class: "Cluster 1 A100 (VLEN=1024)".into(),
            rps: 118,
            error_rate_bp: 0,
            p50_ms: 11,
            p95_ms: 14,
            p99_ms: 17,
            exemplar_trace_id: "tr-obs-p99-07".into(),
            samples: alloc::vec![11, 14, 17],
            ..RawMetricPointDto::default()
        },
    ];

    let series = RawMetricPointDto::aggregate_into_series(&raw_points);
    assert_eq!(series.len(), 3);

    // Pre-aggregated series is preserved first.
    assert_eq!(
        series[0],
        MetricSeriesDto {
            service: "k3-kernels-rvv".into(),
            hardware_class: "Cluster 1 A100 (VLEN=1024)".into(),
            rps: 118,
            error_rate_bp: 0,
            p50_ms: 11,
            p95_ms: 14,
            p99_ms: 17,
            exemplar_trace_id: "tr-obs-p99-07".into(),
            samples: alloc::vec![11, 14, 17],
        }
    );

    // Raw points for host.psi.memory.some_avg60 sorted by timestamp_ns and scaled by 100.
    assert_eq!(
        series[1].service,
        "muobserve-collector · host.psi.memory.some_avg60 (%)"
    );
    assert_eq!(
        series[1].hardware_class,
        "worker-riscv64 · riscv64 · X100 · rvv-256"
    );
    assert_eq!(series[1].rps, 2);
    assert_eq!(series[1].samples, alloc::vec![18, 42]);
    assert_eq!(series[1].p50_ms, 42);
    assert_eq!(series[1].p95_ms, 42);
    assert_eq!(series[1].p99_ms, 42);

    // Raw points for host.load1 with unknown cpu_cluster omitted.
    assert_eq!(series[2].service, "muobserve-collector · host.load1");
    assert_eq!(series[2].hardware_class, "node-a · x86_64");
    assert_eq!(series[2].rps, 1);
    assert_eq!(series[2].samples, alloc::vec![175]);
    assert_eq!(series[2].p50_ms, 175);
}

#[test]
fn test_ingress_subview_dtos_and_paths() {
    use crate::dto::{
        paths, IngressOverviewDto, IngressRouteDto, IngressUpstreamDto, TlsHealthDto,
    };
    use crate::model::{Area, ObserveSubView, SubView};

    assert_eq!(ObserveSubView::ALL.len(), 7);
    assert_eq!(ObserveSubView::ALL[6], ObserveSubView::Ingress);
    assert_eq!(
        SubView::Observability(ObserveSubView::Ingress).slug(),
        "ingress"
    );
    assert_eq!(
        SubView::Observability(ObserveSubView::Ingress).label(),
        "Ingress & Edge"
    );

    let all_obs = SubView::all_for(Area::Observability);
    assert_eq!(all_obs.len(), 7);
    assert_eq!(all_obs[6], SubView::Observability(ObserveSubView::Ingress));

    assert_eq!(paths::OBS_EVENTS, "/api/obs/v1/events");
    assert_eq!(paths::OBS_INGRESS_OVERVIEW, "/api/obs/v1/ingress/overview");
    assert_eq!(paths::OBS_INGRESS_ROUTES, "/api/obs/v1/ingress/routes");
    assert_eq!(
        paths::OBS_INGRESS_UPSTREAMS,
        "/api/obs/v1/ingress/upstreams"
    );
    assert_eq!(
        paths::obs_logs_query("panic", 50),
        "/api/obs/v1/logs?q=panic&limit=50"
    );

    let route = IngressRouteDto {
        route_id: "route-api-ci".into(),
        path_prefix: "/api/ci/".into(),
        upstream_url: "http://192.0.2.10:8000/api/".into(),
        service_name: "actionrunner-controller".into(),
        strip_prefix: true,
        auth_required: false,
        request_count: 1420,
        request_rate_rps: 42.5,
        error_rate_pct: 0.2,
        p95_latency_ms: 18.4,
    };
    let upstream = IngressUpstreamDto {
        upstream_id: "upstream-ci-controller".into(),
        target_url: "http://192.0.2.10:8000".into(),
        service_name: "actionrunner-controller".into(),
        health_state: "HEALTHY".into(),
        latency_ms: 4.2,
        success_rate_pct: 99.8,
        active_connections: 5,
        last_check_ms: 1_700_000_000_000,
    };
    let tls = TlsHealthDto {
        domain: "console.k3.internal".into(),
        certificate_issuer: "step-ca intermediate".into(),
        valid_until_epoch_ms: 1_705_000_000_000,
        days_remaining: 58,
        alpn_protocols: alloc::vec!["h2".into(), "http/1.1".into()],
        ocsp_stapling: true,
        mutual_tls: true,
    };
    let overview = IngressOverviewDto {
        routes: alloc::vec![route.clone()],
        upstreams: alloc::vec![upstream.clone()],
        tls_health: Some(tls.clone()),
    };

    assert_eq!(route, route.clone());
    assert_eq!(upstream, upstream.clone());
    assert_eq!(tls, tls.clone());
    assert_eq!(overview, overview.clone());
}

#[test]
fn test_obs_logs_query_encoding() {
    let q = "service:checkout & error*";
    let path = crate::dto::paths::obs_logs_query(q, 100);
    assert_eq!(
        path,
        "/api/obs/v1/logs?q=service%3Acheckout%20%26%20error%2A&limit=100"
    );
}

#[test]
fn test_causal_rca_problem_dto_and_slo_problem() {
    let dto = crate::dto::ProblemDto {
        problem_id: "PROB-001".into(),
        title: "Latency regression in order-svc".into(),
        category: ProblemCategory::LatencyRegression,
        severity: "critical".into(),
        burn_rate_bp: 450,
        impacted_entity: "order-svc".into(),
        root_cause_trace_id: "trace-xyz".into(),
        active: true,
        status: "active".into(),
        causal_chain: alloc::vec![
            "api-gateway".into(),
            "order-svc".into(),
            "payment-db".into()
        ],
        confidence_score: 0.94,
        root_cause_service: "payment-db".into(),
        root_cause_span_id: Some("span-123".into()),
        root_cause_error_message: Some("Connection pool exhausted".into()),
        summary: "Database pool exhausted causing 500x latency spike".into(),
        affected_services: alloc::vec!["order-svc".into(), "checkout-svc".into()],
        ai_diagnosis: Some("Root-cause analysis isolated payment-db connection timeout.".into()),
    };

    assert_eq!(dto.root_cause_service, "payment-db");
    assert_eq!(dto.confidence_score, 0.94);
    assert_eq!(dto.causal_chain.len(), 3);

    let view = SloProblem {
        problem_id: dto.problem_id.clone(),
        title: dto.title.clone(),
        category: dto.category,
        severity: dto.severity.clone(),
        burn_rate_bp: dto.burn_rate_bp,
        impacted_entity: dto.impacted_entity.clone(),
        root_cause_trace_id: dto.root_cause_trace_id.clone(),
        active: dto.active,
        causal_chain: dto.causal_chain.clone(),
        confidence_score: (dto.confidence_score * 100.0).round() as u32,
        root_cause_service: dto.root_cause_service.clone(),
        root_cause_span_id: dto.root_cause_span_id.clone(),
        root_cause_error_message: dto.root_cause_error_message.clone(),
        summary: dto.summary.clone(),
        affected_services: dto.affected_services.clone(),
        ai_diagnosis: dto.ai_diagnosis.clone(),
    };
    assert_eq!(view.confidence_score, 94);
    assert_eq!(view.root_cause_service, "payment-db");

    let serialized = postcard::to_allocvec(&view).expect("serialize view");
    let deserialized: SloProblem = postcard::from_bytes(&serialized).expect("deserialize view");
    assert_eq!(deserialized, view);
}

#[test]
fn protocol_v6_routes_legacy_aliases_and_all_eight_areas() {
    assert_eq!(Area::ALL.len(), 8);
    assert_eq!(Area::Platform.slug(), "platform");
    assert_eq!(Area::AbDeploy.slug(), "ab-deploy");
    assert_eq!(Area::Repository.slug(), "registry");
    assert_eq!(Area::Repository.label(), "Registry");
    assert_eq!(Area::Repository.short_label(), "REG");
    assert_eq!(Area::ModelRunner.slug(), "model-runner");
    assert_eq!(Area::ModelRunner.label(), "Model Runner");
    assert_eq!(Area::ModelRunner.short_label(), "MR");
    assert_eq!(SubsystemId::Repository.as_str(), "repository");
    assert_eq!(Area::from_slug("ab"), Some(Area::AbDeploy));
    assert_eq!(Area::from_slug("repository"), Some(Area::Repository));
    assert_eq!(Area::from_slug("registry"), Some(Area::Repository));
    assert_eq!(Area::from_slug("reg"), Some(Area::Repository));
    assert_eq!(Area::from_slug("mr"), Some(Area::ModelRunner));

    // Every Area maps bijectively to a unique SubsystemId.
    let mut subsystems: Vec<SubsystemId> = Area::ALL.iter().map(|a| a.subsystem()).collect();
    subsystems.sort();
    subsystems.dedup();
    assert_eq!(subsystems.len(), 8);

    // Canonical v6 round-trip.
    for area in Area::ALL {
        for sv in SubView::all_for(area) {
            let route = Route::for_subview(*sv);
            let hash = route.to_hash();
            let parsed = Route::try_from_hash(&hash).expect("canonical route parses");
            assert_eq!(parsed, route);
        }
    }

    // Legacy hash routes rewrite cleanly into Protocol v6 targets.
    assert_eq!(
        Route::try_from_hash("#/iam").expect("iam").subview,
        SubView::Platform(PlatformSubView::Maintenance)
    );
    assert_eq!(
        Route::try_from_hash("#/iam/users")
            .expect("iam users")
            .subview,
        SubView::Platform(PlatformSubView::UsersAndInvites)
    );
    assert_eq!(
        Route::try_from_hash("#/fleet").expect("fleet").subview,
        SubView::Ci(CiSubView::WorkerNodes)
    );
    assert_eq!(
        Route::try_from_hash("#/fleet/sandboxes")
            .expect("fleet sandboxes")
            .subview,
        SubView::Ci(CiSubView::SandboxProfiles)
    );
    assert_eq!(
        Route::try_from_hash("#/cd/gate").expect("cd gate").subview,
        SubView::AbDeploy(AbDeploySubView::IntegrationGate)
    );
    assert_eq!(
        Route::try_from_hash("#/cd/deployments")
            .expect("cd deployments")
            .subview,
        SubView::AbDeploy(AbDeploySubView::DeploymentsSlots)
    );
    assert_eq!(
        Route::try_from_hash("#/cd/leases")
            .expect("cd leases")
            .subview,
        SubView::AbDeploy(AbDeploySubView::ActiveLeases)
    );
    assert_eq!(
        Route::try_from_hash("#/registry")
            .expect("registry")
            .subview,
        SubView::Repository(RepositorySubView::Packages)
    );
    assert_eq!(
        Route::try_from_hash("#/repository")
            .expect("repository")
            .subview,
        SubView::Repository(RepositorySubView::Packages)
    );
    assert_eq!(
        Route::try_from_hash("#/repository/canaries")
            .expect("repository canaries")
            .subview,
        SubView::Repository(RepositorySubView::CanaryTaints)
    );
    assert_eq!(
        Route::try_from_hash("#/reg/cas").expect("reg cas").subview,
        SubView::Repository(RepositorySubView::CasHealth)
    );
    assert_eq!(
        Route::for_subview(SubView::Repository(RepositorySubView::Packages)).to_hash(),
        "#/registry/packages"
    );
    assert_eq!(
        Route::try_from_hash("#/observe").expect("observe").subview,
        SubView::Observability(ObservabilitySubView::Smartscape)
    );
    assert!(Route::try_from_hash("#/unknown/view").is_none());
}

#[test]
fn protocol_v6_skins_dialogs_leases_and_header_budget() {
    assert_eq!(ConsoleSkin::default(), ConsoleSkin::Html);
    assert_eq!(
        ConsoleSkin::ALL,
        [ConsoleSkin::Html, ConsoleSkin::Wireframe]
    );
    assert_eq!(ViewModel::default().max_active_roles_header_chars, 120);

    let guiding = DialogModel::PasskeyEnrollmentGate(PasskeyEnrollmentGateModel {
        github_login: "alice".into(),
        passkey_count: 0,
        reason_code: Some(AuthReasonCode::PasskeyEnrollmentRequired),
    });
    assert!(guiding.is_dismissible());
    assert_eq!(guiding.kind(), "passkey-enrollment-gate");

    let profile = DialogModel::UserProfile(UserProfileDialogModel::default());
    assert!(profile.is_dismissible());
    assert_eq!(profile.kind(), "user-profile");

    let confirm = DialogModel::RiskConfirm(RiskConfirmDialogModel {
        action: RiskConfirmAction::TriggerAbRollback {
            deployment_id: "dep-9".into(),
            repo: RepoId::new("LMA1980", "sample"),
            target_node: "node-a".into(),
            current_slot: Slot::B,
            restore_slot: Slot::A,
            note: Some("canary spike".into()),
        },
        confirmation_phrase: Some("dep-9".into()),
        typed_confirmation: String::new(),
    });
    assert!(confirm.is_dismissible());
    assert_eq!(confirm.kind(), "risk-confirm");

    let mut lease = RoleLeaseView {
        role_id: "admin".into(),
        activated_at_ms: 1_000,
        last_activity_at_ms: 1_000,
        hard_expires_at_ms: 91_000,
        idle_expires_at_ms: 31_000,
        hard_ttl_secs: 90,
        idle_ttl_secs: 30,
        seconds_remaining: 90,
        idle_timer: 30,
        ..RoleLeaseView::default()
    };
    assert!(lease.tick_at(16_000));
    assert_eq!(
        RoleLeaseView::format_mm_ss(lease.seconds_remaining),
        "01:15"
    );
    assert_eq!(RoleLeaseView::format_mm_ss(lease.idle_timer), "00:15");
    assert!(!lease.tick_at(31_000));
    assert!(lease.is_expired());
    assert_eq!(RoleLeaseView::format_mm_ss(lease.idle_timer), "00:00");

    // Super-operator renewable lease computes can_renew strictly in final 2m when renewals remain.
    let mut super_lease = RoleLeaseView {
        role_id: "super-operator".into(),
        activated_at_ms: 0,
        last_activity_at_ms: 779_000,
        hard_expires_at_ms: 900_000,
        idle_expires_at_ms: 899_000,
        hard_ttl_secs: 900,
        idle_ttl_secs: 120,
        renew_window_secs: 120,
        renew_extend_secs: 900,
        max_renewals: 1,
        renewals_used: 0,
        ..RoleLeaseView::default()
    };
    assert!(super_lease.tick_at(779_000));
    assert!(!super_lease.can_renew);
    assert!(super_lease.tick_at(780_000));
    assert!(super_lease.can_renew);
    super_lease.renewals_used = 1;
    super_lease.hard_expires_at_ms = 1_800_000;
    assert!(super_lease.tick_at(780_000));
    assert!(!super_lease.can_renew);

    let session = crate::dto::AuthSessionDto {
        authenticated: true,
        github_login: Some("LMA1980".into()),
        invite_bound: true,
        passkey_count: 1,
        baseline_role: Some("operator".into()),
        bound_roles: alloc::vec!["operator".into(), "super-operator".into()],
        bound_role_specs: alloc::vec![RoleSpecDto {
            id: "super-operator".into(),
            display_name: Some("Super Operator".into()),
            description: "All-access Passkey role".into(),
            activation: RoleActivationDto::super_operator(),
            step_up: StepUpRequirement::Passkey,
        }],
        leases: alloc::vec![super_lease],
        ..crate::dto::AuthSessionDto::default()
    };
    let auth_state = AuthState::from_session(&session);
    let descriptors = auth_state.session_role_descriptors();
    assert_eq!(descriptors.len(), 2);
    assert!(descriptors
        .iter()
        .any(|d| d.role_id == "super-operator" && d.activation.max_renewals == 1));
}

#[test]
fn protocol_v6_mu_auth_mirrors_health_cd_mr_and_paths() {
    use crate::dto::{
        paths, AuditActivityEntryDto, CiQueueJobSpecDto, CiQueueStageDetailsDto, CiQueueStageDto,
        CiQueueStageStatusDto, PolicyDto, SubsystemStatusEntryDto,
    };

    // RoleActivation variants + mu-auth type aliases round-trip through postcard.
    let role: RoleSpec = RoleSpecDto {
        id: "release-eng".into(),
        display_name: Some("Release Engineer".into()),
        description: "Operates CD & A/B rollbacks".into(),
        activation: RoleActivationDto::timed(1_800, 900),
        step_up: StepUpRequirement::Passkey,
    };
    assert_eq!(role.effective_display_name(), "Release Engineer");
    let raw_role = postcard::to_allocvec(&role).expect("serialize role");
    let decoded_role: RoleSpec = postcard::from_bytes(&raw_role).expect("decode role");
    assert_eq!(decoded_role, role);

    let folio: PolicyFolio = PolicyFolioDto {
        id: "folio:ops:cd".into(),
        display_name: "CD Operations".into(),
        description: String::new(),
        origin: FolioOrigin::Operator,
        owner_subsystem: None,
        includes: alloc::vec!["folio:cd:read".into()],
        policies: alloc::vec!["cd:runs:read".into(), "ab:deploy:rollback".into()],
    };
    let mut index = RoleFolioIndex::default();
    index
        .role_folios
        .insert("release-eng".into(), alloc::vec![folio.id.clone()]);
    let snap = PlatformSnapshotDto {
        subsystems: Vec::new(),
        users: Vec::new(),
        invites: Vec::new(),
        roles: alloc::vec![role],
        folios: alloc::vec![folio],
        policies: alloc::vec![PolicyDto {
            id: "cd:runs:read".into(),
            subsystem: SubsystemId::Cd,
            description: "Read CD pipeline runs".into(),
        }],
        role_folio_index: index,
        recent_activity: alloc::vec![AuditActivityEntryDto {
            timestamp_ms: 1_700_000_000_000,
            actor: "alice".into(),
            action: "role.elevate".into(),
            target: Some("release-eng".into()),
            outcome: "ok".into(),
        }],
    };
    let raw_snap = postcard::to_allocvec(&snap).expect("serialize platform snapshot");
    let decoded_snap: PlatformSnapshotDto =
        postcard::from_bytes(&raw_snap).expect("decode platform snapshot");
    assert_eq!(decoded_snap, snap);

    // 7-subsystem health aggregation + overall status rollup.
    let entries = [
        SubsystemStatusEntryDto {
            subsystem: SubsystemId::Ci,
            effective_status: SubsystemStatus::Live,
            probe_status: SubsystemStatus::Live,
            updated_at_ms: 10,
            ..SubsystemStatusEntryDto::default()
        },
        SubsystemStatusEntryDto {
            subsystem: SubsystemId::Cd,
            effective_status: SubsystemStatus::InMaintenance,
            probe_status: SubsystemStatus::Live,
            mode: MaintenanceMode::Manual(SubsystemStatus::InMaintenance),
            summary: "upgrade".into(),
            updated_at_ms: 25,
            ..SubsystemStatusEntryDto::default()
        },
    ];
    let health = SubsystemHealthSummary::from_entries(&entries);
    assert_eq!(health.entries().len(), 7);
    assert_eq!(health.ci.status, SubsystemStatus::Live);
    assert_eq!(health.cd.status, SubsystemStatus::InMaintenance);
    assert_eq!(health.updated_at_ms, 25);
    assert_eq!(health.overall_status(), SubsystemStatus::PartialMaintenance);

    // Structured stage skip_reason precedence.
    let spec = CiQueueJobSpecDto::default();
    assert_eq!(spec.id, "");
    let skipped = CiQueueStageDto {
        id: "rvv-mat".into(),
        name: "A100 Matrix Bench".into(),
        skip_reason: None,
        status: CiQueueStageStatusDto {
            state: "Skipped".into(),
            details: CiQueueStageDetailsDto {
                skip_reason: Some(SkipReason::NoCapableWorkerNode {
                    capability: Some("kva23".into()),
                }),
                ..CiQueueStageDetailsDto::default()
            },
        },
        ..CiQueueStageDto::default()
    };
    assert_eq!(
        skipped.effective_skip_reason(),
        Some(&SkipReason::NoCapableWorkerNode {
            capability: Some("kva23".into())
        })
    );

    // Ecosystem-agnostic CD runs & ModelRunner DTO round-trip.
    for eco in [
        CdEcosystem::Cargo,
        CdEcosystem::DotNet,
        CdEcosystem::Maven,
        CdEcosystem::Custom("python".into()),
    ] {
        let run = CdRunDto {
            run_id: format!("run-{}", eco.as_str()),
            ecosystem: eco.clone(),
            repo: RepoId::new("LMA1980", "sample"),
            state: CdRunState::Running,
            ..CdRunDto::default()
        };
        let bytes = postcard::to_allocvec(&run).expect("serialize cd run");
        let back: CdRunDto = postcard::from_bytes(&bytes).expect("decode cd run");
        assert_eq!(back, run);
    }

    assert_eq!(paths::CD_RUNS, "/api/cd/runs");
    assert_eq!(
        paths::cd_runs("LMA1980", "mu-console", Some("cargo"), 25),
        "/api/cd/runs?repo=LMA1980%2Fmu-console&ecosystem=cargo&limit=25"
    );
    assert_eq!(
        paths::ab_rollback("dep-1"),
        "/api/cd/deployments/dep-1/rollback"
    );
    assert_eq!(paths::MR_STATUS, "/api/mr/v1/status");
    assert_eq!(paths::MR_CONNECTION, "/api/mr/v1/connection");
    assert_eq!(
        paths::subsystem_maintenance(SubsystemId::ModelRunner),
        "/api/obs/v1/status/subsystems/model_runner/maintenance"
    );
    assert_eq!(paths::AUTH_PROFILE, "/api/auth/profile");
    assert_eq!(paths::AUTH_ROLE_LOCK, "/api/auth/roles/lock");
}

#[test]
fn registry_canonical_slug_label_and_model_runner_label() {
    use core::str::FromStr;

    assert_eq!(Area::Repository.label(), "Registry");
    assert_eq!(Area::Repository.slug(), "registry");
    assert_eq!(Area::Repository.short_label(), "REG");
    assert_eq!(Area::Repository.subsystem(), SubsystemId::Repository);
    assert_eq!(SubsystemId::Repository.as_str(), "repository");
    assert_eq!(
        SubsystemId::from_str("repository"),
        Ok(SubsystemId::Repository)
    );
    assert_eq!(SubsystemId::from_str("reg"), Ok(SubsystemId::Repository));

    assert_eq!(Area::ModelRunner.label(), "Model Runner");
    assert_eq!(Area::ModelRunner.slug(), "model-runner");
    assert_eq!(Area::ModelRunner.short_label(), "MR");
    assert_eq!(Area::from_slug("model-runner"), Some(Area::ModelRunner));
    assert_eq!(Area::from_slug("model_runner"), Some(Area::ModelRunner));

    for alias in ["repository", "registry", "reg", "REGISTRY", " reg "] {
        assert_eq!(Area::from_slug(alias), Some(Area::Repository));
    }
    assert_eq!(
        Route::from_hash("#/repository").to_hash(),
        "#/registry/packages"
    );
    assert_eq!(
        Route::from_hash("#/repository/canaries?repo=LMA1980/MuRegist").to_hash(),
        "#/registry/canaries?repo=LMA1980/MuRegist"
    );

    let area_frame = postcard::to_allocvec(&Area::Repository).expect("serialize area");
    let decoded_area: Area = postcard::from_bytes(&area_frame).expect("decode area");
    assert_eq!(decoded_area, Area::Repository);
}

#[test]
fn session_role_descriptors_catalog_dormant_badges_and_dialog_feedback() {
    use crate::dto::AuthSessionDto;

    let op_spec = RoleSpecDto {
        id: "operator".into(),
        display_name: Some("Baseline Operator".into()),
        description: "Baseline read access".into(),
        activation: RoleActivationDto::pinned_baseline(),
        step_up: StepUpRequirement::None,
    };
    let ci_spec = RoleSpecDto {
        id: "ci-operator".into(),
        display_name: Some("CI Operator".into()),
        description: "Elective CI queue controls".into(),
        activation: RoleActivationDto::elective(),
        step_up: StepUpRequirement::None,
    };
    let plat_spec = RoleSpecDto {
        id: "platform-admin".into(),
        display_name: Some("Platform Administrator".into()),
        description: "Timed Passkey platform administration".into(),
        activation: RoleActivationDto::timed(900, 300),
        step_up: StepUpRequirement::Passkey,
    };
    let super_spec = RoleSpecDto {
        id: "super-operator".into(),
        display_name: Some("Super Operator".into()),
        description: "All-access Passkey role".into(),
        activation: RoleActivationDto::super_operator(),
        step_up: StepUpRequirement::Passkey,
    };

    let session = AuthSessionDto {
        authenticated: true,
        github_login: Some("LMA1980".into()),
        invite_bound: true,
        passkey_count: 1,
        baseline_role: Some("operator".into()),
        bound_roles: alloc::vec![
            "operator".into(),
            "ci-operator".into(),
            "super-operator".into(),
        ],
        bound_role_specs: alloc::vec![op_spec.clone(), ci_spec.clone(), super_spec.clone()],
        catalog_role_specs: alloc::vec![
            op_spec.clone(),
            ci_spec.clone(),
            plat_spec.clone(),
            super_spec.clone(),
        ],
        active_roles: alloc::vec![op_spec.clone()],
        ..AuthSessionDto::default()
    };

    let mut auth = AuthState::from_session(&session);
    assert_eq!(auth.catalog_role_specs.len(), 4);

    let descriptors = auth.session_role_descriptors();
    assert_eq!(descriptors.len(), 4);
    assert_eq!(descriptors[0].role_id, "operator");
    assert!(descriptors[0].active);
    assert!(!descriptors[0].unassigned);
    assert_eq!(descriptors[1].role_id, "ci-operator");
    assert!(!descriptors[1].active);
    assert!(!descriptors[1].unassigned);
    assert_eq!(descriptors[2].role_id, "super-operator");
    assert!(!descriptors[2].active);
    assert!(!descriptors[2].unassigned);
    assert_eq!(descriptors[3].role_id, "platform-admin");
    assert!(!descriptors[3].active);
    assert!(descriptors[3].unassigned);
    assert!(!descriptors[3].step_up_verified);
    assert!(descriptors[3].lease.is_none());

    let dormant = auth.dormant_role_badges();
    assert_eq!(dormant.len(), 2);
    assert_eq!(dormant[0].role_id, "ci-operator");
    assert_eq!(dormant[0].effective_label(), "CI Operator");
    assert!(dormant[0].lease.is_none());
    assert_eq!(dormant[1].role_id, "super-operator");
    assert_eq!(dormant[1].effective_label(), "Super Operator");
    assert!(dormant[1].lease.is_none());

    // Activating super-operator moves it out of dormant_role_badges and marks step_up_verified.
    let super_lease = RoleLeaseView {
        role_id: "super-operator".into(),
        display_name: Some("Super Operator".into()),
        seconds_remaining: 840,
        idle_timer: 120,
        hard_ttl_secs: 900,
        idle_ttl_secs: 120,
        ..RoleLeaseView::default()
    };
    auth.active_roles.push(RoleBadgeView {
        role_id: "super-operator".into(),
        display_name: Some("Super Operator".into()),
        activation: RoleActivationDto::super_operator(),
        lease: Some(super_lease.clone()),
    });
    auth.leases.push(super_lease);

    let active_descriptors = auth.session_role_descriptors();
    let super_desc = active_descriptors
        .iter()
        .find(|d| d.role_id == "super-operator")
        .expect("super-operator descriptor");
    assert!(super_desc.active);
    assert!(super_desc.step_up_verified);
    assert!(!super_desc.unassigned);

    let remaining_dormant = auth.dormant_role_badges();
    assert_eq!(remaining_dormant.len(), 1);
    assert_eq!(remaining_dormant[0].role_id, "ci-operator");

    // Fallback when bound_role_specs is omitted pulls metadata from catalog_role_specs.
    let legacy_auth = AuthState::from_session(&AuthSessionDto {
        authenticated: true,
        github_login: Some("LMA1980".into()),
        invite_bound: true,
        passkey_count: 1,
        baseline_role: Some("operator".into()),
        bound_roles: alloc::vec!["operator".into(), "ci-operator".into()],
        catalog_role_specs: alloc::vec![op_spec, ci_spec, plat_spec],
        active_roles: Vec::new(),
        ..AuthSessionDto::default()
    });
    let legacy_descs = legacy_auth.session_role_descriptors();
    assert_eq!(legacy_descs.len(), 3);
    assert!(!legacy_descs[1].unassigned);
    assert_eq!(legacy_descs[1].display_name.as_deref(), Some("CI Operator"));
    assert!(legacy_descs[2].unassigned);
    assert_eq!(legacy_descs[2].role_id, "platform-admin");
    assert_eq!(legacy_auth.dormant_role_badges().len(), 1);

    // Unauthenticated sessions do not leak catalog roles.
    let anon = AuthState::from_session(&AuthSessionDto {
        catalog_role_specs: alloc::vec![super_spec],
        ..AuthSessionDto::default()
    });
    assert!(anon.catalog_role_specs.is_empty());
    assert!(anon.session_role_descriptors().is_empty());
    assert!(anon.dormant_role_badges().is_empty());

    // Round-trip SessionRolesDialogModel with error_message and AuthState via postcard + Delta.
    let dlg_cmd = UiCommand::OpenDialog(DialogModel::SessionRoles(SessionRolesDialogModel {
        github_login: "LMA1980".into(),
        roles: active_descriptors,
        lock_all_enabled: true,
        error_message: Some("Passkey assertion cancelled".into()),
    }));
    let encoded_cmd = encode(&dlg_cmd).expect("encode dialog");
    assert_eq!(decode::<UiCommand>(&encoded_cmd), Ok(dlg_cmd));

    let old_vm = ViewModel::default();
    let new_vm = ViewModel {
        auth: auth.clone(),
        ..ViewModel::default()
    };
    let delta = diff(&old_vm, &new_vm);
    let mut patched = old_vm;
    apply_all(&mut patched, &delta);
    assert_eq!(patched.auth, auth);
}

#[test]
fn protocol_v9_obs_log_window_pagination_and_route_hash_encoding() {
    use crate::dto::paths;
    const { assert!(PROTOCOL_VERSION >= 9) };

    // Percent-encoding round-trip for filter, branch, trace_id on Observability (not repo-scoped)
    let mut obs_route = Route::for_subview(SubView::Observability(ObservabilitySubView::Logs));
    obs_route.filter = Some("muregist error & rate>10 #1?a=b".into());
    obs_route.branch = Some("feat/obs logs".into());
    obs_route.trace_id = Some("tr:99".into());
    let encoded_obs = obs_route.to_hash();
    assert_eq!(
        encoded_obs,
        "#/observability/logs?branch=feat/obs%20logs&trace=tr%3A99&filter=muregist%20error%20%26%20rate%3E10%20%231%3Fa%3Db"
    );
    assert_eq!(Route::try_from_hash(&encoded_obs), Some(obs_route));

    // Percent-encoding round-trip including repo & submodule on repo-scoped Area::Ci
    let mut ci_route = Route::for_subview(SubView::Ci(CiSubView::QueueLogs));
    ci_route.repo = Some(RepoId::new("LMA1980", "mu-console"));
    ci_route.submodule = Some(SubmoduleId {
        path: "code/data".into(),
    });
    ci_route.branch = Some("feat/obs logs".into());
    ci_route.filter = Some("muregist error & rate>10 #1?a=b".into());
    let encoded_ci = ci_route.to_hash();
    assert_eq!(
        encoded_ci,
        "#/ci/logs?repo=LMA1980/mu-console&submodule=code/data&branch=feat/obs%20logs&filter=muregist%20error%20%26%20rate%3E10%20%231%3Fa%3Db"
    );
    assert_eq!(Route::try_from_hash(&encoded_ci), Some(ci_route));

    // Paginated log endpoint builders
    assert_eq!(
        paths::obs_logs_page(None, 200),
        "/api/obs/v1/logs?limit=200"
    );
    assert_eq!(
        paths::obs_logs_page(Some("1700000000000:4:99"), 200),
        "/api/obs/v1/logs?limit=200&before=1700000000000%3A4%3A99"
    );
    assert_eq!(
        paths::obs_logs_query_page("muregist err", Some("1700:1:2"), 200),
        "/api/obs/v1/logs?q=muregist%20err&limit=200&before=1700%3A1%3A2"
    );
    assert_eq!(
        paths::obs_logs_query_page("muregist", None, 200),
        "/api/obs/v1/logs?q=muregist&limit=200"
    );

    // ObsLogWindowMeta + new UiCommands postcard round-trip + Delta::Observe
    for cmd in [
        UiCommand::LoadOlderObsLogs,
        UiCommand::LoadNewerObsLogs,
        UiCommand::JumpToLatestObsLogs,
    ] {
        let bytes = encode(&cmd).expect("encode log cmd");
        assert_eq!(decode::<UiCommand>(&bytes), Ok(cmd));
    }

    let old_vm = ViewModel::default();
    let mut new_vm = ViewModel::default();
    new_vm.observe.log_window = ObsLogWindowMeta {
        window_start_index: 200,
        cached_total: 1_200,
        total_matched: Some(18_420),
        has_older: true,
        has_newer: true,
        loading_older: false,
        loading_newer: false,
        search_active: false,
        pending_live_count: 3,
        active_service: None,
        active_severity: None,
    };
    let deltas = diff(&old_vm, &new_vm);
    let mut patched = old_vm;
    apply_all(&mut patched, &deltas);
    assert_eq!(patched.observe.log_window, new_vm.observe.log_window);
}

#[test]
fn protocol_v10_worker_config_preferred_repo_round_trip() {
    const { assert!(PROTOCOL_VERSION >= 10) };

    let cfg = WorkerConfig::from_query("?api=/edge", "https://console.example.org")
        .with_preferred_repo(Some("LMA1980/mu-console@code/data"));
    let cmd = UiCommand::Configure(cfg.clone());
    let frame = encode(&cmd).expect("encode configure with preferred_repo");
    assert_eq!(peek_version(&frame), Ok(PROTOCOL_VERSION));
    assert_eq!(decode::<UiCommand>(&frame), Ok(cmd));
    assert_eq!(
        cfg.preferred_repo,
        Some(Selection {
            repo: RepoId::new("LMA1980", "mu-console"),
            submodule: Some(SubmoduleId {
                path: "code/data".into(),
            }),
        })
    );

    let without_pref =
        WorkerConfig::from_query("?scenario=node-lost", "https://console.example.org")
            .with_preferred_repo(Some("malformed"));
    assert_eq!(without_pref.preferred_repo, None);
    let frame_none = encode(&UiCommand::Configure(without_pref.clone())).expect("encode");
    assert_eq!(
        decode::<UiCommand>(&frame_none),
        Ok(UiCommand::Configure(without_pref))
    );
}

#[test]
fn protocol_v11_area_repo_scoping_and_ab_application_selector() {
    use crate::dto::paths;
    const { assert!(PROTOCOL_VERSION >= 11) };

    // Area::is_repo_scoped strictly true for Ci, Cd, Repository
    assert!(Area::Ci.is_repo_scoped());
    assert!(Area::Cd.is_repo_scoped());
    assert!(Area::Repository.is_repo_scoped());
    assert!(!Area::Dashboard.is_repo_scoped());
    assert!(!Area::AbDeploy.is_repo_scoped());
    assert!(!Area::Observability.is_repo_scoped());
    assert!(!Area::ModelRunner.is_repo_scoped());
    assert!(!Area::Platform.is_repo_scoped());

    // Route::to_hash and Route::try_from_hash omit/clear repo and submodule on non-repo-scoped areas
    for area in Area::ALL {
        let mut route = Route::for_area(area);
        route.repo = Some(RepoId::new("LMA1980", "mu-console"));
        route.submodule = Some(SubmoduleId {
            path: "code/ui".into(),
        });
        route.filter = Some("active".into());
        let hash = route.to_hash();
        if area.is_repo_scoped() {
            assert!(hash.contains("repo=LMA1980/mu-console"), "{area:?}: {hash}");
            assert!(hash.contains("submodule=code/ui"), "{area:?}: {hash}");
            let parsed = Route::try_from_hash(&hash).expect("repo-scoped route parses");
            assert_eq!(parsed.repo, route.repo);
            assert_eq!(parsed.submodule, route.submodule);
            assert_eq!(parsed.filter, route.filter);
        } else {
            assert!(!hash.contains("repo="), "{area:?}: {hash}");
            assert!(!hash.contains("submodule="), "{area:?}: {hash}");
            let dirty = format!(
                "#/{}/{}?repo=LMA1980/mu-console&submodule=code/ui&filter=active",
                area.slug(),
                route.subview.slug()
            );
            let parsed = Route::try_from_hash(&dirty).expect("app-scoped route parses");
            assert_eq!(parsed.repo, None);
            assert_eq!(parsed.submodule, None);
            assert_eq!(parsed.filter.as_deref(), Some("active"));
        }
    }

    assert_eq!(paths::deployments_all(50), "/api/cd/deployments?limit=50");

    // UiCommand::SelectApplication postcard round-trip
    for cmd in [
        UiCommand::SelectApplication(Some("mu-registry".into())),
        UiCommand::SelectApplication(None),
    ] {
        let frame = encode(&cmd).expect("encode select application");
        assert_eq!(peek_version(&frame), Ok(PROTOCOL_VERSION));
        assert_eq!(decode::<UiCommand>(&frame), Ok(cmd));
    }

    // ViewModel::{ab_deployments, selected_application} diff/apply and postcard round-trip
    let gate = DeploymentGate {
        deployment_id: "dep-ab-1".into(),
        repo: RepoId::new("LMA1980", "mu-registry"),
        service: "mu-registry".into(),
        artifact_digest: "sha256:abc".into(),
        target_node: "node-a".into(),
        staged_slot: Slot::B,
        restore_slot: Slot::A,
        lease_expires_epoch_ms: 1_700_000_000_000,
        outcome: GateOutcome::Pending,
        rollback_reason: None,
        tainted: false,
        tests: alloc::vec![],
    };
    let old_vm = ViewModel::default();
    let new_vm = ViewModel {
        ab_deployments: alloc::vec![gate.clone()],
        selected_application: Some("mu-registry".into()),
        ..ViewModel::default()
    };
    let deltas = diff(&old_vm, &new_vm);
    assert!(deltas.contains(&Delta::AbDeployments(alloc::vec![gate.clone()])));
    assert!(deltas.contains(&Delta::SelectedApplication(Some("mu-registry".into()))));

    let mut patched = old_vm;
    apply_all(&mut patched, &deltas);
    assert_eq!(patched, new_vm);

    let vm_frame = encode(&DataEvent::Snapshot(new_vm.clone())).expect("encode snapshot");
    assert_eq!(
        decode::<DataEvent>(&vm_frame),
        Ok(DataEvent::Snapshot(new_vm))
    );
}

#[test]
fn unredacted_read_policies_and_log_formatting_helpers() {
    use crate::dto::{AuthSessionDto, SubsystemId};

    assert_eq!(POLICY_SYSTEM_UNREDACTED_READ, "system:unredacted.read");
    assert_eq!(POLICY_CI_UNREDACTED_READ, "ci:unredacted.read");
    assert_eq!(POLICY_CD_UNREDACTED_READ, "cd:unredacted.read");
    assert_eq!(POLICY_AB_UNREDACTED_READ, "ab:unredacted.read");
    assert_eq!(POLICY_REG_UNREDACTED_READ, "reg:unredacted.read");
    assert_eq!(POLICY_OBS_UNREDACTED_READ, "obs:unredacted.read");
    assert_eq!(POLICY_MR_UNREDACTED_READ, "mr:unredacted.read");

    assert_eq!(
        SubsystemId::System.unredacted_read_policy(),
        Some(POLICY_SYSTEM_UNREDACTED_READ)
    );
    assert_eq!(
        SubsystemId::Ci.unredacted_read_policy(),
        Some(POLICY_CI_UNREDACTED_READ)
    );
    assert_eq!(
        SubsystemId::Cd.unredacted_read_policy(),
        Some(POLICY_CD_UNREDACTED_READ)
    );
    assert_eq!(
        SubsystemId::AbDeploy.unredacted_read_policy(),
        Some(POLICY_AB_UNREDACTED_READ)
    );
    assert_eq!(
        SubsystemId::Repository.unredacted_read_policy(),
        Some(POLICY_REG_UNREDACTED_READ)
    );
    assert_eq!(
        SubsystemId::Observability.unredacted_read_policy(),
        Some(POLICY_OBS_UNREDACTED_READ)
    );
    assert_eq!(
        SubsystemId::ModelRunner.unredacted_read_policy(),
        Some(POLICY_MR_UNREDACTED_READ)
    );
    assert_eq!(SubsystemId::Platform.unredacted_read_policy(), None);

    // Fail-closed: unauthenticated, anonymous_lockdown, or 0-passkey sessions never unlock unredacted read
    let unauth_with_stale_policy = AuthSessionDto {
        authenticated: false,
        active_policies: alloc::vec![POLICY_SYSTEM_UNREDACTED_READ.into()],
        ..AuthSessionDto::default()
    };
    assert!(!unauth_with_stale_policy.has_unredacted_read(POLICY_CI_UNREDACTED_READ));
    assert!(!unauth_with_stale_policy.has_system_unredacted_read());

    let locked_down = AuthSessionDto {
        authenticated: true,
        invite_bound: true,
        passkey_count: 1,
        anonymous_lockdown: true,
        active_policies: alloc::vec![POLICY_SYSTEM_UNREDACTED_READ.into()],
        ..AuthSessionDto::default()
    };
    assert!(!locked_down.has_unredacted_read(POLICY_OBS_UNREDACTED_READ));

    let enroll_gate = AuthSessionDto {
        authenticated: true,
        invite_bound: true,
        passkey_count: 0,
        passkey_enrollment_required: true,
        active_policies: alloc::vec![POLICY_CI_UNREDACTED_READ.into()],
        ..AuthSessionDto::default()
    };
    assert!(!enroll_gate.has_ci_unredacted_read());
    assert!(!AuthState::from_session(&enroll_gate).has_unredacted_read(POLICY_CI_UNREDACTED_READ));

    // Scoped subsystem unredacted read
    let ci_session = AuthSessionDto {
        authenticated: true,
        invite_bound: true,
        passkey_count: 1,
        active_policies: alloc::vec![POLICY_CI_UNREDACTED_READ.into(), "ci:jobs.read".into()],
        ..AuthSessionDto::default()
    };
    assert!(ci_session.has_ci_unredacted_read());
    assert!(ci_session.has_unredacted_read_for(SubsystemId::Ci));
    assert!(!ci_session.has_obs_unredacted_read());
    assert!(!ci_session.has_cd_unredacted_read());
    assert!(!ci_session.has_ab_unredacted_read());
    assert!(!ci_session.has_reg_unredacted_read());
    assert!(!ci_session.has_mr_unredacted_read());
    assert!(!ci_session.has_unredacted_read("ci:jobs.read"));

    let ci_auth = AuthState::from_session(&ci_session);
    assert!(ci_auth.has_unredacted_read(POLICY_CI_UNREDACTED_READ));
    assert!(!ci_auth.has_unredacted_read(POLICY_OBS_UNREDACTED_READ));

    // Super-operator with system:unredacted.read grants all subsystem unredacted reads
    let sys_session = AuthSessionDto {
        authenticated: true,
        invite_bound: true,
        passkey_count: 2,
        active_policies: alloc::vec![POLICY_SYSTEM_UNREDACTED_READ.into()],
        ..AuthSessionDto::default()
    };
    assert!(sys_session.has_system_unredacted_read());
    assert!(sys_session.has_ci_unredacted_read());
    assert!(sys_session.has_cd_unredacted_read());
    assert!(sys_session.has_ab_unredacted_read());
    assert!(sys_session.has_reg_unredacted_read());
    assert!(sys_session.has_obs_unredacted_read());
    assert!(sys_session.has_mr_unredacted_read());
    for sub in SubsystemId::ALL {
        assert!(sys_session.has_unredacted_read_for(sub));
    }

    // Public vs authorized log formatting with unconditional credential scrubbing
    let raw = "GET https://op:s3cr3t@192.0.2.42/api/jobs?token=tok_live_999 on worker-01.internal.local /var/lib/action-runner/work/mu-console Authorization: Bearer jwt_secret_value ghp_AbCdEf123456 inv_019a_secret";

    let redacted = format_log_for_session(raw, &enroll_gate, POLICY_CI_UNREDACTED_READ);
    assert!(redacted.contains("192.0.###.42"), "{redacted}");
    assert!(!redacted.contains("192.0.2.42"), "{redacted}");
    assert!(!redacted.contains(".internal.local"), "{redacted}");
    assert!(redacted.contains(".../work/mu-console"), "{redacted}");
    assert!(!redacted.contains("s3cr3t"), "{redacted}");
    assert!(!redacted.contains("tok_live_999"), "{redacted}");
    assert!(!redacted.contains("jwt_secret_value"), "{redacted}");
    assert!(!redacted.contains("ghp_AbCdEf123456"), "{redacted}");
    assert!(!redacted.contains("inv_019a_secret"), "{redacted}");

    let unredacted_ci = format_log_for_session(raw, &ci_session, POLICY_CI_UNREDACTED_READ);
    assert!(unredacted_ci.contains("192.0.2.42"), "{unredacted_ci}");
    assert!(
        unredacted_ci.contains("worker-01.internal.local"),
        "{unredacted_ci}"
    );
    assert!(
        unredacted_ci.contains("/var/lib/action-runner/work/mu-console"),
        "{unredacted_ci}"
    );
    assert!(!unredacted_ci.contains("s3cr3t"), "{unredacted_ci}");
    assert!(!unredacted_ci.contains("tok_live_999"), "{unredacted_ci}");
    assert!(
        !unredacted_ci.contains("jwt_secret_value"),
        "{unredacted_ci}"
    );
    assert!(
        !unredacted_ci.contains("ghp_AbCdEf123456"),
        "{unredacted_ci}"
    );
    assert!(
        !unredacted_ci.contains("inv_019a_secret"),
        "{unredacted_ci}"
    );

    // Cross-subsystem mismatch still redacts
    let cross_sub = format_log_for_auth(raw, &ci_auth, POLICY_OBS_UNREDACTED_READ);
    assert!(cross_sub.contains("192.0.###.42"), "{cross_sub}");
    assert!(cross_sub.contains(".../work/mu-console"), "{cross_sub}");

    // ANSI multi-line helper preserves raw paths when authorized and strips ANSI + credentials
    let ansi = "\x1b[32mINFO\x1b[0m /var/lib/action-runner/work/mu-console password=hunter2\n";
    let unredacted_lines =
        format_ansi_log_lines_for_session(ansi, 10, &sys_session, POLICY_OBS_UNREDACTED_READ);
    assert_eq!(unredacted_lines.len(), 1);
    assert!(!unredacted_lines[0].contains('\x1b'));
    assert!(unredacted_lines[0].contains("/var/lib/action-runner/work/mu-console"));
    assert!(!unredacted_lines[0].contains("hunter2"));
    assert!(unredacted_lines[0].contains("password=[REDACTED]"));
}

#[test]
fn protocol_v12_obs_filter_commands_window_meta_known_services_and_paths() {
    use crate::dto::paths;
    const {
        assert!(PROTOCOL_VERSION >= 12);
    }

    // UiCommand::SetObsFilter round-trips cleanly across postcard frames
    for cmd in [
        UiCommand::SetObsFilter {
            service: Some("mu-registry".into()),
            severity: Some(LogSeverity::Error),
        },
        UiCommand::SetObsFilter {
            service: None,
            severity: Some(LogSeverity::Warn),
        },
        UiCommand::SetObsFilter {
            service: None,
            severity: None,
        },
    ] {
        let bytes = encode(&cmd).expect("encode SetObsFilter");
        assert_eq!(peek_version(&bytes), Ok(PROTOCOL_VERSION));
        assert_eq!(decode::<UiCommand>(&bytes), Ok(cmd));
    }

    // URL path builders preserve filter query parameters and percent-encoding
    assert_eq!(
        paths::obs_logs_filtered(None, Some("mu-registry"), None, None, 500),
        "/api/obs/v1/logs?service=mu-registry&limit=500"
    );
    assert_eq!(
        paths::obs_logs_filtered(
            Some("bundle error"),
            Some("mu-registry"),
            Some(LogSeverity::Warn),
            Some("1700000000:1:2"),
            500,
        ),
        "/api/obs/v1/logs?q=bundle%20error&service=mu-registry&severity=warn&limit=500&before=1700000000%3A1%3A2"
    );
    assert_eq!(
        paths::obs_traces_filtered(Some("mu-registry"), 100),
        "/api/obs/v1/traces?service=mu-registry&limit=100"
    );
    assert_eq!(
        paths::obs_traces_filtered(None, 50),
        "/api/obs/v1/traces?limit=50"
    );

    // ObsLogWindowMeta::{active_service, active_severity} and ObserveView::known_services diff/apply
    let old_vm = ViewModel::default();
    let mut new_vm = ViewModel::default();
    new_vm.observe.known_services = alloc::vec![
        "mu-ci-worker".into(),
        "mu-console".into(),
        "mu-registry".into(),
    ];
    new_vm.observe.log_window = ObsLogWindowMeta {
        window_start_index: 0,
        cached_total: 500,
        total_matched: Some(836),
        has_older: true,
        has_newer: false,
        loading_older: false,
        loading_newer: false,
        search_active: true,
        pending_live_count: 0,
        active_service: Some("mu-registry".into()),
        active_severity: Some(LogSeverity::Error),
    };
    let deltas = diff(&old_vm, &new_vm);
    let mut patched = old_vm;
    apply_all(&mut patched, &deltas);
    assert_eq!(patched.observe, new_vm.observe);
}

#[test]
fn protocol_v13_topology_roundtrip_and_diff_push_history() {
    const {
        assert!(PROTOCOL_VERSION >= 13);
    }
    let mut r = Rng(77);
    let mut topo_a = gen_topology(&mut r);
    topo_a.branches = alloc::vec![Branch {
        ref_name: "feat/3d".into(),
        base_ref: "main".into(),
        fork_stage: 0,
        pr_state: PrState::Draft,
        pr_number: Some(99),
        last_job: Some(10),
        phase: SidingPhase::Active,
        live: true,
        push_count: 4,
        updated_at_ms: 1_793_563_200_000,
    }];
    topo_a.trains = alloc::vec![Train {
        job_id: 10,
        ref_name: "feat/3d".into(),
        stage: 1,
        stage_states: alloc::vec![StageState::Passed, StageState::Running],
        stage_nodes: alloc::vec![Some("node-a".into()), Some("worker-riscv64".into())],
        node_id: Some("worker-riscv64".into()),
        node_lost: false,
        commit_sha: "abcdef12".into(),
        queued_at_ms: 1_793_563_200_000,
    }];

    let mut topo_b = topo_a.clone();
    topo_b.push_history.push(PushRunSummary {
        job_id: 999,
        ref_name: "feat/3d".into(),
        commit_sha: "abcdef12".into(),
        status: StageState::Passed,
        pr_number: Some(99),
        queued_at_ms: 1_793_563_200_000,
    });

    let mut vm_a = ViewModel::default();
    let mut vm_b = ViewModel::default();
    vm_a.topology = Some(topo_a);
    vm_b.topology = Some(topo_b.clone());
    let deltas = diff(&vm_a, &vm_b);
    let mut applied = vm_a;
    apply_all(&mut applied, &deltas);
    assert_eq!(applied.topology, Some(topo_b.clone()));

    let frame = crate::encode(&DataEvent::Snapshot(applied.clone())).expect("encode v13");
    let decoded: DataEvent = crate::decode(&frame).expect("decode v13");
    assert_eq!(decoded, DataEvent::Snapshot(applied));
    assert_eq!(topo_b.branches[0].pr_state.label(), "DRAFT");
    assert!(topo_b.branches[0].pr_state.is_active_pr());
}
