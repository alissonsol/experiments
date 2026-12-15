//! Requirements: CERT-005, CERT-001, CERT-004, AT-39
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42cc7cfe-0097-4e7f-a365-7020378bcaae
//!
//! CA rotation and compromise handling (design 16.4) as a serializable state
//! machine. The machine changes generation states through [`CaStore`] and
//! returns the side effects as [`RotationAction`]s that the controller
//! executes (package export, guest trust store push, signing switch, alarms).
//!
//! ```text
//! start (approval) ──► Verifying ──commit (operator confirms the
//!   │  gen n+1 = next      │  number of unverified clients)──► Overlap
//!   │                      │                                   │ retire (after the overlap)
//!   │                      └──abort──► Aborted                 ▼
//!   │                                                        Completed
//! compromise(gen) ──► gen = compromised, key removed from guest,
//!                     interception stopped per failure policy,
//!                     critical alarm, client removal instructions,
//!                     start (or continue) a rotation
//! ```
//!
//! No silent downgrade: clients not verified against `next` at commit time
//! are listed in [`RotationAction::NotifyUnverifiedClients`]; they fail
//! closed for mandatory traffic.

use crate::ca::{
    ApplianceIdentity, CaStore, GenerationRecord, InspectionCa, InspectionCaParams,
    OperatorApproval, find_state, generate_inspection_ca, next_generation_number,
};
use crate::error::CertError;
use crate::keys::KeyGenerator;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use time::{Duration, OffsetDateTime};
use vop_contracts::api::CaGenerationState;
use vop_domain::config::CaCfg;
use vop_domain::policy::FailurePolicy;
use vop_domain::{ApprovalId, ClientId, OperationId, UtcTimestamp};

/// Why a rotation was started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RotationReason {
    /// Deliberate operator rotation.
    Operator,
    /// Approaching or reached expiry.
    Expiry,
    /// The previous generation is compromised.
    Compromise,
}

/// Phase of a rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RotationPhase {
    /// `next` generated and distributed; clients verify against it.
    Verifying,
    /// Signing switched; the previous generation stays distributed until
    /// the overlap ends.
    Overlap,
    /// Previous generation retired.
    Completed,
    /// Aborted before commit; `next` retired.
    Aborted,
}

/// One row of the per-client verification matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientTrust {
    /// Client.
    pub client: ClientId,
    /// The client was enrolled with (trusts) the previous generation.
    pub current_trusted: bool,
    /// When a probe verified trust in the new generation.
    pub next_verified_at: Option<UtcTimestamp>,
}

/// A side effect for the controller to execute, in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "action")]
pub enum RotationAction {
    /// Build and publish the enrollment package of `generation`.
    ExportPackage {
        /// Generation.
        generation: u32,
    },
    /// Push these CA certificates to the guest trust store; Squid signs
    /// with `signing` (`None` = no signing CA, interception stopped).
    PushGuestTrustStore {
        /// Distributed generations.
        trusted: Vec<u32>,
        /// Signing generation.
        signing: Option<u32>,
    },
    /// Switch Squid's signing CA to `generation`.
    SwitchSigning {
        /// Generation.
        generation: u32,
    },
    /// Clients not verified against the new generation; they fail closed for
    /// mandatory traffic and need the corrective steps.
    NotifyUnverifiedClients {
        /// New signing generation.
        generation: u32,
        /// Clients.
        clients: Vec<ClientId>,
    },
    /// Remove the CA certificate of `generation` from the guest trust store.
    RemoveFromGuestTrustStore {
        /// Generation.
        generation: u32,
    },
    /// Tell the operator to remove the old anchor from every client.
    InstructClientRemoval {
        /// Generation.
        generation: u32,
        /// Its fingerprint.
        fp_sha256: String,
        /// The client utility command.
        command: String,
    },
    /// Delete the CA private key from the guest `config.xml` immediately.
    RemoveCaKeyFromGuest {
        /// Generation.
        generation: u32,
    },
    /// Stop interception under the failure policy (fail-closed: enrolled
    /// clients blocked; fail-open: enrolled clients direct-routed, reported).
    StopInterception {
        /// Policy applied.
        policy: FailurePolicy,
    },
    /// Raise a critical alarm.
    RaiseCriticalAlarm {
        /// Text (no secrets).
        message: String,
    },
    /// Start a new rotation with this reason (operator approval required).
    StartRotation {
        /// Reason.
        reason: RotationReason,
    },
    /// A rotation to `generation` is already in progress: verify clients and
    /// commit it.
    ContinueRotation {
        /// The pending `next` generation.
        generation: u32,
    },
    /// The pending `next` generation of the in-flight rotation is itself
    /// compromised: call [`Rotation::abort`] on that rotation (it keeps the
    /// `compromised` marking), then start a new rotation if one is needed.
    AbortRotation {
        /// The compromised pending generation.
        generation: u32,
    },
}

fn state_changed(generation: u32, state: CaGenerationState) -> CertError {
    CertError::Rotation(format!(
        "generation state changed (generation {generation} is now {state:?}); restart the rotation"
    ))
}

fn removal_command(fp: &str) -> String {
    format!("Install-vOPNsenseCA.ps1 -Action Remove -ExpectedSha256 {fp}")
}

fn record_of(
    records: &[GenerationRecord],
    generation: u32,
) -> Result<&GenerationRecord, CertError> {
    records
        .iter()
        .find(|r| r.generation == generation)
        .ok_or_else(|| CertError::Rotation(format!("unknown generation {generation}")))
}

/// A CA rotation (persisted by the controller as JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotation {
    /// Operation identifier.
    pub id: OperationId,
    /// Reason.
    pub reason: RotationReason,
    /// Generation being replaced.
    pub from_generation: u32,
    /// New generation.
    pub to_generation: u32,
    /// Phase.
    pub phase: RotationPhase,
    /// Approval that authorized the rotation.
    pub approval_id: ApprovalId,
    /// Approving operator.
    pub approved_by: String,
    /// Start time.
    pub started_at: UtcTimestamp,
    /// Commit time.
    pub committed_at: Option<UtcTimestamp>,
    /// End of the overlap (earliest retirement).
    pub retire_after: Option<UtcTimestamp>,
    /// Per-client verification matrix.
    pub clients: BTreeMap<ClientId, ClientTrust>,
}

/// Inputs of [`Rotation::start`].
#[derive(Debug, Clone)]
pub struct RotationStart<'a> {
    /// CA configuration (algorithm and validity of the new generation).
    pub cfg: &'a CaCfg,
    /// Appliance identity for the subject.
    pub identity: &'a ApplianceIdentity,
    /// Operator approval (CERT-005).
    pub approval: &'a OperatorApproval,
    /// Clients enrolled with the current generation.
    pub enrolled_clients: &'a [ClientId],
    /// Reason.
    pub reason: RotationReason,
}

impl Rotation {
    /// Steps 1-3 of design 16.4: creates gen n+1 as `next`, and returns the
    /// actions to export its package and push both CAs to the guest (Squid
    /// keeps signing with gen n). For a compromise rotation the previous
    /// generation is the compromised one and nothing signs meanwhile.
    pub fn start<S: CaStore + ?Sized>(
        store: &mut S,
        keygen: &KeyGenerator,
        input: &RotationStart<'_>,
        now: OffsetDateTime,
    ) -> Result<(Rotation, InspectionCa, Vec<RotationAction>), CertError> {
        let records = store.records()?;
        if let Some(n) = find_state(&records, CaGenerationState::Next) {
            return Err(CertError::Rotation(format!(
                "generation {} is already pending as next",
                n.generation
            )));
        }
        let from = match (
            find_state(&records, CaGenerationState::Active),
            input.reason,
        ) {
            (Some(a), _) => a,
            (None, RotationReason::Compromise) => records
                .iter()
                .filter(|r| r.state == CaGenerationState::Compromised)
                .max_by_key(|r| r.generation)
                .ok_or_else(|| {
                    CertError::Rotation("no active or compromised generation to replace".into())
                })?,
            (None, _) => return Err(CertError::Rotation("no active generation to rotate".into())),
        };
        let from_generation = from.generation;
        let from_signing = from.state == CaGenerationState::Active;
        let params = InspectionCaParams::for_identity(
            input.cfg,
            next_generation_number(&records),
            input.identity,
        );
        let ca = generate_inspection_ca(&params, keygen, now)?;
        store.insert(
            &ca.record(CaGenerationState::Next, UtcTimestamp::from_datetime(now)),
            &ca.material.cert_der,
            &ca.material.key,
        )?;
        let clients = input
            .enrolled_clients
            .iter()
            .map(|c| {
                (
                    *c,
                    ClientTrust {
                        client: *c,
                        current_trusted: from_signing,
                        next_verified_at: None,
                    },
                )
            })
            .collect();
        let rotation = Rotation {
            id: OperationId::new(),
            reason: input.reason,
            from_generation,
            to_generation: ca.generation,
            phase: RotationPhase::Verifying,
            approval_id: input.approval.approval_id,
            approved_by: input.approval.approved_by.clone(),
            started_at: UtcTimestamp::from_datetime(now),
            committed_at: None,
            retire_after: None,
            clients,
        };
        let push = if from_signing {
            RotationAction::PushGuestTrustStore {
                trusted: vec![from_generation, ca.generation],
                signing: Some(from_generation),
            }
        } else {
            RotationAction::PushGuestTrustStore {
                trusted: vec![ca.generation],
                signing: None,
            }
        };
        let actions = vec![
            RotationAction::ExportPackage {
                generation: ca.generation,
            },
            push,
        ];
        Ok((rotation, ca, actions))
    }

    fn require(&self, phase: RotationPhase, what: &str) -> Result<(), CertError> {
        if self.phase == phase {
            Ok(())
        } else {
            Err(CertError::Rotation(format!(
                "cannot {what} in phase {:?}",
                self.phase
            )))
        }
    }

    /// Step 4: records a successful probe of `client` against `generation`.
    /// Probes against the old generation are ignored; unknown clients are
    /// added (newly enrolled during the rotation).
    pub fn record_probe(
        &mut self,
        client: ClientId,
        generation: u32,
        at: UtcTimestamp,
    ) -> Result<(), CertError> {
        self.require(RotationPhase::Verifying, "record a probe")?;
        if generation != self.to_generation {
            return Ok(());
        }
        let row = self.clients.entry(client).or_insert(ClientTrust {
            client,
            current_trusted: false,
            next_verified_at: None,
        });
        row.next_verified_at = Some(at);
        Ok(())
    }

    /// The verification matrix in client order.
    pub fn matrix(&self) -> Vec<ClientTrust> {
        self.clients.values().cloned().collect()
    }

    /// Clients not yet verified against the new generation.
    pub fn unverified(&self) -> Vec<ClientId> {
        self.clients
            .values()
            .filter(|c| c.next_verified_at.is_none())
            .map(|c| c.client)
            .collect()
    }

    /// Step 5: switches signing to the new generation. The operator must
    /// confirm the current number of unverified clients (shown in the GUI);
    /// a stale count is refused. The previous generation is set to
    /// `retired` (unless compromised) and stays distributed for
    /// `overlap_days`.
    pub fn commit<S: CaStore + ?Sized>(
        &mut self,
        store: &mut S,
        confirmed_unverified: usize,
        overlap_days: u32,
        now: OffsetDateTime,
    ) -> Result<Vec<RotationAction>, CertError> {
        self.require(RotationPhase::Verifying, "commit")?;
        let unverified = self.unverified();
        if unverified.len() != confirmed_unverified {
            return Err(CertError::Rotation(format!(
                "{} client(s) are unverified but the confirmation was for {confirmed_unverified}",
                unverified.len()
            )));
        }
        let records = store.records()?;
        let from = record_of(&records, self.from_generation)?;
        let to = record_of(&records, self.to_generation)?;
        if to.state != CaGenerationState::Next {
            return Err(state_changed(to.generation, to.state));
        }
        if !matches!(
            from.state,
            CaGenerationState::Active | CaGenerationState::Compromised
        ) {
            return Err(state_changed(from.generation, from.state));
        }
        let from_compromised = from.state == CaGenerationState::Compromised;
        if !from_compromised {
            store.set_state(self.from_generation, CaGenerationState::Retired)?;
        }
        store.set_state(self.to_generation, CaGenerationState::Active)?;
        let overlap = if from_compromised {
            Duration::ZERO
        } else {
            Duration::days(i64::from(overlap_days))
        };
        self.phase = RotationPhase::Overlap;
        self.committed_at = Some(UtcTimestamp::from_datetime(now));
        self.retire_after = Some(UtcTimestamp::from_datetime(now + overlap));
        let trusted = if from_compromised {
            vec![self.to_generation]
        } else {
            vec![self.from_generation, self.to_generation]
        };
        let mut actions = vec![
            RotationAction::PushGuestTrustStore {
                trusted,
                signing: Some(self.to_generation),
            },
            RotationAction::SwitchSigning {
                generation: self.to_generation,
            },
        ];
        if !unverified.is_empty() {
            actions.push(RotationAction::NotifyUnverifiedClients {
                generation: self.to_generation,
                clients: unverified,
            });
        }
        Ok(actions)
    }

    /// Step 6: retires the previous generation after the overlap (or at
    /// once with `force`), removing it from the guest and instructing its
    /// removal from clients.
    pub fn retire<S: CaStore + ?Sized>(
        &mut self,
        store: &mut S,
        force: bool,
        now: OffsetDateTime,
    ) -> Result<Vec<RotationAction>, CertError> {
        self.require(RotationPhase::Overlap, "retire")?;
        if !force
            && self
                .retire_after
                .is_some_and(|t| UtcTimestamp::from_datetime(now) < t)
        {
            return Err(CertError::Rotation(
                "the overlap period has not ended".into(),
            ));
        }
        let records = store.records()?;
        let from = record_of(&records, self.from_generation)?;
        self.phase = RotationPhase::Completed;
        Ok(vec![
            RotationAction::PushGuestTrustStore {
                trusted: vec![self.to_generation],
                signing: Some(self.to_generation),
            },
            RotationAction::RemoveFromGuestTrustStore {
                generation: self.from_generation,
            },
            RotationAction::InstructClientRemoval {
                generation: self.from_generation,
                fp_sha256: from.fp_sha256.clone(),
                command: removal_command(&from.fp_sha256),
            },
        ])
    }

    /// Aborts before commit: the `next` generation is retired and removed
    /// from the guest; clients that installed it are told to remove it.
    /// A rotation away from a compromised generation cannot be aborted (the
    /// old key stays unusable), unless the pending generation was itself
    /// marked compromised by [`compromise`]
    /// ([`RotationAction::AbortRotation`]): then the rotation ends as
    /// `Aborted`, the `compromised` marking is kept, and the actions restore
    /// the previous trust store (or, when the previous generation is
    /// compromised too, request a new compromise rotation).
    pub fn abort<S: CaStore + ?Sized>(
        &mut self,
        store: &mut S,
    ) -> Result<Vec<RotationAction>, CertError> {
        self.require(RotationPhase::Verifying, "abort")?;
        let records = store.records()?;
        let to = record_of(&records, self.to_generation)?;
        let from = record_of(&records, self.from_generation)?;
        match (to.state, from.state) {
            (CaGenerationState::Compromised, CaGenerationState::Active) => {
                self.phase = RotationPhase::Aborted;
                return Ok(vec![RotationAction::PushGuestTrustStore {
                    trusted: vec![self.from_generation],
                    signing: Some(self.from_generation),
                }]);
            }
            (CaGenerationState::Compromised, _) => {
                self.phase = RotationPhase::Aborted;
                return Ok(vec![
                    RotationAction::PushGuestTrustStore {
                        trusted: vec![],
                        signing: None,
                    },
                    RotationAction::StartRotation {
                        reason: RotationReason::Compromise,
                    },
                ]);
            }
            (CaGenerationState::Next, _)
                if self.reason == RotationReason::Compromise
                    || from.state == CaGenerationState::Compromised =>
            {
                return Err(CertError::Rotation(
                    "a rotation away from a compromised generation cannot be aborted".into(),
                ));
            }
            (CaGenerationState::Next, CaGenerationState::Active) => {}
            (CaGenerationState::Next, state) => {
                return Err(state_changed(self.from_generation, state));
            }
            (state, _) => return Err(state_changed(self.to_generation, state)),
        }
        store.set_state(self.to_generation, CaGenerationState::Retired)?;
        self.phase = RotationPhase::Aborted;
        let mut actions = vec![
            RotationAction::PushGuestTrustStore {
                trusted: vec![self.from_generation],
                signing: Some(self.from_generation),
            },
            RotationAction::RemoveFromGuestTrustStore {
                generation: self.to_generation,
            },
        ];
        if self.clients.values().any(|c| c.next_verified_at.is_some()) {
            actions.push(RotationAction::InstructClientRemoval {
                generation: self.to_generation,
                fp_sha256: to.fp_sha256.clone(),
                command: removal_command(&to.fp_sha256),
            });
        }
        Ok(actions)
    }
}

/// Compromise handling (design 16.4): marks `generation` compromised and
/// returns the actions: remove the key from the guest, stop interception
/// under `policy` (only when the generation was signing), raise a critical
/// alarm, instruct client removal and start (or continue) a rotation. When
/// the compromised generation is the pending `next` of an in-flight
/// rotation, the last action is [`RotationAction::AbortRotation`]: that
/// rotation can no longer be committed.
pub fn compromise<S: CaStore + ?Sized>(
    store: &mut S,
    generation: u32,
    policy: FailurePolicy,
) -> Result<Vec<RotationAction>, CertError> {
    let records = store.records()?;
    let rec = record_of(&records, generation)?;
    if rec.state == CaGenerationState::Compromised {
        return Err(CertError::Rotation(format!(
            "generation {generation} is already marked compromised"
        )));
    }
    let was_signing = rec.state == CaGenerationState::Active;
    let pending_next = find_state(&records, CaGenerationState::Next)
        .map(|r| r.generation)
        .filter(|g| *g != generation);
    store.set_state(generation, CaGenerationState::Compromised)?;
    let mut actions = vec![RotationAction::RemoveCaKeyFromGuest { generation }];
    if was_signing {
        actions.push(RotationAction::StopInterception { policy });
    }
    actions.push(RotationAction::RemoveFromGuestTrustStore { generation });
    actions.push(RotationAction::RaiseCriticalAlarm {
        message: format!(
            "Inspection CA generation {generation} is compromised (SHA-256 {}). It is no longer used. Remove it from every client.",
            rec.fp_sha256
        ),
    });
    actions.push(RotationAction::InstructClientRemoval {
        generation,
        fp_sha256: rec.fp_sha256.clone(),
        command: removal_command(&rec.fp_sha256),
    });
    actions.push(match pending_next {
        Some(next) if was_signing => RotationAction::ContinueRotation { generation: next },
        _ if was_signing => RotationAction::StartRotation { reason: RotationReason::Compromise },
        _ if rec.state == CaGenerationState::Next => {
            RotationAction::AbortRotation { generation }
        }
        _ => RotationAction::RaiseCriticalAlarm {
            message: format!(
                "The compromised generation {generation} was not signing; it has been withdrawn from the guest."
            ),
        },
    });
    Ok(actions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::tests::{cfg, ident, now};
    use crate::ca::{MemoryCaStore, StartupOutcome, provision_initial, startup_check};
    use crate::keys::test_support::fixture_generator;
    use vop_domain::config::CaAlgorithm;

    fn setup() -> (MemoryCaStore, KeyGenerator, CaCfg, OperatorApproval) {
        let g = fixture_generator();
        let c = cfg(CaAlgorithm::EcdsaP256);
        let mut store = MemoryCaStore::new();
        provision_initial(&mut store, &g, &c, &ident(), now()).expect("provision");
        (
            store,
            g,
            c,
            OperatorApproval {
                approval_id: ApprovalId::new(),
                approved_by: "op".into(),
            },
        )
    }

    fn states(store: &MemoryCaStore) -> Vec<(u32, CaGenerationState)> {
        store
            .records()
            .expect("r")
            .iter()
            .map(|r| (r.generation, r.state))
            .collect()
    }

    #[test]
    fn full_rotation() {
        let (mut store, g, c, approval) = setup();
        let (a, b) = (ClientId::new(), ClientId::new());
        let clients = [a, b];
        let id = ident();
        let start = RotationStart {
            cfg: &c,
            identity: &id,
            approval: &approval,
            enrolled_clients: &clients,
            reason: RotationReason::Operator,
        };
        let t = now();
        let (mut rot, ca, actions) = Rotation::start(&mut store, &g, &start, t).expect("start");
        assert_eq!(
            (rot.from_generation, rot.to_generation, ca.generation),
            (1, 2, 2)
        );
        assert_eq!(
            actions,
            vec![
                RotationAction::ExportPackage { generation: 2 },
                RotationAction::PushGuestTrustStore {
                    trusted: vec![1, 2],
                    signing: Some(1)
                }
            ]
        );
        assert_eq!(
            states(&store),
            vec![(1, CaGenerationState::Active), (2, CaGenerationState::Next)]
        );
        // a second start is refused while next is pending
        assert!(Rotation::start(&mut store, &g, &start, t).is_err());
        // verification matrix
        assert_eq!(rot.unverified().len(), 2);
        rot.record_probe(a, 1, UtcTimestamp::from_datetime(t))
            .expect("old gen probe ignored");
        rot.record_probe(a, 2, UtcTimestamp::from_datetime(t))
            .expect("probe");
        let late = ClientId::new();
        rot.record_probe(late, 2, UtcTimestamp::from_datetime(t))
            .expect("new client");
        assert_eq!(rot.unverified(), vec![b]);
        let m = rot.matrix();
        assert_eq!(m.len(), 3);
        assert!(
            m.iter()
                .any(|r| r.client == late && !r.current_trusted && r.next_verified_at.is_some())
        );
        // retire before commit is refused; stale confirmation is refused
        assert!(rot.retire(&mut store, true, t).is_err());
        assert!(rot.commit(&mut store, 0, 30, t).is_err());
        let actions = rot.commit(&mut store, 1, 30, t).expect("commit");
        assert_eq!(
            actions,
            vec![
                RotationAction::PushGuestTrustStore {
                    trusted: vec![1, 2],
                    signing: Some(2)
                },
                RotationAction::SwitchSigning { generation: 2 },
                RotationAction::NotifyUnverifiedClients {
                    generation: 2,
                    clients: vec![b]
                },
            ]
        );
        assert_eq!(
            states(&store),
            vec![
                (1, CaGenerationState::Retired),
                (2, CaGenerationState::Active)
            ]
        );
        assert!(matches!(
            startup_check(&store, t, 30, 2).expect("c"),
            StartupOutcome::Ready { generation: 2, .. }
        ));
        assert!(
            rot.record_probe(b, 2, UtcTimestamp::from_datetime(t))
                .is_err()
        );
        assert!(rot.abort(&mut store).is_err());
        // overlap
        assert!(
            rot.retire(&mut store, false, t + Duration::days(29))
                .is_err()
        );
        let actions = rot
            .retire(&mut store, false, t + Duration::days(31))
            .expect("retire");
        assert_eq!(rot.phase, RotationPhase::Completed);
        assert!(
            matches!(&actions[2], RotationAction::InstructClientRemoval { generation: 1, command, .. } if command.contains("-Action Remove -ExpectedSha256"))
        );
        // serializable
        let json = serde_json::to_string(&rot).expect("json");
        assert_eq!(serde_json::from_str::<Rotation>(&json).expect("back"), rot);
    }

    #[test]
    fn abort_and_commit_without_unverified() {
        let (mut store, g, c, approval) = setup();
        let a = ClientId::new();
        let id = ident();
        let start = RotationStart {
            cfg: &c,
            identity: &id,
            approval: &approval,
            enrolled_clients: &[a],
            reason: RotationReason::Expiry,
        };
        let t = now();
        let (mut rot, _, _) = Rotation::start(&mut store, &g, &start, t).expect("start");
        rot.record_probe(a, 2, UtcTimestamp::from_datetime(t))
            .expect("p");
        let actions = rot.abort(&mut store).expect("abort");
        assert_eq!(rot.phase, RotationPhase::Aborted);
        assert_eq!(actions.len(), 3);
        assert_eq!(
            states(&store),
            vec![
                (1, CaGenerationState::Active),
                (2, CaGenerationState::Retired)
            ]
        );
        assert!(rot.commit(&mut store, 0, 30, t).is_err());
        // new rotation, nobody verified: abort has no client instruction
        let (mut rot, _, _) = Rotation::start(&mut store, &g, &start, t).expect("start");
        assert_eq!(rot.to_generation, 3);
        let mut clone = rot.clone();
        assert_eq!(clone.abort(&mut store.clone()).expect("abort").len(), 2);
        rot.record_probe(a, 3, UtcTimestamp::from_datetime(t))
            .expect("p");
        let actions = rot.commit(&mut store, 0, 0, t).expect("commit");
        assert_eq!(actions.len(), 2);
        rot.retire(&mut store, false, t)
            .expect("zero overlap retires at once");
    }

    #[test]
    fn compromise_flow() {
        let (mut store, g, c, approval) = setup();
        let a = ClientId::new();
        let actions = compromise(&mut store, 1, FailurePolicy::FailClosed).expect("compromise");
        assert_eq!(
            actions[0],
            RotationAction::RemoveCaKeyFromGuest { generation: 1 }
        );
        assert_eq!(
            actions[1],
            RotationAction::StopInterception {
                policy: FailurePolicy::FailClosed
            }
        );
        assert!(
            matches!(&actions[3], RotationAction::RaiseCriticalAlarm { message } if message.contains("compromised"))
        );
        assert_eq!(
            actions.last(),
            Some(&RotationAction::StartRotation {
                reason: RotationReason::Compromise
            })
        );
        assert!(compromise(&mut store, 1, FailurePolicy::FailOpen).is_err());
        assert!(compromise(&mut store, 9, FailurePolicy::FailOpen).is_err());
        // a non-compromise rotation cannot start without an active generation
        let id = ident();
        let op = RotationStart {
            cfg: &c,
            identity: &id,
            approval: &approval,
            enrolled_clients: &[a],
            reason: RotationReason::Operator,
        };
        assert!(Rotation::start(&mut store, &g, &op, now()).is_err());
        let start = RotationStart {
            reason: RotationReason::Compromise,
            ..op
        };
        let t = now();
        let (mut rot, _, actions) = Rotation::start(&mut store, &g, &start, t).expect("start");
        assert_eq!(
            actions[1],
            RotationAction::PushGuestTrustStore {
                trusted: vec![2],
                signing: None
            }
        );
        assert!(rot.matrix().iter().all(|r| !r.current_trusted));
        assert!(rot.abort(&mut store).is_err());
        let actions = rot.commit(&mut store, 1, 30, t).expect("commit");
        assert_eq!(
            actions[0],
            RotationAction::PushGuestTrustStore {
                trusted: vec![2],
                signing: Some(2)
            }
        );
        assert_eq!(
            states(&store),
            vec![
                (1, CaGenerationState::Compromised),
                (2, CaGenerationState::Active)
            ]
        );
        rot.retire(&mut store, false, t)
            .expect("no overlap for a compromised generation");
    }

    fn op_rotation(
        store: &mut MemoryCaStore,
        g: &KeyGenerator,
        c: &CaCfg,
        approval: &OperatorApproval,
        reason: RotationReason,
    ) -> Rotation {
        let id = ident();
        let start = RotationStart {
            cfg: c,
            identity: &id,
            approval,
            enrolled_clients: &[],
            reason,
        };
        Rotation::start(store, g, &start, now()).expect("start").0
    }

    #[test]
    fn compromised_next_cannot_be_committed() {
        let (mut store, g, c, approval) = setup();
        let mut rot = op_rotation(&mut store, &g, &c, &approval, RotationReason::Operator);
        compromise(&mut store, 2, FailurePolicy::FailClosed).expect("c");
        let err = rot.commit(&mut store, 0, 30, now()).expect_err("refused");
        assert!(matches!(err, CertError::Rotation(m) if m.contains("restart the rotation")));
        assert_eq!(rot.phase, RotationPhase::Verifying);
        // abort keeps the compromised marking and restores signing with gen 1
        let actions = rot.abort(&mut store).expect("abort");
        assert_eq!(rot.phase, RotationPhase::Aborted);
        assert_eq!(
            actions,
            vec![RotationAction::PushGuestTrustStore {
                trusted: vec![1],
                signing: Some(1)
            }]
        );
        assert_eq!(
            states(&store),
            vec![
                (1, CaGenerationState::Active),
                (2, CaGenerationState::Compromised)
            ]
        );
        // a new rotation can start afterwards
        let rot = op_rotation(&mut store, &g, &c, &approval, RotationReason::Operator);
        assert_eq!(rot.to_generation, 3);
    }

    #[test]
    fn both_generations_compromised() {
        let (mut store, g, c, approval) = setup();
        compromise(&mut store, 1, FailurePolicy::FailClosed).expect("c1");
        let mut rot = op_rotation(&mut store, &g, &c, &approval, RotationReason::Compromise);
        compromise(&mut store, 2, FailurePolicy::FailClosed).expect("c2");
        assert!(rot.commit(&mut store, 0, 0, now()).is_err());
        let actions = rot.abort(&mut store).expect("abort");
        assert_eq!(
            actions,
            vec![
                RotationAction::PushGuestTrustStore {
                    trusted: vec![],
                    signing: None
                },
                RotationAction::StartRotation {
                    reason: RotationReason::Compromise
                }
            ]
        );
        assert_eq!(
            states(&store),
            vec![
                (1, CaGenerationState::Compromised),
                (2, CaGenerationState::Compromised)
            ]
        );
    }

    #[test]
    fn active_compromised_mid_rotation_commits_but_cannot_abort() {
        let (mut store, g, c, approval) = setup();
        let mut rot = op_rotation(&mut store, &g, &c, &approval, RotationReason::Operator);
        compromise(&mut store, 1, FailurePolicy::FailOpen).expect("c");
        assert!(
            matches!(rot.abort(&mut store), Err(CertError::Rotation(m)) if m.contains("cannot be aborted"))
        );
        let actions = rot.commit(&mut store, 0, 30, now()).expect("commit");
        assert_eq!(
            actions[0],
            RotationAction::PushGuestTrustStore {
                trusted: vec![2],
                signing: Some(2)
            }
        );
        assert_eq!(
            states(&store),
            vec![
                (1, CaGenerationState::Compromised),
                (2, CaGenerationState::Active)
            ]
        );
    }

    #[test]
    fn external_state_changes_are_refused() {
        let (mut store, g, c, approval) = setup();
        let mut rot = op_rotation(&mut store, &g, &c, &approval, RotationReason::Operator);
        // regenerate refuses while next is pending
        assert!(matches!(
            crate::ca::regenerate(&mut store, &g, &c, &ident(), Some(&approval), 0, now()),
            Err(CertError::RegenerationRefused(m)) if m.contains("pending")
        ));
        // simulate out-of-band changes through the store
        let mut s1 = store.clone();
        s1.set_state(1, CaGenerationState::Retired).expect("s");
        assert!(rot.clone().commit(&mut s1, 0, 30, now()).is_err());
        assert!(rot.clone().abort(&mut s1).is_err());
        let mut s2 = store.clone();
        s2.set_state(2, CaGenerationState::Active).expect("s");
        assert!(rot.clone().commit(&mut s2, 0, 30, now()).is_err());
        assert!(rot.clone().abort(&mut s2).is_err());
        assert_eq!(
            states(&s2),
            vec![
                (1, CaGenerationState::Active),
                (2, CaGenerationState::Active)
            ]
        );
        // the original store still commits normally
        rot.commit(&mut store, 0, 30, now()).expect("commit");
        // a retired generation compromised later: alarm only
        let actions = compromise(&mut store, 1, FailurePolicy::FailOpen).expect("c");
        assert!(matches!(
            actions.last(),
            Some(RotationAction::RaiseCriticalAlarm { message }) if message.contains("withdrawn")
        ));
    }

    #[test]
    fn compromise_during_rotation() {
        let (mut store, g, c, approval) = setup();
        let id = ident();
        let start = RotationStart {
            cfg: &c,
            identity: &id,
            approval: &approval,
            enrolled_clients: &[],
            reason: RotationReason::Operator,
        };
        let (_rot, _, _) = Rotation::start(&mut store, &g, &start, now()).expect("start");
        // active compromised while next pending: continue the rotation
        let actions = compromise(&mut store.clone(), 1, FailurePolicy::FailOpen).expect("c");
        assert_eq!(
            actions.last(),
            Some(&RotationAction::ContinueRotation { generation: 2 })
        );
        // the pending next compromised: no interception stop, abort the rotation
        let actions = compromise(&mut store, 2, FailurePolicy::FailOpen).expect("c");
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, RotationAction::StopInterception { .. }))
        );
        assert_eq!(
            actions.last(),
            Some(&RotationAction::AbortRotation { generation: 2 })
        );
        // no generations at all
        let mut empty = MemoryCaStore::new();
        let compromise_start = RotationStart {
            reason: RotationReason::Compromise,
            ..start
        };
        assert!(Rotation::start(&mut empty, &g, &compromise_start, now()).is_err());
        let json =
            serde_json::to_string(&RotationAction::SwitchSigning { generation: 2 }).expect("j");
        assert_eq!(json, r#"{"action":"switch_signing","generation":2}"#);
    }
}
