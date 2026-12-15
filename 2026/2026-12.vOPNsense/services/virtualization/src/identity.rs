//! Requirements: VM-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42477e47-2c07-4c51-b3d8-b5aebef99cf0
//! Managed-domain identity and adoption (design 10.1, VM-001).
//!
//! The managed VM is identified by its libvirt UUID **and** the
//! `vop:identity` metadata (domain UUID + installation UUID), never by its
//! display name. [`assess_adoption`] is a pure decision over the domain list;
//! [`ensure_defined`] applies it: it defines or updates only a domain whose
//! identity matches, and never touches anything else.

use crate::domain_xml::{DOMAIN_NAME, DomainIdentity, parse_domain_xml};
use crate::error::{VirtError, VirtResult};
use crate::hypervisor::{DomainState, DomainSummary, Hypervisor};

/// Why a domain blocks adoption or definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictKind {
    /// A domain named `vOPNsense` with a different UUID exists; libvirt
    /// names are unique, so ours cannot be defined until the operator
    /// renames or removes it.
    SameNameForeign,
    /// The domain has our UUID but lacks matching identity metadata.
    UuidWithoutMatchingMetadata,
    /// The domain carries metadata naming our UUID but has another UUID.
    MetadataOnOtherUuid,
}

/// A domain that vOPNsense refuses to adopt or modify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictReport {
    /// Kind of conflict.
    pub kind: ConflictKind,
    /// The conflicting domain.
    pub domain: DomainSummary,
    /// Operator-facing explanation.
    pub message: String,
}

/// Outcome of the adoption check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdoptionDecision {
    /// No managed domain and no conflict: the domain may be defined.
    NotDefined,
    /// The managed domain exists and its identity matches.
    Adopt {
        /// Its summary.
        domain: DomainSummary,
        /// Its display name differs from `vOPNsense` (renamed outside
        /// vOPNsense); [`ensure_defined`] renames it back with
        /// [`Hypervisor::rename_domain`] while it is shut off.
        renamed: bool,
    },
    /// At least one conflicting domain exists; nothing may be modified.
    Conflict(Vec<ConflictReport>),
}

/// Decides whether the domain identified by `identity` can be adopted,
/// defined, or is blocked by a conflict (VM-001).
pub fn assess_adoption(identity: &DomainIdentity, domains: &[DomainSummary]) -> AdoptionDecision {
    let mut conflicts = Vec::new();
    let mut ours: Option<DomainSummary> = None;
    for d in domains {
        let meta_ok = d.identity.as_ref().is_some_and(|m| m.matches(identity));
        if d.uuid == identity.uuid {
            if meta_ok {
                ours = Some(d.clone());
            } else {
                conflicts.push(ConflictReport {
                    kind: ConflictKind::UuidWithoutMatchingMetadata,
                    domain: d.clone(),
                    message: format!(
                        "domain '{}' has the managed UUID {} but no matching vOPNsense identity metadata; it is not adopted",
                        d.name, d.uuid
                    ),
                });
            }
            continue;
        }
        let claims_ours = d
            .identity
            .as_ref()
            .is_some_and(|m| uuid::Uuid::parse_str(&m.id).ok() == Some(identity.uuid));
        if claims_ours {
            conflicts.push(ConflictReport {
                kind: ConflictKind::MetadataOnOtherUuid,
                domain: d.clone(),
                message: format!(
                    "domain '{}' ({}) carries vOPNsense identity metadata for another UUID; it is not adopted",
                    d.name, d.uuid
                ),
            });
        } else if d.name == DOMAIN_NAME {
            conflicts.push(ConflictReport {
                kind: ConflictKind::SameNameForeign,
                domain: d.clone(),
                message: format!(
                    "an unrelated domain named '{DOMAIN_NAME}' ({}) exists; vOPNsense will not adopt, change or delete it. Rename or remove it to continue",
                    d.uuid
                ),
            });
        }
    }
    if !conflicts.is_empty() {
        return AdoptionDecision::Conflict(conflicts);
    }
    match ours {
        Some(domain) => {
            let renamed = domain.name != DOMAIN_NAME;
            AdoptionDecision::Adopt { domain, renamed }
        }
        None => AdoptionDecision::NotDefined,
    }
}

/// Checks that `xml` (from `dumpxml`) is the managed domain before any
/// modifying call.
pub fn verify_definition(identity: &DomainIdentity, xml: &str) -> VirtResult<()> {
    let parsed = parse_domain_xml(xml)?;
    let meta_ok = parsed
        .identity
        .as_ref()
        .is_some_and(|m| m.matches(identity));
    if parsed.uuid == Some(identity.uuid) && meta_ok {
        Ok(())
    } else {
        Err(VirtError::NotManaged(format!(
            "domain {:?} ({:?}) does not carry the managed identity",
            parsed.name, parsed.uuid
        )))
    }
}

/// What [`ensure_defined`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefineOutcome {
    /// A new definition was created.
    Defined,
    /// The existing managed definition was updated in place (same UUID).
    Updated {
        /// State of the domain (a running domain picks up most changes at
        /// its next start).
        state: DomainState,
        /// The display name was restored to `vOPNsense` first.
        renamed_back: bool,
    },
    /// The managed domain was renamed outside vOPNsense and is active:
    /// libvirt renames only inactive domains and refuses a definition whose
    /// name differs for the same UUID, so nothing was changed. Call
    /// [`ensure_defined`] again once the domain is shut off.
    RenamePending {
        /// Current display name.
        current_name: String,
        /// State of the domain.
        state: DomainState,
    },
}

/// Defines or updates the managed domain from `xml` (which must carry
/// `identity`), after checking adoption. Autostart is kept off: the
/// controller owns restarts (design 10.1). Conflicts are returned as
/// [`VirtError::NotManaged`] and nothing is modified.
pub async fn ensure_defined(
    hv: &dyn Hypervisor,
    identity: &DomainIdentity,
    xml: &str,
) -> VirtResult<DefineOutcome> {
    verify_definition(identity, xml)?;
    let domains = hv.list_all_domains().await?;
    let outcome = match assess_adoption(identity, &domains) {
        AdoptionDecision::Conflict(c) => {
            let msg = c
                .iter()
                .map(|r| r.message.as_str())
                .collect::<Vec<_>>()
                .join("; ");
            return Err(VirtError::NotManaged(msg));
        }
        AdoptionDecision::NotDefined => {
            hv.define_domain(xml).await?;
            DefineOutcome::Defined
        }
        AdoptionDecision::Adopt { domain, renamed } => {
            // Re-check the live definition right before replacing it.
            verify_definition(identity, &hv.domain_xml(identity.uuid).await?)?;
            if renamed {
                if domain.state.is_active() {
                    tracing::warn!(name = %domain.name, "managed domain renamed outside vOPNsense; rename pending until it is shut off");
                    return Ok(DefineOutcome::RenamePending {
                        current_name: domain.name,
                        state: domain.state,
                    });
                }
                hv.rename_domain(identity.uuid, DOMAIN_NAME).await?;
            }
            hv.define_domain(xml).await?;
            DefineOutcome::Updated {
                state: domain.state,
                renamed_back: renamed,
            }
        }
    };
    hv.set_autostart(identity.uuid, false).await?;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain_xml::{DomainSpec, IdentityMetadata, render_domain_xml};
    use crate::fake::FakeHypervisor;
    use std::path::Path;
    use uuid::Uuid;
    use vop_domain::config::VmResources;

    fn ident() -> DomainIdentity {
        DomainIdentity::generate(Uuid::new_v4())
    }

    fn summary(name: &str, uuid: Uuid, meta: Option<IdentityMetadata>) -> DomainSummary {
        DomainSummary {
            name: name.into(),
            uuid,
            state: DomainState::Running,
            identity: meta,
        }
    }

    fn meta(id: &DomainIdentity) -> IdentityMetadata {
        IdentityMetadata {
            id: id.uuid.to_string(),
            install: id.install_id.to_string(),
        }
    }

    #[test]
    fn decisions() {
        let id = ident();
        assert_eq!(assess_adoption(&id, &[]), AdoptionDecision::NotDefined);
        let other = summary("other", Uuid::new_v4(), None);
        assert_eq!(
            assess_adoption(&id, std::slice::from_ref(&other)),
            AdoptionDecision::NotDefined
        );

        let ours = summary(DOMAIN_NAME, id.uuid, Some(meta(&id)));
        assert_eq!(
            assess_adoption(&id, &[ours.clone(), other.clone()]),
            AdoptionDecision::Adopt {
                domain: ours.clone(),
                renamed: false
            }
        );
        let renamed = summary("old-name", id.uuid, Some(meta(&id)));
        assert!(matches!(
            assess_adoption(&id, &[renamed]),
            AdoptionDecision::Adopt { renamed: true, .. }
        ));

        let same_name = summary(DOMAIN_NAME, Uuid::new_v4(), None);
        match assess_adoption(&id, std::slice::from_ref(&same_name)) {
            AdoptionDecision::Conflict(c) => {
                assert_eq!(c.len(), 1);
                assert_eq!(c[0].kind, ConflictKind::SameNameForeign);
                assert!(c[0].message.contains("will not adopt"));
            }
            other => panic!("unexpected {other:?}"),
        }

        let uuid_no_meta = summary(DOMAIN_NAME, id.uuid, None);
        assert!(matches!(
            assess_adoption(&id, &[uuid_no_meta]),
            AdoptionDecision::Conflict(c) if c[0].kind == ConflictKind::UuidWithoutMatchingMetadata
        ));
        let mut wrong_install = meta(&id);
        wrong_install.install = Uuid::new_v4().to_string();
        let uuid_wrong_meta = summary(DOMAIN_NAME, id.uuid, Some(wrong_install));
        assert!(matches!(
            assess_adoption(&id, &[uuid_wrong_meta]),
            AdoptionDecision::Conflict(c) if c[0].kind == ConflictKind::UuidWithoutMatchingMetadata
        ));
        let copy = summary("copy", Uuid::new_v4(), Some(meta(&id)));
        assert!(matches!(
            assess_adoption(&id, &[ours, copy]),
            AdoptionDecision::Conflict(c) if c[0].kind == ConflictKind::MetadataOnOtherUuid
        ));
    }

    fn xml_for(id: &DomainIdentity) -> String {
        render_domain_xml(&DomainSpec::standard(
            *id,
            VmResources::default(),
            Path::new("/r"),
            None,
        ))
        .expect("xml")
    }

    #[tokio::test]
    async fn ensure_defined_flow() {
        let hv = FakeHypervisor::new();
        let id = ident();
        let xml = xml_for(&id);
        assert_eq!(
            ensure_defined(&hv, &id, &xml).await.expect("define"),
            DefineOutcome::Defined
        );
        hv.set_autostart(id.uuid, true).await.expect("autostart");
        assert_eq!(
            ensure_defined(&hv, &id, &xml).await.expect("update"),
            DefineOutcome::Updated {
                state: DomainState::ShutOff,
                renamed_back: false
            }
        );
        assert!(
            !hv.domain(id.uuid).expect("d").autostart,
            "autostart forced off"
        );
        // XML for another identity is refused before anything happens.
        let other = ident();
        assert!(matches!(
            ensure_defined(&hv, &id, &xml_for(&other)).await,
            Err(VirtError::NotManaged(_))
        ));
    }

    #[tokio::test]
    async fn renamed_domain_is_renamed_back_when_shut_off() {
        let hv = FakeHypervisor::new();
        let id = ident();
        let xml = xml_for(&id);
        ensure_defined(&hv, &id, &xml).await.expect("define");
        hv.rename_domain(id.uuid, "renamed-by-someone")
            .await
            .expect("rename");
        // Running: nothing is changed, the rename is pending.
        hv.start(id.uuid).await.expect("start");
        hv.clear_calls();
        assert_eq!(
            ensure_defined(&hv, &id, &xml).await.expect("pending"),
            DefineOutcome::RenamePending {
                current_name: "renamed-by-someone".into(),
                state: DomainState::Running
            }
        );
        assert!(
            !hv.calls()
                .iter()
                .any(|c| c.starts_with("define_domain") || c.starts_with("rename_domain"))
        );
        assert_eq!(hv.domain(id.uuid).expect("d").name, "renamed-by-someone");
        // Shut off: renamed back, then updated.
        hv.destroy(
            id.uuid,
            &crate::hypervisor::StopAuthorization::AutomaticRecovery { attempt: 1 },
        )
        .await
        .expect("stop");
        assert_eq!(
            ensure_defined(&hv, &id, &xml).await.expect("update"),
            DefineOutcome::Updated {
                state: DomainState::ShutOff,
                renamed_back: true
            }
        );
        let d = hv.domain(id.uuid).expect("d");
        assert_eq!(d.name, DOMAIN_NAME);
        assert_eq!(d.xml, xml);
        let calls = hv.calls();
        let rename = calls
            .iter()
            .position(|c| c.starts_with("rename_domain"))
            .expect("renamed");
        let define = calls
            .iter()
            .position(|c| c.starts_with("define_domain"))
            .expect("defined");
        assert!(rename < define);
    }

    #[tokio::test]
    async fn same_name_foreign_is_never_modified() {
        let hv = FakeHypervisor::new();
        let foreign = Uuid::new_v4();
        hv.add_foreign_domain(DOMAIN_NAME, foreign, DomainState::ShutOff);
        let before = hv.domain(foreign).expect("d").xml;
        let id = ident();
        let err = ensure_defined(&hv, &id, &xml_for(&id))
            .await
            .expect_err("conflict");
        assert!(matches!(err, VirtError::NotManaged(m) if m.contains("unrelated")));
        assert_eq!(hv.domain(foreign).expect("d").xml, before);
        assert!(
            !hv.calls()
                .iter()
                .any(|c| c.starts_with("define_domain") || c.starts_with("set_autostart"))
        );
    }

    #[test]
    fn verify_definition_checks() {
        let id = ident();
        assert!(verify_definition(&id, &xml_for(&id)).is_ok());
        assert!(verify_definition(&id, &xml_for(&ident())).is_err());
        assert!(verify_definition(&id, "<domain><name>x</name></domain>").is_err());
        assert!(verify_definition(&id, "garbage <").is_err());
    }
}
