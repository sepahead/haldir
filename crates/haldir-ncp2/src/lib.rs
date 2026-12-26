//! `haldir-ncp2` — Experimental NCP 2 command contract, adapter, and reference-plant owner.
//!
//! This crate pins `sepahead-ncp-core` `2.0.0-rc.7` (NCP 2 specification revision 7 at commit
//! `51de40f4ba00d39da3d9f55898903bb7bde256dd`) and provides:
//!
//! - A closed, schema-checked NCP 2 contract (`haldir.plant_command`, v1.0.0) that binds exact
//!   integer millimeter-per-second velocities, exact decimal-encoded 64-bit nanosecond timestamps,
//!   and the causal `source_key` on the wire.
//! - [`HaldirNcp2CommandAdapter`], which builds and validates immutable [`ExactNcp2Command`]
//!   payloads and authenticated (HMAC-SHA-256) or SHA-256 NCP 2 wire frames.
//! - [`HaldirNcp2PlantOwner`] and [`HaldirNcp2Client`], an in-process reference-plant exchange pair
//!   that returns explicit non-physical disposition receipts and supports offline NCP 2 transcript
//!   verification.
//!
//! Haldir's active epoch-21 Gate (`haldir-gate` + `haldir-ncp10` + `haldir-transport-zenoh`)
//! remains pinned to NCP `1.0.0-rc.1` until an owner-approved epoch-22 lineage transition and an
//! upstream NCP 2 authority profile exist. This crate makes no physical-plant, real-time, or
//! deployment-qualification claim.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod adapter;
pub mod contract;
pub mod error;
pub mod plant;

/// Crate version string.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub use adapter::{
    ExactNcp2Command, HaldirNcp2CommandAdapter, Ncp2CommandBuildInput, Ncp2CommandPayload,
};
pub use contract::{
    HALDIR_NCP2_CONTRACT_JSON, NCP_V2_0_0_RC7, NCP2_JSON_SAFE_INTEGER_MAX,
    NCP2_MAX_AUTHORITY_LEASE_MS, Ncp2CompatibilityRecord, OP_APPLY_COMMAND, command_contract,
};
pub use error::Ncp2AdapterError;
pub use plant::{HaldirNcp2Client, HaldirNcp2PlantOwner, Ncp2DispositionReceipt};

#[cfg(test)]
mod tests {
    use super::*;
    use core::num::{NonZeroU32, NonZeroU64};
    use haldir_contracts::action::RequestedActionV1;
    use haldir_contracts::digest::{DigestDomain, DigestV1};
    use haldir_contracts::ids::{GateId, GateOutputEpoch, OutputSeq, PrincipalId, SourceSeq};
    use haldir_contracts::receipt::TransformationRelationV1;
    use haldir_contracts::scalar::{AsciiId, BoundedAscii, CanonicalUuidV4String};
    use haldir_contracts::session::{NcpSessionIdentityV1, NcpSourceRefV1, NcpStreamPositionV1};
    use haldir_contracts::status::NcpLeaseEvidenceV1;
    use ncp::transcript::{Tap, TapOptions};
    use proptest::prelude::*;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::thread;

    fn session() -> NcpSessionIdentityV1 {
        NcpSessionIdentityV1 {
            session_id: AsciiId::new("sess-ncp2-1").unwrap(),
            generation: CanonicalUuidV4String::from_random_bytes([1; 16]),
        }
    }

    fn output_epoch() -> GateOutputEpoch {
        GateOutputEpoch::new(CanonicalUuidV4String::from_random_bytes([5; 16]))
    }

    fn lease(
        session: &NcpSessionIdentityV1,
        epoch: GateOutputEpoch,
        term: u64,
    ) -> NcpLeaseEvidenceV1 {
        let principal = PrincipalId::new("gate.transport").unwrap();
        NcpLeaseEvidenceV1 {
            gate_transport_principal: principal.clone(),
            final_route_digest: DigestV1::compute(DigestDomain::TransportKey, b"haldir/ncp2/cmd"),
            session: session.clone(),
            authority_term: NonZeroU64::new(term).unwrap(),
            lease_id: CanonicalUuidV4String::from_random_bytes([9; 16]),
            authorized_output_epoch: epoch,
            expires_mono_ns: Some(30_000_000_000),
            issuer_principal: principal,
            holder_entity: GateId::new("gate-a").unwrap(),
            issued_at_utc_ms: 1_700_000_000_000,
            expires_at_utc_ms: 1_700_000_030_000,
        }
    }

    fn build_input(seq: u64, term: u64, action: RequestedActionV1) -> Ncp2CommandBuildInput {
        let sess = session();
        let epoch = output_epoch();
        Ncp2CommandBuildInput {
            lease: lease(&sess, epoch, term),
            session: sess,
            stream: NcpStreamPositionV1 {
                epoch,
                seq: OutputSeq::new(NonZeroU64::new(seq).unwrap()),
            },
            source: NcpSourceRefV1 {
                source_key: BoundedAscii::new("veh/uav-1/state/pose").unwrap(),
                stream_epoch: CanonicalUuidV4String::from_random_bytes([2; 16]),
                stream_seq: SourceSeq::new(NonZeroU64::new(7).unwrap()),
            },
            frame_id: BoundedAscii::new("local_ned").unwrap(),
            source_t_ns: u64::MAX - 1,
            gate_t_ns: u64::MAX,
            action,
            effective_validity_ms: 250,
        }
    }

    fn velocity_action() -> RequestedActionV1 {
        RequestedActionV1::VelocityLocalNed {
            north_mm_s: 500,
            east_mm_s: -250,
            down_mm_s: 125,
            requested_validity_ms: NonZeroU32::new(300).unwrap(),
        }
    }

    fn hold_action() -> RequestedActionV1 {
        RequestedActionV1::Hold {
            requested_validity_ms: NonZeroU32::new(300).unwrap(),
        }
    }

    fn temp_transcript_path(label: &str) -> PathBuf {
        let unique = format!(
            "haldir-ncp2-{label}-{}-{}.ncpt",
            std::process::id(),
            ncp::random_nonce()
        );
        std::env::temp_dir().join(unique)
    }

    #[test]
    fn compatibility_pin_and_contract_identity_are_deterministic() {
        let adapter = HaldirNcp2CommandAdapter::try_new().unwrap();
        assert_eq!(adapter.compatibility().ncp_version, "2.0.0-rc.7");
        assert_eq!(
            adapter.compatibility().ncp_commit,
            "51de40f4ba00d39da3d9f55898903bb7bde256dd"
        );
        assert_eq!(adapter.compatibility().spec_revision, 7);
        assert_eq!(adapter.contract().application(), "haldir.plant_command");
        assert_eq!(adapter.contract().version(), "1.0.0");
        assert_eq!(adapter.contract().identity().len(), 64);

        let id1 = adapter.compatibility().compatibility_id().unwrap();
        let id2 = NCP_V2_0_0_RC7.compatibility_id().unwrap();
        assert_eq!(id1, id2);
    }

    #[test]
    fn build_is_exact_integer_and_binds_source_key_and_u64_nanoseconds() {
        let adapter = HaldirNcp2CommandAdapter::try_new().unwrap();
        let first_input = build_input(1, 1, velocity_action());
        let first = adapter.build_command(&first_input).unwrap();
        assert!(first.is_self_consistent());
        assert!(first.source_key_is_wire_bound());
        assert_eq!(first.velocity_mm_s(), [500, -250, 125]);
        assert_eq!(first.transformation(), TransformationRelationV1::Identity);
        adapter
            .validate_exact_command(&first, &first_input)
            .unwrap();

        // Changing source_key or 1 ns at u64::MAX must change wire bytes and digest.
        let mut alt_source = first_input.clone();
        alt_source.source.source_key = BoundedAscii::new("veh/uav-1/state/other").unwrap();
        let alt_source_cmd = adapter.build_command(&alt_source).unwrap();
        assert_ne!(alt_source_cmd.body_bytes(), first.body_bytes());
        assert_ne!(alt_source_cmd.digest(), first.digest());

        let mut alt_time = first_input;
        alt_time.gate_t_ns -= 1;
        let alt_time_cmd = adapter.build_command(&alt_time).unwrap();
        assert_ne!(alt_time_cmd.body_bytes(), first.body_bytes());
        assert_ne!(alt_time_cmd.digest(), first.digest());
    }

    #[test]
    fn wire_frame_roundtrip_and_hmac_tamper_rejection() {
        let adapter = HaldirNcp2CommandAdapter::try_new().unwrap();
        let cmd = adapter
            .build_command(&build_input(1, 1, hold_action()))
            .unwrap();
        let key = ncp::Key::new(vec![0x5a; 32]).unwrap();
        let wrong_key = ncp::Key::new(vec![0xa5; 32]).unwrap();

        let frame = adapter.encode_wire_frame(&cmd, Some(&key)).unwrap();
        let decoded = adapter.decode_wire_frame(&frame, Some(&key)).unwrap();
        assert_eq!(decoded["action_kind"], "HOLD");
        assert_eq!(decoded["velocity_mm_s"], serde_json::json!([0, 0, 0]));

        // Wrong key must reject.
        assert_eq!(
            adapter.decode_wire_frame(&frame, Some(&wrong_key)),
            Err(Ncp2AdapterError::FrameDecodeFailed)
        );
        // Single bit flip in frame must reject.
        let mut tampered = frame;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            adapter.decode_wire_frame(&tampered, Some(&key)),
            Err(Ncp2AdapterError::FrameDecodeFailed)
        );
    }

    #[test]
    fn negative_controls_reject_bad_validity_bounds_and_tampering() {
        let adapter = HaldirNcp2CommandAdapter::try_new().unwrap();

        let mut zero_validity = build_input(1, 1, hold_action());
        zero_validity.effective_validity_ms = 0;
        assert_eq!(
            adapter.build_command(&zero_validity),
            Err(Ncp2AdapterError::InvalidEffectiveValidity)
        );

        let mut over_requested = build_input(1, 1, hold_action());
        over_requested.effective_validity_ms = 301;
        assert_eq!(
            adapter.build_command(&over_requested),
            Err(Ncp2AdapterError::InvalidEffectiveValidity)
        );

        let mut over_safe = build_input(NCP2_JSON_SAFE_INTEGER_MAX + 1, 1, hold_action());
        assert_eq!(
            adapter.build_command(&over_safe),
            Err(Ncp2AdapterError::ConversionOutOfRange)
        );
        over_safe.stream.seq = OutputSeq::new(NonZeroU64::new(1).unwrap());
        over_safe.lease.expires_mono_ns = None;
        assert_eq!(
            adapter.build_command(&over_safe),
            Err(Ncp2AdapterError::InvalidAuthority)
        );

        let valid_input = build_input(1, 1, velocity_action());
        let mut tampered = adapter.build_command(&valid_input).unwrap();
        tampered.digest = DigestV1::compute(DigestDomain::OutputFrame, b"tampered");
        assert!(!tampered.is_self_consistent());
        assert_eq!(
            adapter.validate_exact_command(&tampered, &valid_input),
            Err(Ncp2AdapterError::ValidatorMismatch)
        );
    }

    #[test]
    fn live_ncp2_exchange_handles_positive_negative_and_transcript_verification() {
        let adapter = HaldirNcp2CommandAdapter::try_new().unwrap();
        let key = ncp::Key::new(vec![0x33; 32]).unwrap();
        let wrong_key = ncp::Key::new(vec![0x44; 32]).unwrap();
        let transcript_path = temp_transcript_path("exchange");
        let tampered_path = temp_transcript_path("tampered");

        let (client_ch, mut owner_ch) = ncp::channel_pair(16);
        let plant = HaldirNcp2PlantOwner::new(&session());
        let mut ncp_owner = plant.into_ncp_owner(Some(key.clone())).unwrap();
        let server_thread =
            thread::spawn(move || ncp::serve_channel(&mut ncp_owner, &mut owner_ch, None));

        {
            let tap = Tap::with_options(
                &transcript_path,
                TapOptions {
                    recorder: "haldir-ncp2-test".to_owned(),
                    buffered: false,
                    key: Some(key.clone()),
                    started: None,
                },
            )
            .unwrap();
            let tapped = ncp::TappedChannel::new(client_ch, Arc::new(tap));
            let mut client = HaldirNcp2Client::try_new(tapped, Some(key.clone())).unwrap();
            client.open().unwrap();

            // 1. Positive control: VELOCITY_LOCAL_NED command accepted with disposition receipt.
            let cmd1 = adapter
                .build_command(&build_input(1, 1, velocity_action()))
                .unwrap();
            let r1 = client.submit_command(&cmd1).unwrap();
            assert_eq!(r1.disposition, "accepted_reference_model");
            assert!(!r1.applied_to_physical_plant);
            assert_eq!(r1.stream_seq, 1);
            assert_eq!(r1.authority_term, 1);

            // 2. Negative control: replay of seq=1 declined with stale_sequence; session survives.
            let replay_err = client.submit_command(&cmd1).unwrap_err();
            assert_eq!(
                replay_err,
                Ncp2AdapterError::ClientExchange {
                    code: "conflict".to_owned(),
                    reason: Some("stale_sequence".to_owned()),
                }
            );

            // 3. Positive control: HOLD with rotated authority term=2 accepted.
            let cmd2 = adapter
                .build_command(&build_input(2, 2, hold_action()))
                .unwrap();
            let r2 = client.submit_command(&cmd2).unwrap();
            assert_eq!(r2.stream_seq, 2);
            assert_eq!(r2.authority_term, 2);

            // 4. Negative control: term regression (term=1 after term=2) declined cleanly.
            let regressed = adapter
                .build_command(&build_input(3, 1, hold_action()))
                .unwrap();
            let term_err = client.submit_command(&regressed).unwrap_err();
            assert_eq!(
                term_err,
                Ncp2AdapterError::ClientExchange {
                    code: "conflict".to_owned(),
                    reason: Some("lease_term_regression".to_owned()),
                }
            );

            // 5. Negative control: wrong session declined with session_mismatch.
            let mut wrong_sess_in = build_input(3, 2, hold_action());
            wrong_sess_in.session.session_id = AsciiId::new("other-session").unwrap();
            wrong_sess_in.lease.session.session_id = AsciiId::new("other-session").unwrap();
            let wrong_sess_cmd = adapter.build_command(&wrong_sess_in).unwrap();
            let sess_err = client.submit_command(&wrong_sess_cmd).unwrap_err();
            assert_eq!(
                sess_err,
                Ncp2AdapterError::ClientExchange {
                    code: "conflict".to_owned(),
                    reason: Some("session_mismatch".to_owned()),
                }
            );

            client.close().unwrap();
        }
        let end_reason = server_thread.join().unwrap().unwrap();
        assert_eq!(end_reason, "closed");

        // Positive transcript verification with exact key.
        let report = ncp::transcript::verify(&transcript_path, Some(&key)).unwrap();
        assert!(report.ok(), "transcript problems: {:?}", report.problems);
        assert!(report.closed);
        assert_eq!(report.chain_ok, Some(true));

        // Negative transcript verification with wrong key.
        let wrong_report = ncp::transcript::verify(&transcript_path, Some(&wrong_key)).unwrap();
        assert!(!wrong_report.ok());

        // Negative transcript verification with tampered byte.
        let mut raw = std::fs::read(&transcript_path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        std::fs::write(&tampered_path, raw).unwrap();
        let bad_report = ncp::transcript::verify(&tampered_path, Some(&key)).unwrap();
        assert!(!bad_report.ok());

        let _ = std::fs::remove_file(&transcript_path);
        let _ = std::fs::remove_file(&tampered_path);
    }

    proptest! {
        #[test]
        fn arbitrary_frame_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..1024)) {
            let adapter = HaldirNcp2CommandAdapter::try_new().unwrap();
            let _ = adapter.decode_wire_frame(&bytes, None);
        }
    }
}
