//! Gate-to-NCP-2 command construction, canonical encoding, and verification.
//!
//! Unlike NCP 1.0 JSON, this experimental NCP 2 command contract carries exact
//! integer millimeter-per-second velocities, exact decimal-encoded nanosecond
//! timestamps across the full `u64` domain, and the wire-bound `source_key`.
//! No floating-point conversion occurs on the command wire.

use haldir_contracts::action::RequestedActionV1;
use haldir_contracts::digest::{DigestDomain, DigestV1};
use haldir_contracts::receipt::TransformationRelationV1;
use haldir_contracts::scalar::BoundedAscii;
use haldir_contracts::session::{NcpSessionIdentityV1, NcpSourceRefV1, NcpStreamPositionV1};
use haldir_contracts::status::NcpLeaseEvidenceV1;
use serde_json::{Map, Value, json};

use crate::contract::{
    NCP_V2_0_0_RC7, NCP2_JSON_SAFE_INTEGER_MAX, NCP2_MAX_AUTHORITY_LEASE_MS,
    Ncp2CompatibilityRecord, OP_APPLY_COMMAND, command_contract,
};
use crate::error::Ncp2AdapterError;

/// The approved Gate input handed to the NCP 2 command adapter after `ALLOW`.
#[derive(Debug, Clone)]
pub struct Ncp2CommandBuildInput {
    /// Current session pair owned by Gate state.
    pub session: NcpSessionIdentityV1,
    /// Gate output stream position (`epoch`, `seq`).
    pub stream: NcpStreamPositionV1,
    /// Verified causal source including wire-bound `source_key`.
    pub source: NcpSourceRefV1,
    /// Validated coordinate-frame identifier from the trusted source state.
    pub frame_id: BoundedAscii<128>,
    /// Trusted source monotonic time in integer nanoseconds.
    pub source_t_ns: u64,
    /// Gate creation monotonic time in integer nanoseconds.
    pub gate_t_ns: u64,
    /// Approved semantic action (`Hold` or `VelocityLocalNed`).
    pub action: RequestedActionV1,
    /// Computed effective command validity in milliseconds.
    pub effective_validity_ms: u32,
    /// Gate's live authority lease evidence for this session and output epoch.
    pub lease: NcpLeaseEvidenceV1,
}

/// Canonical, integer-exact semantic payload of one Haldir NCP 2 command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ncp2CommandPayload {
    /// Session identity.
    pub session: NcpSessionIdentityV1,
    /// Gate output stream position.
    pub stream: NcpStreamPositionV1,
    /// Causal source reference (wire-bound including `source_key`).
    pub source: NcpSourceRefV1,
    /// Coordinate frame identifier.
    pub frame_id: BoundedAscii<128>,
    /// Exact Gate creation timestamp in nanoseconds.
    pub gate_t_ns: u64,
    /// Exact trusted source timestamp in nanoseconds.
    pub source_t_ns: u64,
    /// True for `HOLD`, false for `VELOCITY_LOCAL_NED`.
    pub is_hold: bool,
    /// Exact local-NED velocity components in integer millimeters per second.
    pub velocity_mm_s: [i32; 3],
    /// Effective validity duration in milliseconds.
    pub effective_validity_ms: u32,
    /// Authority lease metadata carried on the command.
    pub authority: NcpLeaseEvidenceV1,
}

impl Ncp2CommandPayload {
    /// Render this payload as a closed JSON object matching `apply_command`'s schema.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut authority = Map::new();
        authority.insert(
            "authority_term".to_owned(),
            json!(self.authority.authority_term.get()),
        );
        authority.insert(
            "expires_at_utc_ms".to_owned(),
            json!(self.authority.expires_at_utc_ms),
        );
        authority.insert(
            "holder_entity".to_owned(),
            json!(self.authority.holder_entity.as_str()),
        );
        authority.insert(
            "holder_principal".to_owned(),
            json!(self.authority.gate_transport_principal.as_str()),
        );
        authority.insert(
            "issued_at_utc_ms".to_owned(),
            json!(self.authority.issued_at_utc_ms),
        );
        authority.insert(
            "issuer_principal".to_owned(),
            json!(self.authority.issuer_principal.as_str()),
        );
        authority.insert(
            "lease_id".to_owned(),
            json!(self.authority.lease_id.render()),
        );

        let mut root = Map::new();
        root.insert(
            "action_kind".to_owned(),
            json!(if self.is_hold {
                "HOLD"
            } else {
                "VELOCITY_LOCAL_NED"
            }),
        );
        root.insert("authority".to_owned(), Value::Object(authority));
        root.insert(
            "effective_validity_ms".to_owned(),
            json!(self.effective_validity_ms),
        );
        root.insert("frame_id".to_owned(), json!(self.frame_id.as_str()));
        root.insert("gate_t_ns".to_owned(), json!(self.gate_t_ns.to_string()));
        root.insert(
            "session_generation".to_owned(),
            json!(self.session.generation.render()),
        );
        root.insert(
            "session_id".to_owned(),
            json!(self.session.session_id.as_str()),
        );
        root.insert(
            "source_key".to_owned(),
            json!(self.source.source_key.as_str()),
        );
        root.insert(
            "source_stream_epoch".to_owned(),
            json!(self.source.stream_epoch.render()),
        );
        root.insert(
            "source_stream_seq".to_owned(),
            json!(self.source.stream_seq.get()),
        );
        root.insert(
            "source_t_ns".to_owned(),
            json!(self.source_t_ns.to_string()),
        );
        root.insert(
            "stream_epoch".to_owned(),
            json!(self.stream.epoch.uuid().render()),
        );
        root.insert("stream_seq".to_owned(), json!(self.stream.seq.get()));
        root.insert("velocity_mm_s".to_owned(), json!(self.velocity_mm_s));
        Value::Object(root)
    }
}

/// An immutable, schema-validated NCP 2 command ready for submission.
///
/// Both `source_key` and full 64-bit nanosecond timestamps are wire-bound, and
/// velocities stay in exact integer millimeters per second (`Identity` transform).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactNcp2Command {
    pub(crate) payload: Ncp2CommandPayload,
    pub(crate) body_bytes: Vec<u8>,
    pub(crate) digest: DigestV1,
    pub(crate) transformation: TransformationRelationV1,
}

impl ExactNcp2Command {
    /// Borrow the canonical compact JSON bytes of the `apply_command` request body.
    #[must_use]
    pub fn body_bytes(&self) -> &[u8] {
        &self.body_bytes
    }

    /// Borrow the semantic command payload.
    #[must_use]
    pub const fn payload(&self) -> &Ncp2CommandPayload {
        &self.payload
    }

    /// Return the domain-separated SHA-256 digest of [`Self::body_bytes`].
    #[must_use]
    pub const fn digest(&self) -> DigestV1 {
        self.digest
    }

    /// Return the semantic-to-wire transformation relation (`Identity`).
    #[must_use]
    pub const fn transformation(&self) -> TransformationRelationV1 {
        self.transformation
    }

    /// Always `true`: `source_key` is serialized directly in the NCP 2 contract body.
    #[must_use]
    pub const fn source_key_is_wire_bound(&self) -> bool {
        true
    }

    /// Whether this command is a `HOLD`.
    #[must_use]
    pub const fn is_hold(&self) -> bool {
        self.payload.is_hold
    }

    /// Exact integer velocity components in millimeters per second.
    #[must_use]
    pub const fn velocity_mm_s(&self) -> [i32; 3] {
        self.payload.velocity_mm_s
    }

    /// Session identity bound to this command.
    #[must_use]
    pub const fn session(&self) -> &NcpSessionIdentityV1 {
        &self.payload.session
    }

    /// Parse the canonical body bytes back into a [`serde_json::Value`].
    ///
    /// # Errors
    /// Returns [`Ncp2AdapterError::FrameDecodeFailed`] if the internal bytes are
    /// not valid JSON.
    pub fn body_value(&self) -> Result<Value, Ncp2AdapterError> {
        serde_json::from_slice(&self.body_bytes).map_err(|_| Ncp2AdapterError::FrameDecodeFailed)
    }

    /// Check that semantic payload, canonical JSON bytes, schema, digest, and
    /// authority/hold invariants all agree.
    #[must_use]
    pub fn is_self_consistent(&self) -> bool {
        let Ok(contract) = command_contract() else {
            return false;
        };
        let hold_zero = !self.payload.is_hold || self.payload.velocity_mm_s == [0, 0, 0];
        let rebuilt_value = self.payload.to_json_value();
        let Ok(rebuilt_bytes) = serde_json::to_vec(&rebuilt_value) else {
            return false;
        };
        self.transformation == TransformationRelationV1::Identity
            && self.payload.authority.session == self.payload.session
            && self.payload.effective_validity_ms != 0
            && u64::from(self.payload.effective_validity_ms) <= NCP2_MAX_AUTHORITY_LEASE_MS
            && hold_zero
            && contract
                .check_request(OP_APPLY_COMMAND, &rebuilt_value)
                .is_none()
            && rebuilt_bytes == self.body_bytes
            && DigestV1::compute(DigestDomain::OutputFrame, &self.body_bytes) == self.digest
    }
}

/// Experimental NCP 2 command adapter pinned to `sepahead-ncp-core` `2.0.0-rc.7`.
#[derive(Debug, Clone)]
pub struct HaldirNcp2CommandAdapter {
    compat: Ncp2CompatibilityRecord,
    contract: ncp::Contract,
}

impl HaldirNcp2CommandAdapter {
    /// Construct the adapter and compile its closed NCP 2 contract.
    ///
    /// # Errors
    /// Returns [`Ncp2AdapterError::ContractInvalid`] if contract compilation fails.
    pub fn try_new() -> Result<Self, Ncp2AdapterError> {
        Ok(Self {
            compat: NCP_V2_0_0_RC7,
            contract: command_contract()?,
        })
    }

    /// Return the pinned NCP 2 compatibility metadata.
    #[must_use]
    pub const fn compatibility(&self) -> &Ncp2CompatibilityRecord {
        &self.compat
    }

    /// Borrow the compiled NCP 2 [`ncp::Contract`].
    #[must_use]
    pub const fn contract(&self) -> &ncp::Contract {
        &self.contract
    }

    /// Build and schema-validate one immutable [`ExactNcp2Command`].
    ///
    /// # Errors
    /// Rejects invalid validity bounds, out-of-range JSON integers, mismatched or
    /// malformed leases, and any schema violation.
    pub fn build_command(
        &self,
        input: &Ncp2CommandBuildInput,
    ) -> Result<ExactNcp2Command, Ncp2AdapterError> {
        validate_input(input)?;
        let (is_hold, velocity_mm_s) = match input.action {
            RequestedActionV1::Hold { .. } => (true, [0, 0, 0]),
            RequestedActionV1::VelocityLocalNed {
                north_mm_s,
                east_mm_s,
                down_mm_s,
                ..
            } => (false, [north_mm_s, east_mm_s, down_mm_s]),
        };
        let payload = Ncp2CommandPayload {
            session: input.session.clone(),
            stream: NcpStreamPositionV1 {
                epoch: input.stream.epoch,
                seq: input.stream.seq,
            },
            source: input.source.clone(),
            frame_id: input.frame_id.clone(),
            gate_t_ns: input.gate_t_ns,
            source_t_ns: input.source_t_ns,
            is_hold,
            velocity_mm_s,
            effective_validity_ms: input.effective_validity_ms,
            authority: input.lease.clone(),
        };
        let value = payload.to_json_value();
        if self
            .contract
            .check_request(OP_APPLY_COMMAND, &value)
            .is_some()
        {
            return Err(Ncp2AdapterError::SchemaViolation);
        }
        let body_bytes =
            serde_json::to_vec(&value).map_err(|_| Ncp2AdapterError::FrameEncodeFailed)?;
        let decoded: Value =
            serde_json::from_slice(&body_bytes).map_err(|_| Ncp2AdapterError::FrameDecodeFailed)?;
        if decoded != value {
            return Err(Ncp2AdapterError::ValidatorMismatch);
        }
        let digest = DigestV1::compute(DigestDomain::OutputFrame, &body_bytes);
        Ok(ExactNcp2Command {
            payload,
            body_bytes,
            digest,
            transformation: TransformationRelationV1::Identity,
        })
    }

    /// Verify that `command` is self-consistent and byte-identical to rebuilding `expected`.
    ///
    /// # Errors
    /// Returns [`Ncp2AdapterError::ValidatorMismatch`] on any divergence.
    pub fn validate_exact_command(
        &self,
        command: &ExactNcp2Command,
        expected: &Ncp2CommandBuildInput,
    ) -> Result<(), Ncp2AdapterError> {
        let rebuilt = self.build_command(expected)?;
        if !command.is_self_consistent() || &rebuilt != command {
            return Err(Ncp2AdapterError::ValidatorMismatch);
        }
        Ok(())
    }

    /// Encode `command` as a standalone authenticated (or SHA-256) NCP 2 wire frame.
    ///
    /// # Errors
    /// Rejects non-self-consistent commands or frames exceeding [`ncp::DEFAULT_BOUND`].
    pub fn encode_wire_frame(
        &self,
        command: &ExactNcp2Command,
        key: Option<&ncp::Key>,
    ) -> Result<Vec<u8>, Ncp2AdapterError> {
        if !command.is_self_consistent() {
            return Err(Ncp2AdapterError::ValidatorMismatch);
        }
        let body = command.body_value()?;
        let frame = ncp::frame::encode_with(&body, &[], key, Some(ncp::DEFAULT_BOUND))
            .map_err(|_| Ncp2AdapterError::FrameEncodeFailed)?;
        let verify = key.map_or(ncp::frame::Verify::Digest, ncp::frame::Verify::Key);
        let decoded = ncp::frame::decode_verified(frame.clone(), ncp::DEFAULT_BOUND, verify)
            .map_err(|_| Ncp2AdapterError::FrameDecodeFailed)?;
        if decoded.message != body {
            return Err(Ncp2AdapterError::ValidatorMismatch);
        }
        Ok(frame)
    }

    /// Authenticate, decode, and schema-validate one standalone NCP 2 command frame.
    ///
    /// # Errors
    /// Rejects malformed frames, digest/HMAC mismatches, attachments, and schema violations.
    pub fn decode_wire_frame(
        &self,
        frame: &[u8],
        key: Option<&ncp::Key>,
    ) -> Result<Value, Ncp2AdapterError> {
        let verify = key.map_or(ncp::frame::Verify::Digest, ncp::frame::Verify::Key);
        let decoded = ncp::frame::decode_verified(frame.to_vec(), ncp::DEFAULT_BOUND, verify)
            .map_err(|_| Ncp2AdapterError::FrameDecodeFailed)?;
        if !decoded.arrays.is_empty() {
            return Err(Ncp2AdapterError::SchemaViolation);
        }
        if self
            .contract
            .check_request(OP_APPLY_COMMAND, &decoded.message)
            .is_some()
        {
            return Err(Ncp2AdapterError::SchemaViolation);
        }
        Ok(decoded.message)
    }
}

fn validate_input(input: &Ncp2CommandBuildInput) -> Result<(), Ncp2AdapterError> {
    if input.effective_validity_ms == 0
        || input.effective_validity_ms > input.action.requested_validity_ms().get()
        || u64::from(input.effective_validity_ms) > NCP2_MAX_AUTHORITY_LEASE_MS
    {
        return Err(Ncp2AdapterError::InvalidEffectiveValidity);
    }
    if input.stream.seq.get() > NCP2_JSON_SAFE_INTEGER_MAX
        || input.source.stream_seq.get() > NCP2_JSON_SAFE_INTEGER_MAX
    {
        return Err(Ncp2AdapterError::ConversionOutOfRange);
    }
    let lease = &input.lease;
    if lease.session != input.session
        || lease.authorized_output_epoch != input.stream.epoch
        || lease.expires_mono_ns.is_none()
    {
        return Err(Ncp2AdapterError::InvalidAuthority);
    }
    if lease.authority_term.get() > NCP2_JSON_SAFE_INTEGER_MAX
        || lease.issued_at_utc_ms > NCP2_JSON_SAFE_INTEGER_MAX
        || lease.expires_at_utc_ms > NCP2_JSON_SAFE_INTEGER_MAX
    {
        return Err(Ncp2AdapterError::ConversionOutOfRange);
    }
    let interval = lease
        .expires_at_utc_ms
        .checked_sub(lease.issued_at_utc_ms)
        .ok_or(Ncp2AdapterError::InvalidAuthority)?;
    if interval == 0 || interval > NCP2_MAX_AUTHORITY_LEASE_MS {
        return Err(Ncp2AdapterError::InvalidAuthority);
    }
    Ok(())
}
