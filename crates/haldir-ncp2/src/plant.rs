//! Experimental in-process NCP 2 reference-plant owner and typed client.
//!
//! This module exercises real NCP 2 request/response exchanges over `sepahead-ncp-core`
//! and returns explicit non-physical disposition receipts. It does not control a
//! physical plant, authenticate a remote transport principal, or replace Haldir's
//! epoch-21 Gate runtime (`haldir-gate` + `haldir-ncp10`).

use std::collections::BTreeMap;

use haldir_contracts::session::NcpSessionIdentityV1;
use serde_json::{Value, json};

use crate::adapter::ExactNcp2Command;
use crate::contract::{
    NCP2_JSON_SAFE_INTEGER_MAX, NCP2_MAX_AUTHORITY_LEASE_MS, OP_APPLY_COMMAND, command_contract,
};
use crate::error::Ncp2AdapterError;

/// Explicit non-physical disposition receipt returned by [`HaldirNcp2PlantOwner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ncp2DispositionReceipt {
    /// Closed disposition label (`accepted_reference_model`).
    pub disposition: String,
    /// Always `false`: this reference handler never actuates a physical plant.
    pub applied_to_physical_plant: bool,
    /// NCP 2 request frame digest echoed by the owner.
    pub request_digest: String,
    /// Bound session identifier.
    pub session_id: String,
    /// Bound session generation UUID.
    pub session_generation: String,
    /// Accepted Gate output stream epoch UUID.
    pub stream_epoch: String,
    /// Accepted Gate output stream sequence number.
    pub stream_seq: u64,
    /// Accepted commander authority term.
    pub authority_term: u64,
    /// Accepted effective validity in milliseconds.
    pub effective_validity_ms: u32,
}

impl Ncp2DispositionReceipt {
    /// Parse and validate a closed disposition receipt returned by `apply_command`.
    ///
    /// # Errors
    /// Returns [`Ncp2AdapterError::SchemaViolation`] if any field is missing,
    /// malformed, or claims physical plant application.
    pub fn from_response_value(value: &Value) -> Result<Self, Ncp2AdapterError> {
        let contract = command_contract()?;
        if contract.check_result(OP_APPLY_COMMAND, value).is_some() {
            return Err(Ncp2AdapterError::SchemaViolation);
        }
        let obj = value.as_object().ok_or(Ncp2AdapterError::SchemaViolation)?;
        let disposition = required_str(obj, "disposition")?.to_owned();
        let applied_to_physical_plant = obj
            .get("applied_to_physical_plant")
            .and_then(Value::as_bool)
            .ok_or(Ncp2AdapterError::SchemaViolation)?;
        if disposition != "accepted_reference_model" || applied_to_physical_plant {
            return Err(Ncp2AdapterError::SchemaViolation);
        }
        let validity_u64 = required_u64(obj, "effective_validity_ms")?;
        let effective_validity_ms =
            u32::try_from(validity_u64).map_err(|_| Ncp2AdapterError::SchemaViolation)?;
        Ok(Self {
            disposition,
            applied_to_physical_plant,
            request_digest: required_str(obj, "request_digest")?.to_owned(),
            session_id: required_str(obj, "session_id")?.to_owned(),
            session_generation: required_str(obj, "session_generation")?.to_owned(),
            stream_epoch: required_str(obj, "stream_epoch")?.to_owned(),
            stream_seq: required_u64(obj, "stream_seq")?,
            authority_term: required_u64(obj, "authority_term")?,
            effective_validity_ms,
        })
    }
}

/// Pure, deterministic in-process NCP 2 reference-plant handler.
///
/// Uses ordered [`BTreeMap`] state so iteration order is deterministic.
/// `validate` mutates no state and returns structured [`ncp::conflict`] declines
/// for session mismatch, replay/stale sequence, lease regression, invalid
/// validity, or non-zero velocity on `HOLD`.
#[derive(Debug)]
pub struct HaldirNcp2PlantOwner {
    expected_session_id: String,
    expected_session_generation: String,
    highest_stream_seq: BTreeMap<String, u64>,
    highest_authority_term: u64,
    accepted_commands: u64,
}

impl HaldirNcp2PlantOwner {
    /// Construct a reference-plant owner bound to one expected session pair.
    #[must_use]
    pub fn new(expected_session: &NcpSessionIdentityV1) -> Self {
        Self {
            expected_session_id: expected_session.session_id.as_str().to_owned(),
            expected_session_generation: expected_session.generation.render(),
            highest_stream_seq: BTreeMap::new(),
            highest_authority_term: 0,
            accepted_commands: 0,
        }
    }

    /// Number of commands accepted by this reference-plant instance.
    #[must_use]
    pub const fn accepted_commands(&self) -> u64 {
        self.accepted_commands
    }

    /// Highest commander authority term observed so far, or `0` before the first command.
    #[must_use]
    pub const fn highest_authority_term(&self) -> u64 {
        self.highest_authority_term
    }

    /// Build a ready-to-serve [`ncp::Owner`] wrapping this handler.
    ///
    /// # Errors
    /// Returns [`Ncp2AdapterError::ContractInvalid`] if contract compilation fails.
    pub fn into_ncp_owner(
        self,
        key: Option<ncp::Key>,
    ) -> Result<ncp::Owner<Self>, Ncp2AdapterError> {
        let mut owner = ncp::Owner::new(command_contract()?, self);
        if let Some(key) = key {
            owner = owner.with_key(key);
        }
        Ok(owner)
    }

    fn parse_and_check(&self, body: &Value) -> Result<ParsedCommand, ncp::Invalid> {
        let Some(obj) = body.as_object() else {
            return Err(ncp::declined("request body must be a JSON object"));
        };
        let session_id = req_str(obj, "session_id")?;
        let session_generation = req_str(obj, "session_generation")?;
        if session_id != self.expected_session_id
            || session_generation != self.expected_session_generation
        {
            return Err(ncp::conflict(
                "session_mismatch",
                "command session pair differs from bound reference-plant session",
            ));
        }

        let stream_epoch = req_str(obj, "stream_epoch")?;
        let stream_seq = req_u64(obj, "stream_seq")?;
        if stream_seq == 0 || stream_seq > NCP2_JSON_SAFE_INTEGER_MAX {
            return Err(ncp::conflict("stale_sequence", "stream_seq out of range"));
        }
        if let Some(&last_seq) = self.highest_stream_seq.get(stream_epoch)
            && stream_seq <= last_seq
        {
            return Err(ncp::conflict(
                "stale_sequence",
                "stream_seq must strictly advance within stream_epoch",
            ));
        }

        let gate_t_ns_str = req_str(obj, "gate_t_ns")?;
        let source_t_ns_str = req_str(obj, "source_t_ns")?;
        if !is_canonical_u64_decimal(gate_t_ns_str) || !is_canonical_u64_decimal(source_t_ns_str) {
            return Err(ncp::declined(
                "nanosecond timestamps must be canonical u64 decimal",
            ));
        }

        let frame_id = req_str(obj, "frame_id")?;
        if frame_id.trim().is_empty() {
            return Err(ncp::conflict(
                "invalid_frame_id",
                "frame_id must be non-blank",
            ));
        }

        let action_kind = req_str(obj, "action_kind")?;
        let velocity = obj
            .get("velocity_mm_s")
            .and_then(Value::as_array)
            .ok_or_else(|| ncp::conflict("invalid_action", "velocity_mm_s must be a 3-array"))?;
        if velocity.len() != 3 {
            return Err(ncp::conflict(
                "invalid_action",
                "velocity_mm_s must have 3 integer components",
            ));
        }
        let mut vel = [0i32; 3];
        for (slot, item) in vel.iter_mut().zip(velocity.iter()) {
            let raw = item
                .as_i64()
                .ok_or_else(|| ncp::conflict("invalid_action", "velocity component must be i64"))?;
            *slot = i32::try_from(raw)
                .map_err(|_| ncp::conflict("invalid_action", "velocity component exceeds i32"))?;
        }
        if action_kind == "HOLD" && vel != [0, 0, 0] {
            return Err(ncp::conflict(
                "invalid_action",
                "HOLD requires exact zero velocity [0, 0, 0]",
            ));
        }

        let validity = req_u64(obj, "effective_validity_ms")?;
        if validity == 0 || validity > NCP2_MAX_AUTHORITY_LEASE_MS {
            return Err(ncp::conflict(
                "invalid_validity",
                "effective_validity_ms must be between 1 and 60000 ms",
            ));
        }

        let Some(auth) = obj.get("authority").and_then(Value::as_object) else {
            return Err(ncp::declined("authority object is required"));
        };
        let authority_term = req_u64(auth, "authority_term")?;
        if authority_term == 0 || authority_term < self.highest_authority_term {
            return Err(ncp::conflict(
                "lease_term_regression",
                "authority_term must not regress below the highest observed term",
            ));
        }
        let issued = req_u64(auth, "issued_at_utc_ms")?;
        let expires = req_u64(auth, "expires_at_utc_ms")?;
        let Some(interval) = expires.checked_sub(issued) else {
            return Err(ncp::conflict(
                "lease_expired",
                "lease expires_at_utc_ms precedes issued_at_utc_ms",
            ));
        };
        if interval == 0 || interval > NCP2_MAX_AUTHORITY_LEASE_MS || validity > interval {
            return Err(ncp::conflict(
                "lease_expired",
                "lease interval is invalid or shorter than effective_validity_ms",
            ));
        }

        Ok(ParsedCommand {
            session_id: session_id.to_owned(),
            session_generation: session_generation.to_owned(),
            stream_epoch: stream_epoch.to_owned(),
            stream_seq,
            authority_term,
            effective_validity_ms: validity,
        })
    }
}

struct ParsedCommand {
    session_id: String,
    session_generation: String,
    stream_epoch: String,
    stream_seq: u64,
    authority_term: u64,
    effective_validity_ms: u64,
}

impl ncp::Handler for HaldirNcp2PlantOwner {
    fn validate(&mut self, request: &ncp::Request<'_>) -> Result<(), ncp::Invalid> {
        if !request.decoded.arrays.is_empty() {
            return Err(ncp::declined("binary attachments are not accepted"));
        }
        if request.op != OP_APPLY_COMMAND {
            return Err(ncp::declined("unknown operation"));
        }
        let _ = self.parse_and_check(request.body)?;
        Ok(())
    }

    fn execute(&mut self, request: &ncp::Request<'_>) -> Result<ncp::Reply, ncp::AppError> {
        let parsed = self
            .parse_and_check(request.body)
            .map_err(|_| std::io::Error::other("prevalidated command failed replay check"))?;
        self.highest_stream_seq
            .insert(parsed.stream_epoch.clone(), parsed.stream_seq);
        if parsed.authority_term > self.highest_authority_term {
            self.highest_authority_term = parsed.authority_term;
        }
        self.accepted_commands = self
            .accepted_commands
            .checked_add(1)
            .ok_or_else(|| std::io::Error::other("accepted command counter overflow"))?;

        let response = json!({
            "disposition": "accepted_reference_model",
            "applied_to_physical_plant": false,
            "request_digest": request.identity,
            "session_id": parsed.session_id,
            "session_generation": parsed.session_generation,
            "stream_epoch": parsed.stream_epoch,
            "stream_seq": parsed.stream_seq,
            "authority_term": parsed.authority_term,
            "effective_validity_ms": parsed.effective_validity_ms,
        });
        Ok(ncp::Reply::from(response))
    }
}

/// Typed NCP 2 client for submitting [`ExactNcp2Command`] values to a reference plant.
pub struct HaldirNcp2Client<C: ncp::Channel> {
    inner: ncp::Client<C>,
}

impl<C: ncp::Channel> HaldirNcp2Client<C> {
    /// Wrap a channel in a typed NCP 2 client bound to `haldir.plant_command`.
    ///
    /// # Errors
    /// Returns [`Ncp2AdapterError::ContractInvalid`] if contract compilation fails.
    pub fn try_new(channel: C, key: Option<ncp::Key>) -> Result<Self, Ncp2AdapterError> {
        let mut client = ncp::Client::new(channel, &command_contract()?);
        if let Some(key) = key {
            client = client.with_key(key);
        }
        Ok(Self { inner: client })
    }

    /// Open the NCP 2 session.
    ///
    /// # Errors
    /// Returns [`Ncp2AdapterError::ClientExchange`] if opening is rejected or fails.
    pub fn open(&mut self) -> Result<Value, Ncp2AdapterError> {
        self.inner.open().map_err(map_client_error)
    }

    /// Submit one immutable, self-consistent [`ExactNcp2Command`] and validate its receipt.
    ///
    /// # Errors
    /// Rejects tampered commands before sending; propagates declines, session
    /// endings, or receipt mismatches fail-closed.
    pub fn submit_command(
        &mut self,
        command: &ExactNcp2Command,
    ) -> Result<Ncp2DispositionReceipt, Ncp2AdapterError> {
        if !command.is_self_consistent() {
            return Err(Ncp2AdapterError::ValidatorMismatch);
        }
        let body = command.body_value()?;
        let result = self
            .inner
            .call(OP_APPLY_COMMAND, body, &[])
            .map_err(map_client_error)?;
        let resp_body = result
            .message
            .get("body")
            .ok_or(Ncp2AdapterError::SchemaViolation)?;
        let resp_request = result
            .message
            .get("request")
            .and_then(Value::as_str)
            .ok_or(Ncp2AdapterError::SchemaViolation)?;
        let receipt = Ncp2DispositionReceipt::from_response_value(resp_body)?;
        if receipt.session_id != command.payload().session.session_id.as_str()
            || receipt.session_generation != command.payload().session.generation.render()
            || receipt.stream_epoch != command.payload().stream.epoch.uuid().render()
            || receipt.stream_seq != command.payload().stream.seq.get()
            || receipt.authority_term != command.payload().authority.authority_term.get()
            || receipt.effective_validity_ms != command.payload().effective_validity_ms
            || receipt.request_digest != resp_request
        {
            return Err(Ncp2AdapterError::ValidatorMismatch);
        }
        Ok(receipt)
    }

    /// Close the NCP 2 session cleanly.
    ///
    /// # Errors
    /// Returns [`Ncp2AdapterError::ClientExchange`] if closing fails.
    pub fn close(mut self) -> Result<(), Ncp2AdapterError> {
        self.inner.close().map_err(map_client_error)
    }
}

fn map_client_error(error: ncp::Error) -> Ncp2AdapterError {
    let code = error.code().unwrap_or("usage").to_owned();
    let reason = error.reason().map(str::to_owned);
    Ncp2AdapterError::ClientExchange { code, reason }
}

fn required_str<'a>(
    obj: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<&'a str, Ncp2AdapterError> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or(Ncp2AdapterError::SchemaViolation)
}

fn required_u64(obj: &serde_json::Map<String, Value>, key: &str) -> Result<u64, Ncp2AdapterError> {
    obj.get(key)
        .and_then(Value::as_u64)
        .ok_or(Ncp2AdapterError::SchemaViolation)
}

fn req_str<'a>(
    obj: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<&'a str, ncp::Invalid> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| ncp::declined(format!("missing string field {key}")))
}

fn req_u64(obj: &serde_json::Map<String, Value>, key: &str) -> Result<u64, ncp::Invalid> {
    obj.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| ncp::declined(format!("missing integer field {key}")))
}

fn is_canonical_u64_decimal(value: &str) -> bool {
    if value.is_empty() || (value.len() > 1 && value.starts_with('0')) {
        return false;
    }
    value.bytes().all(|b| b.is_ascii_digit()) && value.parse::<u64>().is_ok()
}
