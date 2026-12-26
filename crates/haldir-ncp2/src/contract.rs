//! Pinned NCP 2 contract identity and compatibility metadata.

use haldir_contracts::cbor::CborWriter;
use haldir_contracts::digest::{DigestDomain, DigestV1};

use crate::error::Ncp2AdapterError;

/// Canonical operation name for a single Gate-authorized plant command.
pub const OP_APPLY_COMMAND: &str = "apply_command";

/// Largest unsigned integer represented losslessly in IEEE-754 binary64 JSON.
pub const NCP2_JSON_SAFE_INTEGER_MAX: u64 = 9_007_199_254_740_991;

/// Longest authority lease UTC interval accepted by this profile (60 seconds).
pub const NCP2_MAX_AUTHORITY_LEASE_MS: u64 = 60_000;

/// Exact UTF-8 bytes of the closed `haldir.plant_command` v1 NCP 2 contract.
pub const HALDIR_NCP2_CONTRACT_JSON: &str =
    include_str!("../contracts/haldir.plant_command.v1.json");

/// Immutable compatibility identity of this experimental NCP 2 adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ncp2CompatibilityRecord {
    /// Upstream `sepahead-ncp-core` crate version.
    pub ncp_version: &'static str,
    /// Full 40-hex `sepahead/NCP` commit pinned in `Cargo.toml`.
    pub ncp_commit: &'static str,
    /// NCP 2 specification revision implemented by the pinned core crate.
    pub spec_revision: u16,
    /// NCP 2 application name declared by the closed contract.
    pub application: &'static str,
    /// Contract semantic version string.
    pub contract_version: &'static str,
    /// Compiled `haldir-ncp2` crate version.
    pub haldir_adapter_version: &'static str,
}

/// Pinned NCP 2 revision 7 (`2.0.0-rc.7`) metadata.
pub const NCP_V2_0_0_RC7: Ncp2CompatibilityRecord = Ncp2CompatibilityRecord {
    ncp_version: "2.0.0-rc.7",
    ncp_commit: "51de40f4ba00d39da3d9f55898903bb7bde256dd",
    spec_revision: 7,
    application: "haldir.plant_command",
    contract_version: "1.0.0",
    haldir_adapter_version: env!("CARGO_PKG_VERSION"),
};

impl Ncp2CompatibilityRecord {
    /// Stable domain-separated digest covering every compatibility pin field
    /// together with the exact compiled contract identity.
    ///
    /// # Errors
    /// Returns [`Ncp2AdapterError::ContractInvalid`] if the embedded contract
    /// document fails NCP 2 compilation.
    pub fn compatibility_id(&self) -> Result<DigestV1, Ncp2AdapterError> {
        let contract = command_contract()?;
        let mut material = CborWriter::new();
        material.array_header(8);
        material.text("haldir.ncp2_compatibility_id.v1");
        material.text(self.ncp_version);
        material.text(self.ncp_commit);
        material.uint(u64::from(self.spec_revision));
        material.text(self.application);
        material.text(self.contract_version);
        material.text(contract.identity());
        material.text(self.haldir_adapter_version);
        Ok(DigestV1::compute(
            DigestDomain::Payload,
            material.as_bytes(),
        ))
    }
}

/// Compile and return the closed `haldir.plant_command` v1 NCP 2 [`ncp::Contract`].
///
/// # Errors
/// Returns [`Ncp2AdapterError::ContractInvalid`] if the embedded contract bytes
/// fail NCP 2 validation.
pub fn command_contract() -> Result<ncp::Contract, Ncp2AdapterError> {
    ncp::Contract::from_bytes(HALDIR_NCP2_CONTRACT_JSON.as_bytes().to_vec())
        .map_err(|_| Ncp2AdapterError::ContractInvalid)
}
