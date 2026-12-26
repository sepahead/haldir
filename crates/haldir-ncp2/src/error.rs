//! Closed error classification for Haldir's experimental NCP 2 command adapter.

use core::fmt;

/// A fail-closed conversion, contract, framing, or exchange error.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Ncp2AdapterError {
    /// Effective output validity was zero or exceeded the signed action or lease ceiling.
    InvalidEffectiveValidity,
    /// A numeric field lay outside the JSON-safe integer range.
    ConversionOutOfRange,
    /// The authority lease failed local session, epoch, deadline, or interval checks.
    InvalidAuthority,
    /// The embedded NCP 2 contract document failed compilation.
    ContractInvalid,
    /// Encoding an NCP 2 frame or JSON body failed.
    FrameEncodeFailed,
    /// Decoding or authenticating an NCP 2 frame failed.
    FrameDecodeFailed,
    /// A payload failed the closed NCP 2 contract schema.
    SchemaViolation,
    /// An exact prepared command drifted from its expected semantic input or digest.
    ValidatorMismatch,
    /// An NCP 2 client call was declined, rejected, ended, or rejected locally.
    ClientExchange {
        /// Stable machine-readable classification.
        code: String,
        /// Optional contract decline or refusal reason.
        reason: Option<String>,
    },
}

impl Ncp2AdapterError {
    /// Stable machine-readable reason class.
    #[must_use]
    pub fn reason_code(&self) -> &'static str {
        match self {
            Self::InvalidEffectiveValidity => "NCP2_INVALID_EFFECTIVE_VALIDITY",
            Self::ConversionOutOfRange => "NCP2_CONVERSION_OUT_OF_RANGE",
            Self::InvalidAuthority => "NCP2_INVALID_AUTHORITY",
            Self::ContractInvalid => "NCP2_CONTRACT_INVALID",
            Self::FrameEncodeFailed => "NCP2_FRAME_ENCODE_FAILED",
            Self::FrameDecodeFailed => "NCP2_FRAME_DECODE_FAILED",
            Self::SchemaViolation => "NCP2_SCHEMA_VIOLATION",
            Self::ValidatorMismatch => "NCP2_VALIDATOR_MISMATCH",
            Self::ClientExchange { .. } => "NCP2_CLIENT_EXCHANGE_FAILED",
        }
    }
}

impl fmt::Display for Ncp2AdapterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClientExchange { code, reason } => {
                if let Some(reason) = reason {
                    write!(formatter, "NCP2_CLIENT_EXCHANGE_FAILED({code}:{reason})")
                } else {
                    write!(formatter, "NCP2_CLIENT_EXCHANGE_FAILED({code})")
                }
            }
            _ => formatter.write_str(self.reason_code()),
        }
    }
}

impl std::error::Error for Ncp2AdapterError {}
