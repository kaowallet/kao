//! ERC-4337 account abstraction: the engine for accounts that are contracts from the first
//! transaction, with no EOA key behind them.
//!
//! An ERC-4337 account doesn't send transactions. It signs a [`UserOp`], hands it to a *bundler*
//! (an off-chain service with its own EOA), and the bundler includes it on-chain through the
//! singleton `EntryPoint` contract, which asks the account to validate the operation
//! (`validateUserOp`) and then executes it. How the account validates is entirely its own code,
//! so the signature can be any scheme a contract can verify, including a post-quantum one. This
//! is unlike EIP-7702 (`txbuilder::eip7702`), where the account is still an EOA and its
//! secp256k1 key stays in control whatever it delegates to.
//!
//! The engine is scheme-agnostic: to it a signature is opaque bytes, which the account's owner
//! ([`owner`]) produces in its validator's format. It holds
//! - [`userop`]: the operation, its packed on-chain form, and the hash an account signs,
//! - [`entrypoint`]: the `EntryPoint` deployments and the read calls a wallet makes against them
//!   (nonce, counterfactual address, deposit),
//! - [`bundler`]: the bundler's JSON-RPC API.
//!
//! On top of it sit the account implementations:
//! - [`erc7579`]: the `execute` ABI modular accounts share,
//! - [`webauthn`]: FIDO2 security-key assertions as signatures (P-256, not post-quantum),
//! - [`zerodev`]: the validator module that checks them on-chain,
//! - [`kernel`] and [`nexus`]: ZeroDev Kernel v3.3 and Biconomy Nexus 1.3.3, each owned by one
//!   security key through that validator,
//! - [`account`]: the choice between them,
//! - [`ctap`]: the USB conversation with the key itself,
//! - [`provider`]: which bundler the user chose, and its URL,
//! - [`confirm`]: asking a chain's factory where it would deploy an account, before the
//!   address is given out to be funded,
//! - [`send`]: one operation from a list of calls to its receipt,
//! - [`message`]: message signatures (ERC-1271, and ERC-6492 before the account is deployed).

pub mod account;
pub mod bundler;
pub mod confirm;
pub mod ctap;
pub mod entrypoint;
pub mod erc7579;
pub mod kernel;
pub mod message;
pub mod nexus;
pub mod owner;
pub mod pq;
pub mod provider;
pub mod send;
pub mod userop;
pub mod webauthn;
pub mod zerodev;

#[cfg(test)]
mod tests_edge;

pub use entrypoint::EntryPoint;
pub use userop::UserOp;

/// Errors from the account-abstraction layer. `Display` text is safe to show: anything a remote
/// service supplied has been escaped and clamped, and bundler URLs (which often embed an API key)
/// are redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AaError {
    /// The operation can't be expressed for this `EntryPoint` version.
    Unsupported(String),
    /// Return or revert data from an `EntryPoint` call didn't decode.
    Decode(String),
    /// The bundler couldn't be reached, or its reply wasn't valid JSON-RPC.
    Transport(String),
    /// The bundler answered with a JSON-RPC error: a rejected operation (`AAxx` validation
    /// codes arrive in `message`) or an unsupported method.
    Rejected { code: i64, message: String },
    /// The bundler's answer contradicts what was asked: another chain, an `EntryPoint` it
    /// doesn't serve, or a hash for a different operation than the one signed.
    Mismatch(String),
    /// The signer refused or failed.
    Signer(String),
}

impl std::fmt::Display for AaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported(s) | Self::Decode(s) | Self::Mismatch(s) | Self::Signer(s) => {
                write!(f, "{s}")
            }
            Self::Transport(s) => write!(f, "bundler unreachable: {s}"),
            Self::Rejected { code, message } => write!(f, "bundler error {code}: {message}"),
        }
    }
}

impl std::error::Error for AaError {}
