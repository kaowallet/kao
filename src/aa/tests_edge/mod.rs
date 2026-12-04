//! Edge-case tests for the ERC-4337 engine, grouped by concern. One file per area so the
//! tests stay reviewable next to the existing in-module tests; `support` carries the
//! loopback bundler every network test needs.

mod support;

mod bundler_check;
mod bundler_errors;
mod bundler_receipt;
mod bundler_send;
mod deposit_codec;
mod entrypoint_enum;
mod gas_estimate;
mod nonce_codec;
mod sender_address_codec;
mod userop_hash_eip712;
mod userop_hash_v07;
mod userop_max_cost;
mod userop_packing;
mod userop_rpc;
mod userop_unsupported;
