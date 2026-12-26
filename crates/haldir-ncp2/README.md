# `haldir-ncp2`

Experimental NCP 2 command contract, adapter, and in-process reference-plant owner for Haldir.

## Scope and pin

- Pins `sepahead-ncp-core` `2.0.0-rc.7` (NCP 2 specification revision 7 at commit `51de40f4ba00d39da3d9f55898903bb7bde256dd`).
- Defines the closed contract [`contracts/haldir.plant_command.v1.json`](contracts/haldir.plant_command.v1.json) (`application: "haldir.plant_command"`, `version: "1.0.0"`, operation `apply_command`).
- Carries exact integer `velocity_mm_s: [i32; 3]`, exact decimal-encoded 64-bit nanosecond timestamps (`gate_t_ns`, `source_t_ns`), and the wire-bound `source_key`, eliminating NCP 1.0's floating-point projection and correlation-only `source_key`.
- Exercises authenticated (`HMAC-SHA-256`) and unkeyed (`SHA-256`) NCP 2 request/response exchanges with non-physical reference disposition receipts (`applied_to_physical_plant: false`) and offline transcript verification (`ncp::transcript::verify`).

## Explicit boundary

- Haldir's active P0 `assurance-reference-v1` Gate (`haldir-gate`, `haldir-ncp10`, `haldir-transport-zenoh`) remains pinned to NCP `1.0.0-rc.1` (`2819dae3b6338bb1df6d105ebb5b7433936a993d`) under signed lineage epoch 21.
- Moving Gate's active wire pin out of `tools/pins.toml` requires an owner-approved epoch-22 lineage transition and an upstream NCP 2 authority profile.
- This crate is not production ready, certified, airworthy, or qualified for physical plant actuation.
