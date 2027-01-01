# Changelog

All notable changes to this project are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Initial release shape: contest-file schema `devils-seat/v1` (attack /
  excluded_evidence / resolution / dissent), strict canonical JSON dialect
  with CPython-parity KATs, hash chain with `DEVILS-SEAT-GENESIS`, and the
  fail-closed laws (1 schema / 10 tamper / 20 ordering / 21 no-exclusions /
  22 unreverified / 23 no-resolution).
- CLI verbs `validate`, `resolve`, `backfill-estop`, `new`, `append`.
- KAT #1: quilt-mhs PR #3 estop arc backfilled from real receipts
  (3 confirmed attacks with executable repros, 7 exclusions, resolution +
  re-verify, real tape-cell timestamps); byte-pinned vs CPython replica.
- KAT #2 (generality kill test): exp16 T-MAP witnessed-absence contest
  under the UNCHANGED schema — FIT, resolution by re-affirmation with
  empty fix_commits.
