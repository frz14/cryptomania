#!/bin/sh
# Builds the programs and runs the LiteSVM suite. The test copy of coinflip is pinned to a
# throwaway oracle authority made here (tests/fixtures, gitignored, never funded).
set -e
cd "$(dirname "$0")"
export PATH="$USERPROFILE/.cargo/bin:$USERPROFILE/solana/v4.3.2/solana-release/bin:$PATH"
KEY=tests/fixtures/test-oracle-authority.json
[ -f $KEY ] || solana-keygen new --no-bip39-passphrase --silent -o $KEY >/dev/null
TEST_ORACLE=$(solana find-program-derived-address CMAJcfq5BG2175jLtnQ5uFgvGNw9g1ahGss2teqSfdtK string:oracle pubkey:$(solana-keygen pubkey $KEY) | head -1)
(cd cryptomania && cargo build-sbf -q)
(cd coinflip && cargo build-sbf -q)
(cd coinflip && COINFLIP_ORACLE=$TEST_ORACLE cargo build-sbf -q --sbf-out-dir ../tests/fixtures/build)
(cd coinflip && cargo build-sbf -q)  # leave the devnet build in target/deploy
(cd tests/evil-callback && cargo build-sbf -q)
(cd sdk && cargo +stable-x86_64-pc-windows-msvc test -q)
(cd tests && cargo +stable-x86_64-pc-windows-msvc test -q -- --nocapture "$@")
