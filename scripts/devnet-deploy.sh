#!/bin/sh
# Devnet bring-up: deploy both programs, create the oracle, then one request end to end.
# Needs about 4 devnet SOL on keys/deployer.json (3q48ihPPFnCLBhDjhvRoiW3sfGe6GdJN26vdaRmZiVuo).
# Run from Git Bash at the repo root: sh scripts/devnet-deploy.sh
# Afterwards, start the node (see ts/README.md "Run an oracle") and leave it running.
set -e
cd "$(dirname "$0")/.."
export PATH="$USERPROFILE/.cargo/bin:$USERPROFILE/solana/v4.3.2/solana-release/bin:$PATH"
RPC=https://api.devnet.solana.com
K=keys

(cd programs/cryptomania && cargo build-sbf -q)
(cd programs/coinflip && cargo build-sbf -q)  # pinned to the oracle of keys/oracle-authority.json

solana balance -u devnet -k $K/deployer.json
solana program deploy -u devnet -k $K/deployer.json --program-id $K/program.json \
  programs/cryptomania/target/deploy/cryptomania.so
solana program deploy -u devnet -k $K/deployer.json --program-id $K/coinflip-program.json \
  programs/coinflip/target/deploy/coinflip.so

# Fees for the authority (init + stake) and for the node's payer.
solana transfer -u devnet -k $K/deployer.json --allow-unfunded-recipient $(solana-keygen pubkey $K/oracle-authority.json) 1.2
solana transfer -u devnet -k $K/deployer.json --allow-unfunded-recipient $(solana-keygen pubkey $K/oracle-payer.json) 0.3

cd ts
[ -f ../$K/seed1.bin ] || node src/cli.ts keygen --out ../$K/seed1.bin
node src/cli.ts init-oracle --rpc $RPC --authority ../$K/oracle-authority.json --seed ../$K/seed1.bin \
  --fee 100000 --penalty 5000000 --timeout 150 --stake 1000000000
echo "Oracle created. Start the node in another terminal, then run:"
ORACLE=$(solana find-program-derived-address CMAJcfq5BG2175jLtnQ5uFgvGNw9g1ahGss2teqSfdtK string:oracle pubkey:$(solana-keygen pubkey ../$K/oracle-authority.json) | head -1)
echo "  node src/cli.ts request --rpc $RPC --payer ../$K/deployer.json --oracle $ORACLE --wait"
