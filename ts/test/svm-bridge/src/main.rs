//! LiteSVM over stdin/stdout: one command line in, one JSON line out.

use std::io::{BufRead, Write};

use litesvm::{types::TransactionMetadata, LiteSVM};
use serde_json::{json, Value};
use solana_address::Address;
use solana_hash::Hash;
use solana_slot_hashes::SlotHashes;
use solana_transaction::versioned::VersionedTransaction;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// A made-up bank hash per slot; test/svm.ts computes the same one.
fn slot_hash(slot: u64) -> Hash {
    let mut bytes = [0u8; 32];
    bytes.chunks_mut(8).for_each(|c| c.copy_from_slice(&slot.to_le_bytes()));
    Hash::new_from_array(bytes)
}

fn outcome(err: Value, meta: &TransactionMetadata) -> Value {
    let inner: Vec<Vec<Value>> = meta
        .inner_instructions
        .iter()
        .map(|list| {
            list.iter()
                .map(|i| {
                    let c = &i.instruction;
                    json!({ "programIdIndex": c.program_id_index, "accounts": c.accounts, "data": hex(&c.data) })
                })
                .collect()
        })
        .collect();
    json!({ "err": err, "logs": meta.logs, "inner": inner })
}

fn main() {
    // No blockhash check: the fake RPC hands out a fresh blockhash per call, as a chain would.
    let mut svm = LiteSVM::new().with_blockhash_check(false);
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut p = line.splitn(3, ' ');
        let (cmd, a, b) = (p.next().unwrap(), p.next().unwrap_or(""), p.next().unwrap_or(""));
        let address = || a.parse::<Address>().unwrap();
        let reply = match cmd {
            "load" => {
                svm.add_program_from_file(address(), b).unwrap();
                json!({})
            }
            "airdrop" => {
                svm.airdrop(&address(), b.parse().unwrap()).unwrap();
                json!({})
            }
            "warp" => {
                let to: u64 = a.parse().unwrap();
                svm.warp_to_slot(to);
                // LiteSVM moves only the clock. As on a cluster, the sysvar holds the 512 slots before
                // this one, and the current slot has no hash yet.
                let past: Vec<_> = (to.saturating_sub(512)..to).map(|s| (s, slot_hash(s))).collect();
                svm.set_sysvar(&SlotHashes::new(&past));
                json!({})
            }
            "account" => match svm.get_account(&address()) {
                Some(acc) if acc.lamports > 0 => json!({
                    "lamports": acc.lamports, "owner": acc.owner.to_string(),
                    "executable": acc.executable, "data": hex(&acc.data),
                }),
                _ => Value::Null,
            },
            "send" => {
                let tx: VersionedTransaction = bincode::deserialize(&unhex(a)).unwrap();
                let result = if b == "simulate" {
                    svm.simulate_transaction(tx).map(|s| s.meta)
                } else {
                    svm.send_transaction(tx)
                };
                match result {
                    Ok(meta) => outcome(Value::Null, &meta),
                    Err(f) => outcome(serde_json::to_value(&f.err).unwrap(), &f.meta),
                }
            }
            other => panic!("unknown command {other}"),
        };
        writeln!(out, "{reply}").unwrap();
        out.flush().unwrap();
    }
}
