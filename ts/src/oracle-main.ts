// Runs the oracle node. Flags or environment variables; see ../README.md.
import { parseArgs } from 'node:util';

import { address, createSolanaRpc, createSolanaRpcSubscriptions } from '@solana/kit';

import { loadSeed, loadSigner } from './files.ts';
import { OracleNode, type Log } from './oracle.ts';
import { fetchOracle, findOraclePda } from './sdk.ts';
import { MerkleTable } from './vrf.ts';

const { values } = parseArgs({
  options: {
    rpc: { type: 'string' },
    ws: { type: 'string' },
    seed: { type: 'string', multiple: true },
    payer: { type: 'string' },
    authority: { type: 'string' },
    oracle: { type: 'string' },
    'poll-ms': { type: 'string' },
  },
});
const env = process.env;
const rpcUrl = values.rpc || env.CRYPTOMANIA_RPC;
const wsUrl = values.ws || env.CRYPTOMANIA_WS;

// RPC URLs often carry an API key, and fetch errors like to repeat the URL.
function redact(line: string): string {
  for (const url of [rpcUrl, wsUrl]) if (url) line = line.replaceAll(url, '<rpc>');
  return line.replace(/(api[-_]?key=)[^&"\\\s]+/gi, '$1<redacted>');
}
const log: Log = (event, fields = {}) => {
  const entry = { t: new Date().toISOString(), event, ...fields };
  console.log(redact(JSON.stringify(entry, (_, v) => (typeof v === 'bigint' ? v.toString() : v))));
};

async function main() {
  const payerPath = values.payer || env.CRYPTOMANIA_PAYER;
  const seedPaths = values.seed ?? env.CRYPTOMANIA_SEEDS?.split(',').filter(Boolean) ?? [];
  const authority = values.authority || env.CRYPTOMANIA_AUTHORITY;
  const oracleAddress = values.oracle || env.CRYPTOMANIA_ORACLE;
  const pollMs = Number(values['poll-ms'] || env.CRYPTOMANIA_POLL_MS || 1000);
  if (!rpcUrl) throw new Error('set --rpc or CRYPTOMANIA_RPC');
  if (!payerPath) throw new Error('set --payer or CRYPTOMANIA_PAYER (the keypair that pays transaction fees)');
  if (!seedPaths.length) throw new Error('set --seed (once per key) or CRYPTOMANIA_SEEDS (comma separated)');
  if (!authority && !oracleAddress) throw new Error('set --authority or --oracle');
  if (!Number.isInteger(pollMs) || pollMs < 100) throw new Error('--poll-ms must be a whole number, 100 or more');

  // Keys are derived before the first RPC call: it blocks for seconds, long enough for a server to
  // drop the idle connection.
  const payer = await loadSigner(payerPath);
  const tables = seedPaths.map((path) => {
    const start = Date.now();
    const table = MerkleTable.fromSeed(loadSeed(path));
    log('key_loaded', { root: Buffer.from(table.root).toString('hex'), ms: Date.now() - start });
    return table;
  });
  const rpc = createSolanaRpc(rpcUrl);
  const oracle = oracleAddress ? address(oracleAddress) : await findOraclePda(address(authority!));
  if (!(await fetchOracle(rpc, oracle))) throw new Error(`oracle ${oracle} does not exist; run init-oracle first`);

  const stop = new AbortController();
  for (const signal of ['SIGINT', 'SIGTERM'] as const) process.once(signal, () => stop.abort());
  const rpcSubscriptions = wsUrl ? createSolanaRpcSubscriptions(wsUrl) : undefined;
  const node = new OracleNode({ rpc, rpcSubscriptions, oracle, payer, tables, log });
  log('started', { oracle, payer: payer.address, pollMs, websocket: Boolean(wsUrl) });
  await node.run({ pollMs, signal: stop.signal });
  log('stopped');
}

main().catch((error) => {
  log('fatal', { error: (error as Error).message });
  process.exitCode = 1;
});
