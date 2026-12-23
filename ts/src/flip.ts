// Plays the coinflip example on chain: Flip, wait for the oracle's callback to settle it, then Close.
// node src/flip.ts --payer ../keys/deployer.json [--guess 0|1] [--rpc URL]
// node src/flip.ts --payer ../keys/deployer.json --close <flip address>   (settle already done)
import { parseArgs } from 'node:util';
import { randomBytes } from 'node:crypto';
import { AccountRole, address, getBase64Encoder, createSolanaRpc, getAddressEncoder, getProgramDerivedAddress, getU64Encoder } from '@solana/kit';
import { PROGRAM_ID, SYSTEM_PROGRAM, computeUnitLimitIx, findRequestPda, sendInstructions } from './sdk.ts';
import { loadSigner } from './files.ts';

const COINFLIP = address('FPr7VQyBeR9FwbXbZZNJhe9xjvgdLCKazk3oH9JoVBwx');
const ORACLE = address('3EXvrzFVLn3sxAYMYLZUvF3xWfCKGenc36YV4HaBbkPp');
const STATES = ['waiting', 'won', 'lost', 'void'];

const { values } = parseArgs({ options: { payer: { type: 'string' }, guess: { type: 'string', default: '1' }, rpc: { type: 'string' }, close: { type: 'string' } } });
if (!values.payer) throw new Error('set --payer');
const rpc = createSolanaRpc(values.rpc || process.env.CRYPTOMANIA_RPC || 'https://api.devnet.solana.com');
const player = await loadSigner(values.payer);
const guess = Number(values.guess);
if (guess !== 0 && guess !== 1) throw new Error('--guess is 0 or 1');

const enc = getAddressEncoder();
const seed = new Uint8Array(randomBytes(32));
const flip = values.close ? address(values.close) : (await getProgramDerivedAddress({ programAddress: COINFLIP, seeds: ['flip', enc.encode(player.address), seed] }))[0];
const [requester] = await getProgramDerivedAddress({ programAddress: COINFLIP, seeds: ['requester'] });
const request = await findRequestPda(ORACLE, requester, enc.encode(flip) as Uint8Array);

const w = (a: typeof flip) => ({ address: a, role: AccountRole.WRITABLE });
const r = (a: typeof flip) => ({ address: a, role: AccountRole.READONLY });
const accounts = (tail: ReturnType<typeof r>[]) => [{ address: player.address, role: AccountRole.WRITABLE_SIGNER, signer: player }, w(flip), w(requester), w(ORACLE), w(request), ...tail];

const data = new Uint8Array(50);
data.set([0], 0);
data.set(seed, 1);
data[33] = guess;
data.set(getU64Encoder().encode(100_000n), 34); // max fee
data.set(getU64Encoder().encode(5_000_000n), 42); // min penalty
if (!values.close) {
const flipSig = await sendInstructions(rpc, player, [
  computeUnitLimitIx(400_000),
  { programAddress: COINFLIP, accounts: accounts([r(SYSTEM_PROGRAM), r(PROGRAM_ID)]), data },
]);
console.log(JSON.stringify({ flip, request, guess, flipSig }));
}

const started = Date.now();
let state = 0;
let randomness = '';
while (Date.now() - started < 180_000) {
  await new Promise((res) => setTimeout(res, 4000));
  const { value } = await rpc.getAccountInfo(flip, { encoding: 'base64', commitment: 'confirmed' }).send().catch(() => ({ value: null }));
  if (!value || value.owner !== COINFLIP) continue;
  const d = getBase64Encoder().encode(value.data[0]);
  if (d[105] !== 0) {
    state = d[105];
    randomness = Buffer.from(d.slice(72, 104)).toString('hex');
    break;
  }
}
if (!state) throw new Error(`flip ${flip} not settled after 180 s`);
const closeSig = await sendInstructions(rpc, player, [
  { programAddress: COINFLIP, accounts: accounts([r(PROGRAM_ID), r(SYSTEM_PROGRAM)]), data: new Uint8Array([3]) },
]);
console.log(JSON.stringify({ result: STATES[state], randomness, seconds: Math.round((Date.now() - started) / 1000), closeSig }));
