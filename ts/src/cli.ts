// Command line for oracle owners and requesters.
import { randomBytes } from 'node:crypto';
import { parseArgs } from 'node:util';

import { address, createSolanaRpc, getBase58Decoder, type Address, type Instruction, type TransactionSigner } from '@solana/kit';

import { createSeedFile, loadSeed, loadSigner } from './files.ts';
import {
  CALLBACK,
  ERRORS,
  KEY_DELAY_SLOTS,
  ORACLE_LEN,
  STATUS,
  callbackIx,
  cancelIx,
  closeIx,
  computeUnitLimitIx,
  decodeOracle,
  decodeRequest,
  fetchOracle,
  fetchProgramData,
  fetchRequest,
  findOraclePda,
  fulfillIx,
  initOracleIx,
  prepareRequest,
  programErrorCode,
  rotateKeyIx,
  sendInstructions,
  setTermsIx,
  transferIx,
  verifyRequest,
  waitForRandomness,
  withdrawIx,
} from './sdk.ts';
import { MerkleTable } from './vrf.ts';

const HELP = `usage: node src/cli.ts <command> [flags]

  keygen      --out <seed file>
  init-oracle --authority <keypair> --seed <seed file> --fee <lamports> --penalty <lamports> --timeout <slots> [--stake <lamports>]
  rotate-key  --authority <keypair> --seed <new seed file>
  set-terms   --authority <keypair> --fee <lamports> --penalty <lamports> --timeout <slots>
  withdraw    --authority <keypair> --amount <lamports> [--to <address>]
  request     --payer <keypair> --oracle <address> [--request-seed <64 hex>] [--wait]
              [--max-fee <lamports>] [--min-penalty <lamports>] [--max-timeout <slots>]   default: the oracle's terms now
  show        <oracle or request address>
  fulfill     <request> --payer <keypair> --seed <seed file>
  cancel      <request> --payer <requester keypair>
  close       <request> --payer <requester keypair>
  verify      <request>

  --rpc <url>   default: CRYPTOMANIA_RPC, else https://api.devnet.solana.com`;

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    rpc: { type: 'string' },
    out: { type: 'string' },
    seed: { type: 'string' },
    'request-seed': { type: 'string' },
    authority: { type: 'string' },
    payer: { type: 'string' },
    oracle: { type: 'string' },
    fee: { type: 'string' },
    penalty: { type: 'string' },
    timeout: { type: 'string' },
    stake: { type: 'string' },
    'max-fee': { type: 'string' },
    'min-penalty': { type: 'string' },
    'max-timeout': { type: 'string' },
    amount: { type: 'string' },
    to: { type: 'string' },
    wait: { type: 'boolean' },
    help: { type: 'boolean' },
  },
});

const rpcUrl = values.rpc || process.env.CRYPTOMANIA_RPC || 'https://api.devnet.solana.com';
const rpc = createSolanaRpc(rpcUrl);
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const base58 = (b: Uint8Array) => getBase58Decoder().decode(b);
const print = (value: object) =>
  console.log(
    JSON.stringify(value, (_, v) => (typeof v === 'bigint' ? v.toString() : v instanceof Uint8Array ? hex(v) : v), 2),
  );

type Flag = keyof typeof values;
function need(flag: Flag): string {
  const value = values[flag];
  if (typeof value !== 'string' || !value) throw new Error(`--${flag} is required`);
  return value;
}
function units(flag: Flag): bigint {
  const value = need(flag);
  if (!/^\d+$/.test(value)) throw new Error(`--${flag} must be a whole number (lamports or slots), got "${value}"`);
  return BigInt(value);
}
function target(): Address {
  if (!positionals[1]) throw new Error('give the account address after the command');
  return address(positionals[1]);
}
const terms = () => ({ fee: units('fee'), penalty: units('penalty'), timeout: units('timeout') });
const tableFrom = (flag: 'seed' | 'out') => MerkleTable.fromSeed(loadSeed(need(flag)));

async function send(payer: TransactionSigner, ...instructions: Instruction[]) {
  return sendInstructions(rpc, payer, instructions);
}

/** A Fulfill sent in the request's own slot fails; the hash is there a moment later. */
async function sendOnceHashed(payer: TransactionSigner, instruction: Instruction) {
  for (let attempt = 1; ; attempt++) {
    try {
      return await send(payer, instruction);
    } catch (error) {
      if (programErrorCode(error) !== 6016 || attempt >= 5) throw error;
      await new Promise((r) => setTimeout(r, 500));
    }
  }
}

async function mustRequest(request: Address) {
  const account = await fetchRequest(rpc, request);
  if (!account) throw new Error(`no request at ${request}`);
  return account;
}

const commands: Record<string, () => Promise<void>> = {
  async keygen() {
    createSeedFile(need('out'));
    const table = tableFrom('out');
    print({ seedFile: values.out, publicKey: table.publicKey(), salt: base58(table.salt), root: base58(table.root) });
    console.log('Back up the seed file and keep it private. One seed serves one key: never use it for another.');
  },

  async 'init-oracle'() {
    const authority = await loadSigner(need('authority'));
    const chosen = terms();
    const stake = values.stake === undefined ? 0n : units('stake');
    const publicKey = tableFrom('seed').publicKey();
    const oracle = await findOraclePda(authority.address);
    // Stake goes after the init in the same transaction: the program cannot initialise an address
    // that already holds lamports.
    const signature = await send(
      authority,
      initOracleIx({ authority, oracle, publicKey, ...chosen }),
      ...(stake ? [transferIx(authority, oracle, stake)] : []),
    );
    print({ oracle, publicKey, stake, signature });
  },

  async 'rotate-key'() {
    const authority = await loadSigner(need('authority'));
    const oracle = await findOraclePda(authority.address);
    // Derived before any RPC call: it blocks for seconds, and an idle connection may be dropped.
    const table = tableFrom('seed');
    if (!(await fetchOracle(rpc, oracle))) throw new Error('this authority has no oracle yet; run init-oracle');
    const signature = await send(authority, rotateKeyIx({ authority, oracle, publicKey: table.publicKey() }));
    print({ oracle, publicKey: table.publicKey(), signature });
    console.log(
      `The new key takes over ${KEY_DELAY_SLOTS} slots from now. Restart the oracle node with both seed files before then.\n` +
        'Never rotate back to an earlier seed: its opened slots are public.',
    );
  },

  async 'set-terms'() {
    const authority = await loadSigner(need('authority'));
    const oracle = await findOraclePda(authority.address);
    const chosen = terms();
    print({ oracle, ...chosen, signature: await send(authority, setTermsIx({ authority, oracle, ...chosen })) });
  },

  async withdraw() {
    const authority = await loadSigner(need('authority'));
    const oracle = await findOraclePda(authority.address);
    const amount = units('amount');
    const recipient = values.to === undefined ? authority.address : address(values.to);
    const signature = await send(authority, withdrawIx({ authority, oracle, recipient, amount }));
    print({ oracle, recipient, amount, signature });
  },

  async request() {
    const requester = await loadSigner(need('payer'));
    const oracle = address(need('oracle'));
    // Random unless given: an oracle can work ahead on a seed it can guess.
    const given = values['request-seed'];
    if (given !== undefined && !/^[0-9a-fA-F]{64}$/.test(given)) throw new Error('--request-seed must be 64 hex characters');
    const seed = new Uint8Array(given ? Buffer.from(given, 'hex') : randomBytes(32));
    const optional = (flag: Flag) => (values[flag] === undefined ? undefined : units(flag));
    const { request, limits, instruction } = await prepareRequest(rpc, {
      requester,
      oracle,
      seed,
      maxFee: optional('max-fee'),
      minPenalty: optional('min-penalty'),
      maxTimeout: optional('max-timeout'),
    });
    // Printed before sending: the address is not lost if confirmation times out, and the terms
    // being accepted are on screen.
    print({ request, requestSeed: seed, ...limits });
    print({ signature: await send(requester, instruction) });
    if (values.wait) print({ randomness: await waitForRandomness(rpc, request) });
  },

  async show() {
    const account = target();
    const data = await fetchProgramData(rpc, account);
    if (!data) throw new Error(`no account at ${account}`);
    const { value: lamports } = await rpc.getBalance(account, { commitment: 'confirmed' }).send();
    if (data.length === ORACLE_LEN) return print({ type: 'oracle', address: account, lamports, ...decodeOracle(data) });
    const q = decodeRequest(data);
    print({
      type: 'request',
      address: account,
      lamports,
      ...q,
      status: Object.keys(STATUS)[q.status],
      callbackState: Object.keys(CALLBACK)[q.callbackState],
      randomness: q.status === STATUS.fulfilled ? q.randomness : null,
    });
  },

  async fulfill() {
    const request = target();
    const payer = await loadSigner(need('payer'));
    const given = values.seed ? tableFrom('seed') : undefined; // before the RPC, as above
    const account = await mustRequest(request);
    if (account.status === STATUS.pending) {
      const table = given ?? tableFrom('seed');
      if (hex(table.publicKey()) !== hex(account.salt) + hex(account.root)) {
        throw new Error('this seed is not the key of this request');
      }
      const instruction = fulfillIx({ oracle: account.oracle, request, proof: table.prove(account.vrfSlot) });
      print({ fulfilled: await sendOnceHashed(payer, instruction) });
    } else if (account.status === STATUS.cancelled || account.callbackState !== CALLBACK.waiting) {
      throw new Error('nothing to do: the request is already settled');
    }
    // Separate from Fulfill, so a failing callback cannot undo the randomness.
    if (account.callbackState === CALLBACK.waiting) {
      print({ callback: await send(payer, computeUnitLimitIx(1_400_000), await callbackIx(request, account)) });
    }
    print({ randomness: (await mustRequest(request)).randomness });
  },

  async cancel() {
    const request = target();
    const requester = await loadSigner(need('payer'));
    const { oracle } = await mustRequest(request);
    print({ cancelled: request, signature: await send(requester, cancelIx({ requester, oracle, request })) });
  },

  async close() {
    const request = target();
    const requester = await loadSigner(need('payer'));
    print({ closed: request, signature: await send(requester, closeIx({ requester, request })) });
  },

  async verify() {
    const { account, signature, proof } = await verifyRequest(rpc, target());
    print({
      verified: true,
      randomness: account.randomness,
      oracle: account.oracle,
      root: account.root,
      slot: account.vrfSlot,
      fulfillSignature: signature,
      proofBytes: proof.length,
    });
  },
};

async function main() {
  const command = positionals[0];
  if (!command || values.help) return console.log(HELP);
  if (!Object.hasOwn(commands, command)) throw new Error(`unknown command "${command}"\n${HELP}`);
  await commands[command]();
}

main().catch((error) => {
  const known = ERRORS[programErrorCode(error) ?? 0];
  const text = known ? `${known[0]} (${programErrorCode(error)}): ${known[1]}` : (error as Error).message;
  console.error(`error: ${text.replaceAll(rpcUrl, '<rpc>')}`); // the URL may carry an API key
  process.exitCode = 1;
});
