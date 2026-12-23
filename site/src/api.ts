// HTTP in front of the hosted node: routes, input checks, CORS. Knows nothing about Cloudflare.

export type Reply = {
  status: number;
  body: unknown;
  retryAfter?: number;
  /** There is something for the node to do now. */
  wake?: boolean;
};

export type Backend = {
  stats(): Promise<Reply>;
  list(limit: number): Promise<Reply>;
  one(request: string, ip: string): Promise<Reply>;
  roll(ip: string): Promise<Reply>;
  poke(request: string, ip: string): Promise<Reply>;
};

export const ok = (body: unknown): Reply => ({ status: 200, body });
export const fail = (status: number, error: string, message: string, retryAfter?: number): Reply => ({
  status,
  body: { error, message },
  retryAfter,
});

/** RPC URLs carry an API key, and fetch errors like to repeat the URL. */
export function redact(line: string, urls: (string | undefined)[]): string {
  for (const url of urls) if (url) line = line.replaceAll(url, '<rpc>');
  return line.replace(/(api[-_]?key=)[^&"\\\s]+/gi, '$1<redacted>');
}

const ADDRESS = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const badAddress = () => fail(400, 'bad_address', 'That is not a Solana address.');

async function route(request: Request, backend: Backend): Promise<[Reply, cache?: string]> {
  const { pathname, searchParams } = new URL(request.url);
  const ip = request.headers.get('cf-connecting-ip') ?? 'unknown';
  const only = (method: string) =>
    request.method === method ? null : fail(405, 'method_not_allowed', `Use ${method} for this address.`);

  if (pathname === '/api/stats') return only('GET') ? [only('GET')!] : [await backend.stats(), 'public, max-age=10'];
  if (pathname === '/api/requests') {
    if (only('GET')) return [only('GET')!];
    const limit = searchParams.get('limit') ?? '50';
    if (!/^[1-9]\d{0,3}$/.test(limit)) return [fail(400, 'bad_limit', 'limit is a number from 1 to 100.')];
    return [await backend.list(Math.min(Number(limit), 100)), 'public, max-age=2'];
  }
  if (pathname.startsWith('/api/request/')) {
    if (only('GET')) return [only('GET')!];
    const address = pathname.slice('/api/request/'.length);
    return [ADDRESS.test(address) ? await backend.one(address, ip) : badAddress()];
  }
  if (pathname === '/api/roll') return [only('POST') ?? (await backend.roll(ip))];
  if (pathname === '/api/poke') {
    if (only('POST')) return [only('POST')!];
    const text = await request.text();
    let address: unknown;
    try {
      address = text.length <= 200 ? JSON.parse(text)?.request : undefined;
    } catch {
      address = undefined;
    }
    if (typeof address !== 'string' || !ADDRESS.test(address)) return [badAddress()];
    return [await backend.poke(address, ip)];
  }
  return [fail(404, 'not_found', 'There is no API at this address.')];
}

export async function handleApi(
  request: Request,
  backend: Backend,
  log: (event: string, fields: Record<string, unknown>) => void,
): Promise<Response> {
  // GET is open to any site; POST is not offered cross-origin.
  const open = { 'access-control-allow-origin': '*' };
  if (request.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: { ...open, 'access-control-allow-methods': 'GET', 'access-control-max-age': '86400' },
    });
  }
  let reply: Reply;
  let cache: string | undefined;
  try {
    [reply, cache] = await route(request, backend);
  } catch (error) {
    log('api_error', { path: new URL(request.url).pathname, error: (error as Error).message });
    reply = fail(503, 'unavailable', 'The node cannot reach devnet right now. Try again in a moment.');
  }
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    'cache-control': reply.status === 200 ? (cache ?? 'no-store') : 'no-store',
    'x-content-type-options': 'nosniff',
    ...(request.method === 'GET' ? open : {}),
    ...(reply.retryAfter ? { 'retry-after': String(reply.retryAfter) } : {}),
  };
  return new Response(JSON.stringify(reply.body), { status: reply.status, headers });
}
