import { TeraboxClient, TeraboxError, errIsNum } from './terabox';
import { errorResponse, handleWebDav } from './webdav';
import { createDavStore, DavState } from './davstate';
import type { Env } from './types';
import { exactHosts, pilotRequest, safeRoot, MAX_OBJECT, readCapped } from './security';

// The Durable Object holding advisory WebDAV state (locks + dead props).
// Must be re-exported from the main bundle for the runtime to resolve the
// `DAV_STATE` binding's class_name.
export { DavState };

export interface Credential {
  username: string;
  password: string;
}

/** Constant-time string equality (see node:crypto timingSafeEqual behaviour). */
export function constantTimeEquals(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Parse the USERS mapping. Fail-closed contract: returns null when the
 * configuration is unusable — a colon-less entry, an empty password, or a
 * duplicate username must never silently drop an account or truncate a
 * password into a weaker working credential (comma is a separator:
 * `bob:h,unter` must NOT become the credential bob:h). Leading/trailing
 * whitespace is stripped from each entry; credentials must not begin or end
 * with whitespace, and commas/newlines cannot appear inside a credential.
 */
export function parseCredentials(users: string | undefined): Credential[] | null {
  if (!users) return null;
  const entries = users
    .split(/[\r\n,]+/)
    .map((line) => line.trim())
    .filter(Boolean);
  if (entries.length === 0) return null;
  const creds: Credential[] = [];
  const seen = new Set<string>();
  for (const entry of entries) {
    const idx = entry.indexOf(':');
    if (idx < 1) return null;
    const password = entry.slice(idx + 1);
    if (!password) return null;
    const username = entry.slice(0, idx);
    if (seen.has(username)) return null;
    seen.add(username);
    creds.push({ username, password });
  }
  return creds;
}

/** Cookie NAMES only (never values) for diagnostics. A bare ndus value
 *  (optionally base64-padded) is a value, not a name — it never reaches the
 *  log as one. */
export function cookieNames(cookie: string | undefined): string[] {
  const raw = (cookie || '').trim();
  if (!raw) return [];
  if (/^[^;=\s]+=*$/.test(raw)) return ['ndus'];
  const names = raw
    .split(';')
    .map((part) => {
      const eq = part.indexOf('=');
      return eq > 0 ? part.slice(0, eq).trim() : '';
    })
    .filter(Boolean);
  return [...new Set(names)];
}

function validBasicAuth(request: Request, env: Env): boolean {
  const header = request.headers.get('Authorization') || '';
  // RFC 7235 §2.1: the auth-scheme is case-insensitive ("basic", "BASIC").
  if (header.slice(0, 6).toLowerCase() !== 'basic ') return false;
  const creds = parseCredentials(env.USERS);
  if (!creds || creds.length === 0) return false;

  // RFC 7617: the challenge advertises charset="UTF-8", so the client
  // base64s the UTF-8 bytes of the credentials. `atob` alone yields one
  // char per byte (latin1), which never equals a multi-byte password —
  // decode the bytes as UTF-8 so a non-ASCII password can authenticate.
  // For ASCII (the common case) both paths produce the identical string.
  let decoded: string;
  try {
    const bytes = Uint8Array.from(atob(header.slice(6)), (char) => char.charCodeAt(0));
    decoded = new TextDecoder('utf-8').decode(bytes);
  } catch {
    return false;
  }
  const sep = decoded.indexOf(':');
  if (sep === -1) return false;
  return credsMatch(creds, decoded.slice(0, sep), decoded.slice(sep + 1));
}

/**
 * Branchless full-list comparison: every entry gets BOTH compares on every
 * attempt and the loop never exits early, so total work depends only on the
 * configured credential count — never on whether a presented username
 * exists (the `.some(a && b)` composition short-circuited the password
 * compare for unknown usernames: a credential-existence oracle). Residual:
 * constantTimeEquals still early-returns on length mismatch (node's
 * timingSafeEqual does too); length is not treated as a secret here.
 * Shared by the Basic gate and the login form.
 */
function credsMatch(creds: Credential[], username: string, password: string): boolean {
  let matched = 0;
  for (const c of creds) {
    const userOk = Number(constantTimeEquals(c.username, username));
    const passOk = Number(constantTimeEquals(c.password, password));
    matched |= userOk & passOk;
  }
  return matched === 1;
}

/**
 * Errnos meaning "the credentials/session/token presented are not
 * acceptable". Used in BOTH places that decide 401 — statusFor and the
 * fetch handler's TeraboxError branch — so the table and the Basic
 * challenge can never drift apart: a 401 without WWW-Authenticate makes
 * rclone/litmus/davfs never resend credentials, turning a mid-session
 * expiry into a permanent failure.
 *   -6 / -1 / 6: login/verification failure (expired ndus, wrong origin)
 *   -19: upstream wants a verification code
 *   450016 / 400141 / 4000023: invalid session / gate / jsToken
 */
const AUTH_ERRNOS = new Set([-6, -1, 6, -19, 450016, 400141, 4000023]);

function errnoIn(error: unknown, set: Set<number>): boolean {
  return error instanceof TeraboxError && set.has(error.errno);
}

function statusFor(error: unknown): number {
  if(error instanceof TeraboxError && error.httpStatus!==undefined){if(error.httpStatus===401||error.httpStatus===403)return error.httpStatus;if(error.httpStatus===429||error.httpStatus===509)return 429;}
  if (errnoIn(error, AUTH_ERRNOS)) return 401;
  if (errIsNum(error, -9)) return 404;
  if (errIsNum(error, -8)) return 409;
  // 4 "new file name error" / 2 "required parameters missing": caller-side
  // faults — no retry can succeed, and a 500 would blame this server.
  if (errIsNum(error, 4) || errIsNum(error, 2)) return 400;
  // 5 "illegal target directory": the target's state conflicts with the
  // operation — the client recovers by re-reading the namespace (409).
  if (errIsNum(error, 5)) return 409;
  // 7 / 11 "no access permission": ACL, not credentials — a 401 would loop
  // the client through re-authentication that cannot help.
  if (errIsNum(error, 7) || errIsNum(error, 11)) return 403;
  // 15 "operation failed": unclassifiable upstream-side fault → gateway.
  if (errIsNum(error, 15)) return 502;
  // -10 / -32: "Your space is insufficient"; 58: "File is too large for
  // your plan" — every storage-capacity refusal is 507 per RFC 4918
  // §9.3.1/§9.7.1, so davfs/rclone can distinguish "disk full" from a
  // server fault (docs/terabox-limits.md promised this mapping).
  if (errIsNum(error, -10) || errIsNum(error, -32) || errIsNum(error, 58)) return 507;
  // -7: Terabox rejects the file name — a client error, not a server fault.
  if (errIsNum(error, -7)) return 403;
  // -11 "parent folder missing" (a namespace conflict, RFC 4918 §9.7.1/§9.9.3)
  // and 12 "some files already exist" (conflicting destination): both are
  // resolved by the client re-reading the namespace, so 409 — not a 500.
  if (errIsNum(error, -11) || errIsNum(error, 12)) return 409;
  // -22: the entry sits in a shared folder the caller may not change.
  if (errIsNum(error, -22)) return 403;
  // 31045 "user not exists": the request reached a wrong-region upload
  // cluster — an upstream routing problem, not ours.
  if (errIsNum(error, 31045)) return 502;
  // -5: an upstream HTTP hop failed — that's a gateway problem, not ours.
  if (errIsNum(error, -5)) return 502;
  // Any failure that already stamped an upstream HTTP status is somebody
  // else's answer we could not translate — a gateway error, never a 500
  // that blames this worker.
  if (error instanceof TeraboxError && error.httpStatus !== undefined) return 502;
  return 500;
}

const worker: ExportedHandler<Env> = {
  async fetch(request, env, ctx) {

    const log = (level: string, message: string, extra?: unknown) => {
      const tag = env.LOG_PREFIX ? `[${env.LOG_PREFIX}] ` : '';
      if (extra !== undefined) {
        // eslint-disable-next-line no-console
        console[level === 'error' ? 'error' : 'log'](`${tag}${message}`, extra);
      } else {
        // eslint-disable-next-line no-console
        console[level === 'error' ? 'error' : 'log'](`${tag}${message}`);
      }
    };

    // Fail closed: an unconfigured or malformed USERS mapping never exposes data.
    const configuredCreds = parseCredentials(env.USERS);
    if (!configuredCreds || configuredCreds.length === 0) {
      log('error', 'WebDAV server disabled: USERS is unset, empty, or malformed');
      return withSecurityHeaders(errorResponse('WebDAV server not configured', 500));
    }
    if (!env.COOKIE) {
      log('error', 'WebDAV server disabled: COOKIE is unset');
      return withSecurityHeaders(errorResponse('WebDAV server not configured', 500));
    }
    // Astra 4 pilot fail-closed: private client only, no viewer or signed URLs. Requires explicit root, one strong secret, and durable quota.
    if (!safeRoot(env.ROOT_ID) || configuredCreds.length !== 1 || configuredCreds[0]!.password.length < 32 || !env.DAV_STATE || !env.ASTRA_API_HOSTS) return withSecurityHeaders(errorResponse('Pilot configuration invalid',503));
    if (!env.ASTRA_ACCESS_AUD) return withSecurityHeaders(errorResponse('Private Access configuration required',503));
    if (!ctx?.access || ctx.access.aud !== env.ASTRA_ACCESS_AUD) return withSecurityHeaders(errorResponse('Private Access required',403));
    const auth = (request.headers.get('Authorization')||'').length <= 2048 && validBasicAuth(request,env);
    const decision = pilotRequest(request,auth,env.ASTRA_PILOT_WRITES==='YES');
    try {
      const budget=await env.DAV_STATE.get(env.DAV_STATE.idFromName('astra4-budget')).fetch('https://dav-state/astra-budget',{method:'POST',body:JSON.stringify({auth,upload:decision.upload,read:decision.read})});
      if (!budget.ok) return withSecurityHeaders(errorResponse('Rate or quota limit',429));
    } catch { return withSecurityHeaders(errorResponse('Quota unavailable',503)); }
    if (decision.status!==200) return withSecurityHeaders(errorResponse('Request rejected',decision.status,undefined,decision.status===401?WWW_AUTHENTICATE:undefined));
    if(request.method==='PUT'||request.method==='PROPFIND'){
      const payload=await readCapped(request.body,request.method==='PUT'?decision.upload:65536);
      if(payload===null||(request.method==='PUT'&&payload.byteLength!==decision.upload))return withSecurityHeaders(errorResponse('Body size mismatch or limit',413));
      const headers=new Headers(request.headers); headers.set('Content-Length',String(payload.byteLength));
      request=new Request(request.url,{method:request.method,headers,body:payload});
    }
    let network;
    try { network={api:exactHosts(env.ASTRA_API_HOSTS,true),upload:exactHosts(env.ASTRA_UPLOAD_HOSTS,true),cdn:exactHosts(env.ASTRA_CDN_HOSTS,false)}; } catch {return withSecurityHeaders(errorResponse('Outbound policy invalid',503));}
    let client: TeraboxClient;
    try {client = new TeraboxClient(env.COOKIE, env.TERABOX_DOMAIN, {
      network,
      jsToken: env.JSTOKEN,
      minGapMs: Math.max(400, Math.min(5000, Number(env.MIN_GAP_MS) || 400)),
      maxChunkBytes: 4 * 1024 * 1024,
    });} catch {return withSecurityHeaders(errorResponse('Outbound configuration invalid',503));}

    const started = Date.now();
    // No unconditional per-request log line: with observability enabled each
    // console call is a billable event (one per request adds up to the
    // 200k/day Free limit before any real debugging starts). The `slow`
    // line below and every error path still log with method + path, which
    // is what post-mortems actually need.
    try {
      if(request.method==='PUT'){
        const q=await client.quota();
        if(!Number.isFinite(q.total)||!Number.isFinite(q.used)||!Number.isFinite(q.free)||q.total<=0||q.used<0||q.free<decision.upload||(q.used+decision.upload)>0.8*q.total)return withSecurityHeaders(errorResponse('Insufficient verified storage',507));
      }
      if(request.method==='OPTIONS')return withSecurityHeaders(new Response(null,{status:204,headers:{Allow:env.ASTRA_PILOT_WRITES==='YES'?'OPTIONS,GET,HEAD,PROPFIND,PUT':'OPTIONS,GET,HEAD,PROPFIND',DAV:'1'}}),env.ASTRA_PILOT_WRITES==='YES');
      let response = await handleWebDav(
        request,
        client,
        { basePath: env.PATH, rootId: env.ROOT_ID },
        createDavStore(env),
      );
      const elapsed = Date.now() - started;
      if (elapsed > 500) log('info', 'slow request');
      if(request.method==='GET'&&response.ok&&response.body){const length=Number(response.headers.get('Content-Length'));if(!response.headers.has('Content-Length')||!Number.isSafeInteger(length)||length>MAX_OBJECT||length<0){await response.body.cancel();return withSecurityHeaders(errorResponse('Download size unavailable or exceeds limit',413));}const bytes=await readCapped(response.body,length);if(bytes===null||bytes.byteLength!==length)return withSecurityHeaders(errorResponse('Truncated or oversized download',502));response=new Response(bytes,{status:response.status,headers:response.headers});}
      return withSecurityHeaders(response);
    } catch (error) {
      if (error instanceof TeraboxError) {
        // Diagnostics stay server-side: upstream body snippets (WAF pages,
        // request ids) and cookie metadata must never reach the client.
        log('error', 'upstream request rejected');
        const detail = {
          errno: error.errno,
          // No upstream URL, path, token, or diagnostic detail.
        };
        if (errnoIn(error, AUTH_ERRNOS)) {
          // Same challenge as the initial 401: without it neon/litmus and
          // Windows Mini-Redirector never resend credentials, so a mid-session
          // expiry becomes a permanent failure instead of a re-auth.
          return withSecurityHeaders(
            errorResponse('Terabox session expired or invalid', 401, detail, WWW_AUTHENTICATE),
          );
        }
        return withSecurityHeaders(errorResponse('Upstream request rejected', statusFor(error)));
      }
      log('error', 'unhandled error');
      return withSecurityHeaders(errorResponse('Internal Server Error', 500));
    }
  },
};

/**
 * Defense-in-depth on every response leaving the fetch handler:
 * `nosniff` stops a browser from reinterpreting a response as some other
 * type if a content-type is ever wrong or missing. (File GETs add their own
 * sandbox CSP in handleGet — the wrapper cannot tell content from API.)
 * Runtime-constructed responses allow header mutation; an immutable
 * passthrough (if any ever appears) ships without the header rather than
 * throwing.
 */
function withSecurityHeaders(response: Response, allowPut=false): Response {
  try {
    response.headers.set('X-Content-Type-Options', 'nosniff');
    response.headers.set('Strict-Transport-Security','max-age=31536000');
    response.headers.set('Referrer-Policy','no-referrer');
    response.headers.set('Cache-Control','no-store');
    if(response.headers.has('Allow'))response.headers.set('Allow',allowPut?'OPTIONS,GET,HEAD,PROPFIND,PUT':'OPTIONS,GET,HEAD,PROPFIND');
    if(response.headers.has('DAV'))response.headers.set('DAV','1');
  } catch {
    // immutable headers — leave as-is
  }
  return response;
}

// RFC 7235 §3.1: a 401 must carry the challenge on EVERY code path.
const WWW_AUTHENTICATE = {
  'WWW-Authenticate': 'Basic realm="terabox WebDAV", charset="UTF-8"',
};

export default worker;