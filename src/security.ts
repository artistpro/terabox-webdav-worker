// Astra 4 local pilot: no wildcard or implicit host trust.
export const MAX_OBJECT = 20 * 1024 * 1024;
export const MAX_DAILY_BODY = 100 * 1024 * 1024;
export const MAX_DAILY_READ = 200 * 1024 * 1024;
export const MAX_REQUESTS = 500;
export const MAX_UNAUTH = 30;
export type NetworkRole = 'api'|'upload'|'cdn';
export interface NetworkPolicy { api: ReadonlySet<string>; upload: ReadonlySet<string>; cdn: ReadonlySet<string> }
export function exactHosts(raw: string | undefined, providerOnly: boolean): Set<string> {
  if (!raw) return new Set();
  const hosts = raw.split(',').map(x=>x.trim().toLowerCase());
  for (const h of hosts) {
    if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*$/.test(h) ||
        (providerOnly && !(h === 'terabox.com' || h.endsWith('.terabox.com'))))
      throw new Error('Invalid outbound host policy');
  }
  return new Set(hosts);
}
export function outbound(raw: string, allowed: ReadonlySet<string>): URL {
  const u = new URL(raw);
  if(u.protocol !== 'https:' || u.username || u.password || u.port || u.hash || !allowed.has(u.hostname))
    throw new Error('Outbound destination rejected');
  return u;
}
export function validateApiDownload(raw:string,policy:NetworkPolicy):URL{
 const u=outbound(raw,policy.api);
 if(!u.pathname.startsWith('/file/') && !(u.pathname==='/rest/2.0/pcs/file' && u.searchParams.get('method')==='download'))throw new Error('Download endpoint rejected');
 return u;
}
export async function safeFetch(raw: string, allowed: ReadonlySet<string>, init: RequestInit = {}, sendSecrets = false, fn: typeof fetch = fetch): Promise<Response> {
  const u=outbound(raw, allowed);
  const h=new Headers(init.headers);
  if(!sendSecrets){for(const k of ['cookie','authorization','referer','origin','x-api-key'])h.delete(k);}
  // Never let the runtime redirect a credential-bearing request.
  return fn(u.toString(), {...init, headers:h, redirect:'manual'});
}
export function safeRoot(root: string | undefined): boolean {
  if (!root || root.length > 160 || !root.startsWith('/') || root === '/') return false;
  return root.slice(1).split('/').every(s=>/^[A-Za-z0-9][A-Za-z0-9_. -]{0,63}$/.test(s) && s!=='.' && s!=='..');
}
export function safePilotPath(raw:string): boolean {
  if(raw.length>1024||!raw.startsWith('/') || raw.includes('\\'))return false;
  // Strict pilot namespace: refuse encoded separators/double encoding, controls and dot traversal.
  if(/%(?:2f|5c|25|00|0[0-9a-f]|1[0-9a-f]|7f)/i.test(raw))return false;
  try {
    const segments=raw.split('/').slice(1);
    return segments.every((s,i)=> { const d=decodeURIComponent(s); return ((d===''&&i===segments.length-1)||(/^[\p{L}\p{N}][\p{L}\p{N}_. -]{0,127}$/u.test(d)&&d!=='.'&&d!=='..'))});
  }catch{return false;}
}
export interface Budget {day:string; requests:number; unauth:number; uploaded:number; read:number}
export function reserveBudget(prior:Budget|undefined, now:Date, authenticated:boolean, upload:number, read:number):Budget|null{
  const day=now.toISOString().slice(0,10);
  if(!Number.isSafeInteger(upload)||upload<0||upload>MAX_OBJECT||!Number.isSafeInteger(read)||read<0||read>MAX_OBJECT)return null;
  const b=prior?.day===day?{...prior}:{day,requests:0,unauth:0,uploaded:0,read:0};
  b.requests++; if(!authenticated)b.unauth++; b.uploaded+=upload; b.read+=read;
  return b.requests>MAX_REQUESTS||b.unauth>MAX_UNAUTH||b.uploaded>MAX_DAILY_BODY||b.read>MAX_DAILY_READ?null:b;
}
export function pilotRequest(request:Request, auth:boolean, writes:boolean): {status:number;upload:number;read:number} {
  const bad=(status:number)=>({status,upload:0,read:0});
  if(new URL(request.url).protocol!=='https:')return bad(403);
  if(!auth)return bad(401);
  if(!safePilotPath(new URL(request.url).pathname))return bad(400);
  if((request.headers.get('Accept')||'').toLowerCase().includes('text/html') || new URL(request.url).search || request.headers.has('Destination') || request.headers.has('Origin') ||
      (request.headers.get('Sec-Fetch-Site')!==null && request.headers.get('Sec-Fetch-Site')!=='none'))return bad(403);
  const method=request.method.toUpperCase();
  if(!['GET','HEAD','OPTIONS','PROPFIND','PUT'].includes(method))return bad(405);
  if(method==='PUT'){
    if(!writes||request.headers.get('If-None-Match')!=='*')return bad(403);
    if(!/^[0-9]+$/.test(request.headers.get('Content-Length')||''))return bad(411);
    const n=Number(request.headers.get('Content-Length'));
    if(!Number.isSafeInteger(n)||n<1||n>MAX_OBJECT)return bad(413);
    return {status:200,upload:n,read:0};
  }
  if(method==='PROPFIND'&&!['0','1'].includes(request.headers.get('Depth')||''))return bad(403);
  return {status:200,upload:0,read:method==='GET'?MAX_OBJECT:0};
}

export async function readCapped(stream:ReadableStream<Uint8Array>|null,limit:number):Promise<Uint8Array|null>{
 if(!stream)return new Uint8Array();
 const reader=stream.getReader(),parts:Uint8Array[]=[];let total=0;
 try {for(;;){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>limit){await reader.cancel();return null;}parts.push(value);} }
 catch {return null;}
 const out=new Uint8Array(total);let i=0;for(const p of parts){out.set(p,i);i+=p.byteLength;}return out;
}
export async function textCapped(response:Response,lim=1024*1024):Promise<string>{
 const data=await readCapped(response.body,lim);if(data===null)throw new Error('Response exceeds cap');return new TextDecoder().decode(data);
}
