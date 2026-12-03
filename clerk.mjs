import { createRemoteJWKSet, jwtVerify } from 'jose';

const resolvers = new Map();
export function clerkConfig(env) {
  const key = env.CLERK_PUBLISHABLE_KEY?.trim();
  if (!key) return null;
  if (!/^pk_(test|live)_[A-Za-z0-9+/=]+$/.test(key)) throw Error('Invalid Clerk key');
  const decoded = atob(key.split('_')[2]);
  if (!/^[a-z0-9.-]+\$$/i.test(decoded)) throw Error('Invalid Clerk domain');
  return { key, issuer:'https://' + decoded.slice(0,-1) };
}

export async function verifiedOwner(token, issuer, origin, resolver) {
  if (!resolver) {
    if (!resolvers.has(issuer)) resolvers.set(issuer,createRemoteJWKSet(new URL(issuer+'/.well-known/jwks.json')));
    resolver=resolvers.get(issuer);
  }
  try {
    const { payload }=await jwtVerify(token,resolver,{issuer,algorithms:['RS256'],requiredClaims:['exp','iat','sub','sid','azp'],clockTolerance:5});
    if(payload.azp!==origin || !/^user_[\w-]+$/.test(payload.sub) || typeof payload.sid!=='string' || !payload.sid || payload.sts==='pending') return null;
    return 'clerk:'+payload.sub;
  } catch {return null}
}

export function cookie(request,name) {
  return (request.headers.get('cookie')||'').split(/;\s*/).find(v=>v.startsWith(name+'='))?.slice(name.length+1);
}

export function clerkScript(config) {
  return '<script crossorigin="anonymous" src="'+config.issuer+'/npm/@clerk/ui@1/dist/ui.browser.js"></script>' +
    '<script crossorigin="anonymous" data-clerk-publishable-key="'+config.key+'" src="'+config.issuer+'/npm/@clerk/clerk-js@6/dist/clerk.browser.js"></script>';
}

export function safeMember(url,fallback) {
  const candidate=new URL(url.searchParams.get('next')||fallback,url.origin);
  return candidate.origin===url.origin && candidate.pathname==='/member' ? candidate.pathname+candidate.search : fallback;
}

