import worker from '../dist/server/index.js';

// Vercel does not inject a Workers D1 binding. Use D1's authenticated HTTPS API.
function database(env) {
  const { CLOUDFLARE_ACCOUNT_ID: account, D1_DATABASE_ID: databaseId, D1_API_TOKEN: token } = env;
  return { prepare(sql) {
    return { bind(...params) {
      async function execute() {
        if (!account || !databaseId || !token) throw Error('Database unavailable');
        const url = 'https://api.cloudflare.com/client/v4/accounts/' + encodeURIComponent(account) + '/d1/database/' + encodeURIComponent(databaseId) + '/query';
        const response = await fetch(url, { method: 'POST', headers: {authorization: 'Bearer ' + token, 'content-type': 'application/json'}, body: JSON.stringify({sql, params}) });
        if (!response.ok) throw Error('Database request failed');
        const data = await response.json();
        if (!data.success || !data.result?.[0]?.success) throw Error('Query failed');
        return data.result[0];
      }
      return { first: async () => (await execute()).results[0] ?? null, run: execute };
    }};
  }};
}

const routes = new Set(['home','sign-in','sign-out','member','account','buy','complete']);
export default async function handler(req, res) {
  const url = new URL(req.url, 'https://' + req.headers.host);
  const entry = url.searchParams.get('entry') || (url.pathname === '/' ? 'home' : url.pathname.slice(1));
  if (!routes.has(entry)) return res.status(404).end();
  url.pathname = entry === 'home' ? '/' : '/' + entry;
  url.searchParams.delete('entry');
  const headers = new Headers();
  for (const name of ['origin','cookie']) if (req.headers[name]) headers.set(name,req.headers[name]);
  const request = new Request(url,{method:req.method,headers});
  const env = { CLERK_PUBLISHABLE_KEY: process.env.CLERK_PUBLISHABLE_KEY, RAZORPAY_KEY_ID: process.env.RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET: process.env.RAZORPAY_KEY_SECRET, DB:process.env.CLOUDFLARE_ACCOUNT_ID && process.env.D1_DATABASE_ID && process.env.D1_API_TOKEN ? database(process.env) : null, VERCEL_RUNTIME:true };
  const response = await worker.fetch(request,env);
  for (const [key,value] of response.headers) res.setHeader(key,value);
  res.status(response.status).send(Buffer.from(await response.arrayBuffer()));
}
