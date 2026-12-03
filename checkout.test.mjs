import assert from 'node:assert/strict';
import fs from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
const sql=new DatabaseSync(':memory:');sql.exec(fs.readFileSync('drizzle/0000_enrolments.sql','utf8'));
const db={prepare(q){const s=sql.prepare(q);return {bind(...a){return {first:()=>s.get(...a),run:()=>s.run(...a)}}}}};
const worker=(await import('./dist/server/index.js')).default;
const origin='https://example.org';let link=null,creates=0;
globalThis.fetch=async(url,opts)=>{if(url.endsWith('/cancel')){link.status='cancelled';return Response.json(link)}if(opts.method==='POST'){creates++;const data=JSON.parse(opts.body);link={...data,id:'plink_'+creates,short_url:'https://rzp.io/i/test',status:'created'};return Response.json(link)}return Response.json(url.includes('?')?{payment_links:link?[link]:[]}:link)};
const env={DB:db,RAZORPAY_KEY_ID:'rzp_test_example',RAZORPAY_KEY_SECRET:'fixture'};
const visit=(path,uid,method='GET',vars=env)=>worker.fetch(new Request(origin+path,{method,headers:{origin,...(uid?{'oai-authenticated-user-id':uid}:{})}}),vars);
assert.equal((await visit('/member?day=21')).status,303);
assert.equal((await visit('/complete?day=21','a','POST')).status,402);
assert.match(await (await visit('/member','a','GET',{DB:db})).text(),/currently unavailable/);
assert.equal((await visit('/buy','a','POST')).headers.get('location'),link.short_url);
await visit('/buy','a','POST');assert.equal(creates,1);
assert.doesNotMatch(await (await visit('/member?day=21&status=paid','a')).text(),/Review the practices/);
link.status='paid';assert.equal(link.amount,39900);link.amount_paid=39900;
assert.match(await (await visit('/member?day=21','a')).text(),/Review the practices/);
for(const lang of ['en','hi']){
 for(const day of [1,16,21]){
  const lesson=JSON.parse(fs.readFileSync('lessons.json','utf8').replace(/^\uFEFF/,''))[day-1];
  for(const step of [1,2,3]){
   const res=await visit('/member?day='+day+'&step='+step+'&lang='+lang,'a');
   assert.ok((await res.text()).includes(lesson[step]));
  }
 }
}
await visit('/complete?day=21','a','POST');
assert.match(await (await visit('/member','a')).text(),/1 \/ 21 complete/);
assert.doesNotMatch(await (await visit('/member?day=21','b')).text(),/Review the practices/);
assert.match(await (await visit('/member?day=21&lang=hi','a')).text(),/Choose what comes next/);
assert.equal((await visit('/worker.mjs')).status,404);
const home=await (await visit('/')).text();new Function(home.split('<script>')[1].split('</script>')[0]);assert.doesNotMatch(home,/id="lang"/);assert.match(home,/Sign in to join/);
console.log('Verified sign-in, checkout retry, unpaid denial, payment reconciliation, progress, English-only content and account isolation.');

for(const oldAmount of [29900,49900]){
  link=null;
  const user='legacy-'+oldAmount;
  await visit('/buy',user,'POST');
  link.amount=oldAmount;
  link.status='paid';
  link.amount_paid=oldAmount;
  assert.match(await (await visit('/member',user)).text(),/Your practice library/);
}
link=null;
await visit('/buy','pending-old','POST');
link.amount=29900;
assert.equal((await visit('/buy','pending-old','POST')).status,307);
assert.equal((await visit('/buy','pending-old','POST')).headers.get('location'),link.short_url);
assert.equal(link.amount,39900);