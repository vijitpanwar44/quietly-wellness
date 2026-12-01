const PRICE = 29900;
const PREVIOUS_PRICE = 49900;
const headers = {'cache-control':'private, no-store','referrer-policy':'no-referrer','x-content-type-options':'nosniff'};
function page(lang,title,body,status=200){
 const en=lang==='en', toggle=en?'hi':'en';
 return new Response('<!doctype html><html lang="'+lang+'"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Quietly · '+title+'</title><style>'+STYLE+'main.member{width:min(92%,800px);margin:36px auto}.member article{margin:22px 0;padding:24px;border-radius:16px;background:#e5ecdf}.member h1{font-size:clamp(38px,6vw,64px)}.member p{font-size:18px}.member li{padding:6px}.member form{margin:16px 0}</style><header><a href="/" class="brand">Quietly</a><a href="?lang='+toggle+'">'+(en?'हिन्दी':'English')+'</a></header><main class="member"><h1>'+title+'</h1>'+body+'</main></html>',{status,headers:{...headers,'content-type':'text/html;charset=utf-8'}});
}
const redirect=url=>new Response(null,{status:303,headers:{...headers,location:url}});
async function razor(env,path,data){
 const response=await fetch('https://api.razorpay.com/v1/'+path,{method:data?'POST':'GET',headers:{authorization:'Basic '+btoa(env.RAZORPAY_KEY_ID+':'+env.RAZORPAY_KEY_SECRET),'content-type':'application/json'},body:data?JSON.stringify(data):undefined});
 if(!response.ok)throw Error('payment service');
 return response.json();
}
export default {async fetch(request,env){
 const url=new URL(request.url),path=url.pathname,lang=url.searchParams.get('lang')==='hi'?'hi':'en',en=lang==='en',t=(a,b)=>en?a:b;
 const member='/member?lang='+lang,again='<p><a href="'+member+'">'+t('Return to my programme','मेरे कार्यक्रम पर लौटें')+'</a></p>';
 try{
 if(path==='/' && request.method==='GET')return new Response(HOME,{headers:{...headers,'content-type':'text/html;charset=utf-8'}});
 if(path==='/mountains.jpg' && request.method==='GET')return new Response(Uint8Array.from(atob(PHOTO),c=>c.charCodeAt(0)),{headers:{'content-type':'image/jpeg','cache-control':'public,max-age=86400'}});
 if(!['/member','/buy','/complete'].includes(path))return new Response('Not found',{status:404});
 const write=path!=='/member';
 if(request.method!==(write?'POST':'GET'))return new Response('Method not allowed',{status:405});
 if(write && request.headers.get('origin')!==url.origin)return new Response('Invalid origin',{status:403});
 const uid=request.headers.get('oai-authenticated-user-id');
 if(!uid)return redirect('/signin-with-chatgpt?return_to='+encodeURIComponent(member));
 const ready=Boolean(env.RAZORPAY_KEY_ID&&env.RAZORPAY_KEY_SECRET);
 const mode=env.RAZORPAY_KEY_ID?.startsWith('rzp_test_')?'test':'live';
 const db=env.DB, get=()=>db.prepare('SELECT * FROM enrolments WHERE owner=? AND mode=?').bind(uid,mode).first();
 let row=await get();
 if(!row && path==='/buy' && ready){
 await db.prepare('INSERT OR IGNORE INTO enrolments(owner,mode,reference) VALUES(?,?,?)').bind(uid,mode,crypto.randomUUID()).run();row=await get();
 }
 let link;
 if(row && !row.paid && ready){
 const findLink=async()=>{const list=await razor(env,'payment_links?reference_id='+encodeURIComponent(row.reference));return list.payment_links?.find(item=>item.reference_id===row.reference)};
 link=row.link?await razor(env,'payment_links/'+encodeURIComponent(row.link)):await findLink();
 if(!link && path==='/buy'){
 try{link=await razor(env,'payment_links',{amount:PRICE,currency:'INR',accept_partial:false,reference_id:row.reference,description:'Quietly 21-day programme',callback_url:url.origin+member,callback_method:'get'})}
 catch(error){link=await findLink();if(!link)throw error}
 }
 if(link){
 if(link.reference_id!==row.reference||![PRICE,PREVIOUS_PRICE].includes(link.amount)||link.currency!=='INR')throw Error('payment mismatch');
 if(!row.link)await db.prepare('UPDATE enrolments SET link=? WHERE owner=? AND mode=? AND reference=?').bind(link.id,uid,mode,row.reference).run();
 if(link.amount===PREVIOUS_PRICE && link.status==='created' && path==='/buy'){link=await razor(env,'payment_links/'+encodeURIComponent(link.id)+'/cancel',{});if(link.status!=='cancelled')throw Error('retry payment status')}
 if(link.status==='paid'&&link.amount_paid===link.amount){await db.prepare('UPDATE enrolments SET paid=1 WHERE owner=? AND mode=? AND reference=?').bind(uid,mode,row.reference).run();row=await get()}
 if(['expired','cancelled'].includes(link.status)){await db.prepare('UPDATE enrolments SET reference=?,link=NULL WHERE owner=? AND mode=? AND reference=? AND paid=0').bind(crypto.randomUUID(),uid,mode,row.reference).run();link=null}
 }}
 if(!row?.paid){
 if(path==='/complete')return new Response('Payment required',{status:402});
 if(path==='/buy' && link?.status==='created' && /^https:\/\//.test(link.short_url))return redirect(link.short_url);
 let message=ready?t('One payment unlocks all 21 practices on this account.','एक भुगतान से इस खाते में सभी 21 अभ्यास खुलेंगे।'):t('Checkout is currently unavailable. You can still use the free practices.','भुगतान अभी उपलब्ध नहीं है। मुफ़्त अभ्यास खुले हैं।');
 return page(lang,t('Your programme','आपका कार्यक्रम'),'<article><strong>'+t('21 days · ₹299 once','21 दिन · ₹299 एक बार')+'</strong><p>'+message+'</p>'+(ready?'<form method="post" action="/buy?lang='+lang+'"><button class="primary">'+t('Continue to payment','भुगतान करें')+'</button></form>':'')+'</article>'+(link?'<p>'+t('Already paid? Refresh to check your payment.','भुगतान कर चुके हैं? स्थिति जाँचने के लिए पेज दोबारा खोलें।')+'</p>'+again:''));
 }
 if(path==='/buy')return redirect(member);
 let day=Number(url.searchParams.get('day')||0);
 if(!Number.isInteger(day)||day<0||day>21||(!day&&path==='/complete'))return new Response('Invalid day',{status:400});
 if(path==='/complete'){const bit=1<<(day-1);await db.prepare('UPDATE enrolments SET progress=progress | ? WHERE owner=? AND mode=? AND paid=1').bind(bit,uid,mode).run();return redirect(member)}
 const done=i=>(row.progress & (1<<i))!==0, title=i=>LESSONS[i][en?0:4], dayName=t('Day ','दिन ');
 if(day){const i=day-1;return page(lang,title(i),'<article><strong>'+dayName+day+' / 21</strong><p>'+LESSONS[i][en?1:3]+'</p>'+(done(i)?t('Completed','पूरा हुआ'):'<form method="post" action="/complete?lang='+lang+'&day='+day+'"><button class="primary">'+t('Mark complete','पूरा चिह्नित करें')+'</button></form>')+'</article>'+again)}
 const next=LESSONS.findIndex((_,i)=>!done(i));
 return page(lang,t('Your practice library','आपके अभ्यास'),'<p>'+LESSONS.filter((_,i)=>done(i)).length+' / 21 '+t('complete','पूरे')+'</p>'+(next>=0?'<a href="'+member+'&day='+(next+1)+'">'+t('Continue your practice','अभ्यास जारी रखें')+'</a>':'')+'<ol>'+LESSONS.map((_,i)=>'<li><a href="'+member+'&day='+(i+1)+'">'+title(i)+'</a> '+(done(i)?'✓':'')+'</li>').join('')+'</ol><a target="_top" href="/signout-with-chatgpt?return_to=/">'+t('Sign out','साइन आउट')+'</a>');
 }catch{return page(lang,t('Please try again','कृपया फिर कोशिश करें'),'<p>'+t('We could not load your account or confirm your payment right now. If you already paid, return to your programme to check access.','अभी खाते या भुगतान की पुष्टि नहीं हो सकी। भुगतान कर चुके हैं तो कार्यक्रम पर लौटकर स्थिति जाँचें।')+'</p>'+again,503)}
}};


