import { clerkConfig, verifiedOwner, cookie, clerkScript, safeMember } from './clerk.mjs';
const PRICE = 39900;
const ACCEPTED_PRICES = new Set([PRICE, 29900, 49900]);
const headers = {'cache-control':'private, no-store','referrer-policy':'no-referrer','x-content-type-options':'nosniff'};
function makePage(lang,title,body,status=200,position="",sessionScripts="",signedIn=false,authPage=false){
 const en=lang==='en', toggle=en?'hi':'en';
 return new Response('<!doctype html><html lang="'+lang+'"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Quietly · '+title+'</title><style>'+STYLE+'</style><header><a href="/?lang='+lang+'" class="brand"><i class="mark"></i>Quietly</a>'+(signedIn?'<a class="cta outline" href="/account?lang='+lang+'">'+(en?'Account':'खाता')+'</a>':'')+'</header><main class="member">'+(authPage?'<section class="authGrid"><div class="authCopy"><h1>'+title+'</h1><p>'+(en?'Sign in to continue to the ₹399 programme. Already enrolled? Your exercises will open automatically.':'अपने अभ्यास खोलें और जहाँ छोड़ा था वहीं से शुरू करें।')+'</p></div><div class="authBody">'+body+'</div></section>':'<a class="crumb" href="/?lang='+lang+'">'+(en?'Home':'होम')+'</a><h1>'+title+'</h1>'+body)+'</main>'+sessionScripts+'</html>',{status,headers:{...headers,'content-type':'text/html;charset=utf-8'}});
}
const redirect=url=>new Response(null,{status:303,headers:{...headers,location:url}});
async function razor(env,path,data){
 const response=await fetch('https://api.razorpay.com/v1/'+path,{method:data?'POST':'GET',headers:{authorization:'Basic '+btoa(env.RAZORPAY_KEY_ID+':'+env.RAZORPAY_KEY_SECRET),'content-type':'application/json'},body:data?JSON.stringify(data):undefined});
 if(!response.ok)throw Error('payment service');
 return response.json();
}
export default {async fetch(request,env){
 const url=new URL(request.url),path=url.pathname,lang='en',en=lang==='en',t=(a,b)=>en?a:b;
 const member='/member?lang='+lang,again='<p><a href="'+member+'">'+t('Return to my programme','मेरे कार्यक्रम पर लौटें')+'</a></p>';
 let sessionScripts="", signedIn=false;
 const page=(lang,title,body,status=200,position="")=>makePage(lang,title,body,status,position,sessionScripts,signedIn,path==="/sign-in");
 try{
 const config=clerkConfig(env);
 const platformUser=request.headers.get('oai-authenticated-user-id');
 const legacy=!config || cookie(request,'quietly_account')==='legacy';
 const session=cookie(request,'__session');
 const clerkUser=config && session ? await verifiedOwner(session,config.issuer,url.origin) : null;
 if(clerkUser && path!=='/sign-out' && path!=='/sign-in')sessionScripts=clerkScript(config)+'<script>window.Clerk?.load({ui:{ClerkUI:window.__internal_ClerkUICtor}}).catch(()=>{})</script>';
 const uid=clerkUser || (legacy?platformUser:null);
 signedIn=Boolean(uid);
 const next=safeMember(url,member);
 const legacyLink='/legacy-sign-in?lang='+lang+'&next='+encodeURIComponent(next);
 const signIn='/sign-in?lang='+lang+'&next='+encodeURIComponent(path==='/member'?url.pathname+url.search:member);
 const clearLegacy='quietly_account=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0'+(url.protocol==='https:'?'; Secure':'');
 if(path==='/legacy-sign-in' && request.method==='GET'){
  const location=platformUser?next:'/signin-with-chatgpt?return_to='+encodeURIComponent(next);
  return new Response(null,{status:303,headers:{...headers,location,'set-cookie':clearLegacy.replace('=;','=legacy;').replace('Max-Age=0','Max-Age=2592000')}});
 }
 if(path==='/sign-in' && request.method==='GET'){
  if(clerkUser)return redirect(next);
  const alternative='<p><a target="_top" href="'+legacyLink+'">'+t('Continue with your existing ChatGPT account','अपने मौजूदा ChatGPT खाते से जारी रखें')+'</a></p>';
  if(!config && env.VERCEL_RUNTIME)return page(lang,'Sign in to Quietly','<article><p>Account sign-in is temporarily unavailable.</p><a href="/#practices">Try the free exercises</a></article>',503);
  if(!config)return page(lang,t('Sign in to Quietly','Quietly में साइन इन करें'),'<article><p>'+t('Access your course and saved progress.','अपने कोर्स और सहेजी हुई प्रगति तक पहुँचें।')+'</p>'+alternative+'</article>');
  const target=JSON.stringify(next).replace(/</g,'\\u003c');
  const widget='<h2>'+t('Welcome to Quietly','Quietly में आपका स्वागत है')+'</h2><div id="clerk-signin"></div><p id="auth-status" role="status">'+t('Opening secure sign-in…','सुरक्षित साइन-इन खुल रहा है…')+'</p>'+clerkScript(config)+'<script>(async()=>{const s=document.getElementById("auth-status");try{await Clerk.load({ui:{ClerkUI:window.__internal_ClerkUICtor}});const target='+target+';if(Clerk.session){await Clerk.session.getToken();location.replace(target);return}Clerk.mountSignIn(document.getElementById("clerk-signin"),{appearance:{variables:{colorPrimary:"#645182",colorText:"#261f32",borderRadius:"0.8rem",fontFamily:"Segoe UI, Arial, sans-serif"},elements:{card:{boxShadow:"none",padding:"0.5rem"},headerTitle:{display:"none"},headerSubtitle:{display:"none"}}},routing:"hash",forceRedirectUrl:target,signUpForceRedirectUrl:target});s.hidden=true}catch{s.textContent='+JSON.stringify(t('Sign-in could not load. Refresh to try again.','साइन-इन लोड नहीं हुआ। फिर प्रयास करें।'))+'}})()</script>';
  return page(lang,t('Sign in to Quietly','Quietly में साइन इन करें'),widget);
 }
 if(path==='/sign-out' && request.method==='GET'){
  const result=config && !legacy || clerkUser ? page(lang,t('Sign out','साइन आउट'),clerkScript(config)+'<p id="logout-msg">'+t('Signing out…','साइन आउट हो रहा है…')+'</p><script>(async()=>{try{await Clerk.load({ui:{ClerkUI:window.__internal_ClerkUICtor}});await Clerk.signOut({redirectUrl:"/"})}catch{document.getElementById("logout-msg").textContent="Sign-out failed. Please retry."}})()</script>') : redirect('/signout-with-chatgpt?return_to=/');
  result.headers.set('set-cookie',clearLegacy);return result;
 }
 if(path==='/' && request.method==='GET')return new Response(HOME.replace('/*ENROLMENT_STATE*/false',env.RAZORPAY_KEY_ID && env.RAZORPAY_KEY_SECRET?'true':'false').replace('/*SESSION_STATE*/false',uid?'true':'false').replace('</body>',sessionScripts+'</body>'),{headers:{...headers,'content-type':'text/html;charset=utf-8'}});
 if(path==='/portrait.jpg' && request.method==='GET')return new Response(Uint8Array.from(atob(PHOTO),c=>c.charCodeAt(0)),{headers:{'content-type':'image/jpeg','cache-control':'public,max-age=86400'}});
 if(!['/member','/account','/buy','/complete'].includes(path))return new Response('Not found',{status:404});
 const write=path==='/buy'||path==='/complete';
 if(request.method!==(write?'POST':'GET'))return new Response('Method not allowed',{status:405});
 if(write && request.headers.get('origin')!==url.origin)return new Response('Invalid origin',{status:403});
 if(!uid)return redirect(signIn);
 const ready=Boolean(env.RAZORPAY_KEY_ID&&env.RAZORPAY_KEY_SECRET);
 const mode=env.RAZORPAY_KEY_ID?.startsWith('rzp_test_')?'test':'live';
 if(!env.DB && env.VERCEL_RUNTIME){
  return page(lang,'Your account','<article><h2>You’re signed in</h2><p>Course access is temporarily unavailable. You can still use the free exercises.</p><div class="actions"><a class="cta" href="/#practices">Explore free exercises</a><a href="/sign-out">Sign out</a></div></article>',write?503:200);
 }
 const db=env.DB, get=()=>db.prepare('SELECT * FROM enrolments WHERE owner=? AND mode=?').bind(uid,mode).first();
 let row=await get();
 if(path==='/account')return page(lang,t('Your account','आपका खाता'),'<article class="accountPanel"><span class="eyebrow">'+t('Course access','कोर्स की स्थिति')+'</span><h2>'+ (row?.paid?t('Enrolled','नामांकन पूरा'):t('Free account','मुफ़्त खाता'))+'</h2><p>'+ (row?.paid?t('Your 21-day course and completed exercises are saved to this account.','आपका 21 दिन का कोर्स और पूरे किए अभ्यास इसी खाते में सहेजे हैं।'):t('You can use the free exercises any time.','आप कभी भी मुफ़्त अभ्यास कर सकते हैं।'))+'</p><div class="actions"><a class="cta" href="'+(row?.paid?member:'/?lang='+lang+'#practices')+'">'+(row?.paid?t('Continue course','कोर्स जारी रखें'):t('Browse free exercises','मुफ़्त अभ्यास देखें'))+'</a><a href="/sign-out?lang='+lang+'">'+t('Sign out','साइन आउट')+'</a></div></article>');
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
 if(link.reference_id!==row.reference||!ACCEPTED_PRICES.has(link.amount)||link.currency!=='INR')throw Error('payment mismatch');
 if(!row.link)await db.prepare('UPDATE enrolments SET link=? WHERE owner=? AND mode=? AND reference=?').bind(link.id,uid,mode,row.reference).run();
 if(link.amount!==PRICE && link.status==='created' && path==='/buy'){link=await razor(env,'payment_links/'+encodeURIComponent(link.id)+'/cancel',{});if(link.status!=='cancelled')throw Error('retry payment status')}
 if(link.status==='paid'&&link.amount_paid===link.amount){await db.prepare('UPDATE enrolments SET paid=1 WHERE owner=? AND mode=? AND reference=?').bind(uid,mode,row.reference).run();row=await get()}
 if(['expired','cancelled'].includes(link.status)){await db.prepare('UPDATE enrolments SET reference=?,link=NULL WHERE owner=? AND mode=? AND reference=? AND paid=0').bind(crypto.randomUUID(),uid,mode,row.reference).run();link=null;if(path==='/buy')return new Response(null,{status:307,headers:{...headers,location:'/buy'}})}
 }}
 if(!row?.paid){
 if(path==='/complete')return new Response('Payment required',{status:402});
 if(path==='/buy' && link?.status==='created' && /^https:\/\//.test(link.short_url))return redirect(link.short_url);
 let message=ready?t('One payment unlocks all 21 practices on this account.','एक भुगतान से इस खाते में सभी 21 अभ्यास खुलेंगे।'):t('Checkout is currently unavailable. You can still use the free practices.','भुगतान अभी उपलब्ध नहीं है। मुफ़्त अभ्यास खुले हैं।');
 const purchaseButton='<button class="primary" type="submit" '+(ready?'':'disabled aria-describedby="checkout-status"')+'>Pay ₹399 &amp; unlock course</button>';
 const purchaseForm='<form method="post" action="/buy" id="purchase">'+purchaseButton+'</form>';
 const feedback='<script>const form=document.getElementById("purchase");form.addEventListener("submit",()=>{const button=form.querySelector("button");button.disabled=true;button.textContent="Opening secure checkout…";form.setAttribute("aria-busy","true")});window.addEventListener("pageshow",e=>{if(e.persisted)location.reload()})</script>';
 return page(lang,'Unlock your 21-day programme','<article class="purchasePanel"><span class="eyebrow">One-time purchase</span><h2>Intimacy, at ease</h2><p>Get all 21 guided exercises, solo alternatives to partner activities, and progress saved to your account.</p><p class="purchasePrice">₹399 <small>once</small></p>'+purchaseForm+'<p id="checkout-status" class="weak">'+(ready?'Secure checkout with Razorpay. Your course unlocks after payment is verified.':'Checkout is currently unavailable. No payment has been taken.')+'</p><a href="/#practices">Explore free exercises</a></article>'+(link?'<p>Already paid? <a href="/member">Check payment status</a></p>':'')+feedback);
 }
 if(path==='/buy')return redirect(member);
 let day=Number(url.searchParams.get('day')||0);
 if(!Number.isInteger(day)||day<0||day>21||(!day&&path==='/complete'))return new Response('Invalid day',{status:400});
 if(path==='/complete'){const bit=1<<(day-1);await db.prepare('UPDATE enrolments SET progress=progress | ? WHERE owner=? AND mode=? AND paid=1').bind(bit,uid,mode).run();return redirect(member)}
 const done=i=>(row.progress & (1<<i))!==0, title=i=>LESSONS[i][en?0:4], dayName=t('Day ','दिन ');
 if(day){
 const index=day-1, lesson=LESSONS[index], offset=en?0:4;
 const step=Number(url.searchParams.get('step')||1);
 if(![1,2,3].includes(step))return new Response('Invalid step',{status:400});
 const route=member+'&day='+day+'&step=';
 const stage=[t('Begin','शुरुआत'),t('Practise','अभ्यास'),t('Reflect privately','मन में विचार करें')][step-1];
 const back=step>1?'<a href="'+route+(step-1)+'">'+t('Previous step','पिछला कदम')+'</a>':'';
 const forward=step<3?'<a class="cta" href="'+route+(step+1)+'">'+t('Next step','अगला कदम')+'</a>':done(index)?again:'<form method="post" action="/complete?lang='+lang+'&day='+day+'"><button class="primary">'+t('Mark day complete','दिन पूरा करें')+'</button></form>';
 return page(lang,title(index),'<article><span class="eyebrow">'+dayName+day+' / 21 · '+stage+' · '+step+' of 3</span><progress value="'+step+'" max="3"></progress><p class="step">'+lesson[offset+step]+'</p><div class="actions">'+back+forward+'</div></article>'+again,200,'&day='+day+'&step='+step);
 }
 const nextLesson=LESSONS.findIndex((_,i)=>!done(i)),count=LESSONS.filter((_,i)=>done(i)).length;
 const realms=["Stillwater","Moonrise","Roselight"];
 const weeks=[t('Notice pressure','दबाव पहचानें'),t('Respond to worry','चिंता का जवाब दें'),t('Connect at your pace','अपनी गति से जुड़ें')];
 const library=weeks.map((name,k)=>'<details '+(k===Math.floor(Math.max(0,nextLesson)/7)?'open':'')+'><summary>'+t('Week ','सप्ताह ')+(k+1)+' · '+realms[k]+' — '+name+'</summary>'+LESSONS.slice(k*7,k*7+7).map((_,j)=>{const i=k*7+j;return '<a class="row" '+(i===nextLesson?'aria-current="step"':'')+' href="'+member+'&day='+(i+1)+'"><span>'+dayName+(i+1)+' · '+title(i)+'</span><span>'+ (done(i)?'✓':'▷')+'</span></a>'}).join('')+'</details>').join('');
 return page(lang,t('Your practice library','आपके अभ्यास'),'<div class="library"><article><span class="eyebrow">'+t('Your journey','आपकी यात्रा')+'</span><p>'+count+' / 21 '+t('complete','पूरे')+'</p><progress value="'+count+'" max="21"></progress>'+(nextLesson>=0?'<a class="cta" href="'+member+'&day='+(nextLesson+1)+'">'+t('Continue','जारी रखें')+' · '+title(nextLesson)+'</a>':'')+'</article><section class="faq"><h2>'+t('Your 21 days','आपके 21 दिन')+'</h2>'+library+'</section></div><p><a target="_top" href="/sign-out?lang='+lang+'">'+t('Sign out','साइन आउट')+'</a></p>');
 }catch{return page(lang,t('Please try again','कृपया फिर कोशिश करें'),'<p>'+t('We could not load your account or confirm your payment right now. If you already paid, return to your programme to check access.','अभी खाते या भुगतान की पुष्टि नहीं हो सकी। भुगतान कर चुके हैं तो कार्यक्रम पर लौटकर स्थिति जाँचें।')+'</p>'+again,503)}
}};
