const realms=[
 {name:'Stillwater',label:'Notice pressure',accent:'#c6f4a4'},
 {name:'Moonrise',label:'Respond to worry',accent:'#d6bbff'},
 {name:'Roselight',label:'Connect at your pace',accent:'#ffccab'}
];
let anchor='',completed=new Set(),realm=0;
function drawHub(){
 by('nav').innerHTML='<a class="brand" href="/" aria-label="Quietly home"><i class="mark"></i>Quietly</a><nav><a href="#practices">Practice room</a><a href="#course">Journey map</a></nav><a class="cta outline" href="'+(SIGNED_IN?member():'/sign-in')+'">'+(SIGNED_IN?'My programme':'Sign in')+'</a>';
 by('main').innerHTML='<section class="adventure"><div class="welcome"><span class="eyebrow">The intimacy atlas</span><h1>Find your<br><em>steady ground.</em></h1><p>A private world of guided exercises for the moments when performance anxiety gets in the way of closeness.</p><div class="actions"><button class="cta" onclick="startAnchor()"><span aria-hidden="true">▷</span> Play free practice</button><a class="secondary" href="/member">'+(SIGNED_IN?'Resume programme':'Open 21-day programme')+'</a></div></div><div class="world"><canvas id="atlas" aria-hidden="true"></canvas>'+realms.map((r,i)=>'<button class="pin pin'+i+'" aria-label="Explore week '+(i+1)+': '+r.label+'" onclick="openRealm('+i+')"><span class="bead"></span>'+r.name+'</button>').join('')+'</div></section><section id="practices" class="section"><div class="sectionHead"><div><span class="eyebrow">Free to play</span><h2>Practice room</h2></div><button class="checkLink" onclick="checkIn()">Help me choose</button></div><div class="cards">'+practices.map((p,i)=>'<button class="card quest q'+i+'" id="quest'+i+'" onclick="'+(i===0?'startAnchor()':'practice('+i+')')+'"><span class="relic">'+relic(i)+'</span><span class="card-body"><span class="eyebrow">'+['Attention · Solo','Breathing · Timed','Communication · Solo'][i]+'</span><span class="cardTitle">'+p[0]+'</span><span class="cardText">'+p[2]+'</span><span class="questPlay">▷ &nbsp; Play exercise</span></span></button>').join('')+'</div></section><section class="section" id="course"><div class="sectionHead"><div><span class="eyebrow">21 guided days</span><h2>Your journey map</h2></div><a class="secondary" href="/member">'+(SIGNED_IN?'My programme':'Sign in to join · ₹399')+'</a></div><div class="mapPanel"><div class="regions">'+realms.map((r,i)=>'<button class="region" id="region'+i+'" aria-controls="itinerary" onclick="selectRealm('+i+')"><small>Week '+(i+1)+'</small><strong>'+r.name+'</strong><span>'+r.label+'</span></button>').join('')+'</div><div id="itinerary" class="itinerary"></div></div></section><section class="section faq"><h2>Before you begin</h2>'+[['What does ₹399 unlock?','One payment covers all 21 practices and account-based progress. Return to any lesson whenever you like.'],['Can I practise on my own?','Yes. All three weeks include solo activities. Partner exercises are optional and either person can stop at any time.'],['What stays private?','Your check-in answers and sensory choices stay in this tab. Your account stores your programme access and completed days.'],['When should I seek support?','If erection difficulties keep happening or worries cause distress, speak with a qualified clinician. These exercises support wellbeing and do not diagnose a condition.']].map(([q,a])=>'<details><summary>'+q+'</summary><p>'+a+'</p></details>').join('')+'</section>';
 by('foot').textContent='Quietly by Vixoria Technologies · For adults 18+';
 paintAtlas(by('atlas'));selectRealm(0)
}
function selectRealm(i){
 realm=i;
 realms.forEach((_,k)=>{by('region'+k).setAttribute('aria-pressed',String(i===k));document.querySelector('.pin'+k).setAttribute('aria-pressed',String(i===k))});
 by('itinerary').innerHTML='<div class="itineraryIntro"><span class="eyebrow">Days '+(i*7+1)+'–'+(i*7+7)+'</span><h3>'+realms[i].label+'</h3></div><ol>'+titles.slice(i*7,i*7+7).map((l,j)=>'<li><span>'+String(i*7+j+1).padStart(2,'0')+'</span>'+l[0]+'</li>').join('')+'</ol>'
}
function openRealm(i){selectRealm(i);by('course').scrollIntoView({block:'start'});by('region'+i).focus({preventScroll:true})}
function startAnchor(){anchor='';practice(0)}
function markPlayed(i){completed.add(i);const state=by('quest'+i)?.querySelector('.questPlay');if(state)state.textContent='✓ Completed · Play again'}
function chooseAnchor(value){anchor=value;practice(0,1)}
function anchorChoice(){
 display('Free practice · 1 / 3','Find one sensation','<div class="playerRelic">'+relic(0)+'</div><p class="step">Hold an ordinary object, such as a cup. Choose one detail you can actually feel right now.</p><div class="choices anchorChoices">'+['Weight','Texture','Temperature'].map(v=>'<button onclick="chooseAnchor(this.textContent)">'+v+'</button>').join('')+'</div>')
}
