// Draw the course map in a fixed coordinate system shared by its three hotspots.
function paintAtlas(canvas) {
 const ctx=canvas.getContext('2d');
 const W=720,H=460;
 const ratio=Math.min(devicePixelRatio||1,2);
 canvas.width=W*ratio;canvas.height=H*ratio;ctx.scale(ratio,ratio);
 let seed=86423;
 const random=()=>((seed=(seed*1664525+1013904223)>>>0)/4294967296);
 function polygon(points,fill,stroke){ctx.beginPath();points.forEach(([x,y],i)=>i?ctx.lineTo(x,y):ctx.moveTo(x,y));ctx.closePath();ctx.fillStyle=fill;ctx.fill();if(stroke){ctx.strokeStyle=stroke;ctx.lineWidth=.8;ctx.stroke()}}
 function line(points,color,width=1){ctx.beginPath();points.forEach(([x,y],i)=>i?ctx.lineTo(x,y):ctx.moveTo(x,y));ctx.strokeStyle=color;ctx.lineWidth=width;ctx.stroke()}
 function glow(x,y,r,color){const g=ctx.createRadialGradient(x,y,0,x,y,r);g.addColorStop(0,color);g.addColorStop(1,'transparent');ctx.fillStyle=g;ctx.fillRect(x-r,y-r,r*2,r*2)}
 function pine(x,y,size,tone){ctx.fillStyle='#514663';ctx.fillRect(x-size*.05,y-size*.22,size*.1,size*.25);for(let i=0;i<3;i++){const base=y-size*(.12+i*.21),width=size*(.28-i*.05),tip=base-size*.54;polygon([[x,tip],[x+width,base],[x,base+size*.05],[x-width,base]],tone[0]);polygon([[x,tip],[x,base+size*.05],[x-width,base]],tone[1])}}
 function crystal(x,y,h){const w=h*.27;glow(x,y-h*.55,h,'#d0f99155');polygon([[x,y-h],[x+w,y-h*.49],[x+2,y],[x-w,y-h*.34]],'#b0e995');polygon([[x,y-h],[x+2,y],[x-w,y-h*.34]],'#e4ffd4');polygon([[x,y-h],[x+w,y-h*.49],[x+2,y]],'#73c3ae')}
 function island(cx,cy,r,theme,landmark){
  ctx.save();ctx.translate(cx,cy);
  const n=18,edge=[],inner=[];
  for(let i=0;i<n;i++){let a=i*2*Math.PI/n,rad=r*(.86+.16*random());edge.push([Math.cos(a)*rad,Math.sin(a)*rad*.38]);inner.push([Math.cos(a)*r*.49,Math.sin(a)*r*.18-7-random()*7])}
  for(let i=0;i<n;i++){let a=edge[i],b=edge[(i+1)%n];if((a[1]+b[1])<0)continue;const depth=r*(.35+.26*random());
    const low=[(a[0]+b[0])*.37,(a[1]+b[1])*.38+depth];
    polygon([a,b,low],theme.rock[i%theme.rock.length]);polygon([b,[b[0]*.68,b[1]+r*.35],low],theme.rock[(i+1)%theme.rock.length]);}
  for(let i=0;i<n;i++){const j=(i+1)%n;polygon([inner[i],edge[i],edge[j]],theme.top[i%4]);polygon([inner[i],edge[j],inner[j]],theme.top[(i+1)%4]);polygon([[0,-9],inner[i],inner[j]],theme.top[(i+2)%4])}
  const fallsX=-r*.33,fallsY=r*.31;const water=ctx.createLinearGradient(0,fallsY,0,fallsY+r*.82);
  water.addColorStop(0,'#d0f4ef');water.addColorStop(.38,'#82cbd9cc');water.addColorStop(1,'#778bea00');
  polygon([[fallsX,fallsY],[fallsX+r*.12,fallsY+2],[fallsX+r*.08,fallsY+r*.82],[fallsX-r*.015,fallsY+r*.75]],water);
  line([[fallsX,fallsY],[fallsX+r*.015,fallsY+r*.47]],'#e1ffff99',1.8);
  for(let i=0;i<25;i++){let x=(random()-.5)*r*1.46,y=(random()-.5)*r*.44;if(Math.abs(x)<r*.27)continue;pine(x,y,r*(.15+random()*.21),theme.trees)}
  if(landmark===0){crystal(0,0,r*.65);crystal(-r*.16,4,r*.29);crystal(r*.18,2,r*.33)}
  if(landmark===1){for(const x of [-.18,.18]){polygon([[x*r-5,2],[x*r-4,-r*.46],[x*r+7,-r*.46],[x*r+9,0]],'#d5bddc');polygon([[x*r+7,-r*.46],[x*r+13,-r*.42],[x*r+13,-3],[x*r+9,0]],'#8c789e')}polygon([[-r*.26,-r*.44],[0,-r*.64],[r*.28,-r*.44],[0,-r*.36]],'#f2d5db');}
  if(landmark===2){pine(0,0,r*.85,['#935e92','#d5a1bd']);pine(-r*.2,5,r*.5,['#9a6697','#d9a8cb'])}
  ctx.restore();
 }
 glow(392,215,220,'#9e73ef30');glow(150,258,170,'#60c9bd22');
 for(let i=0;i<130;i++){const x=random()*W,y=random()*H,r=random()*1.15+.3;ctx.fillStyle=i%3?'#ddd8ff8c':'#e4ffc4aa';ctx.fillRect(x,y,r,r);if(i%19===0){line([[x-3,y],[x+3,y]],'#f1e6ffb0');line([[x,y-3],[x,y+3]],'#f1e6ffb0')}}
 const themes=[
 {top:['#95b6a8','#9fbcae','#7fa29f','#adc5ae'],rock:['#5c5578','#514963','#736984','#827593'],trees:['#346c69','#50847c']},
 {top:['#b4a6ca','#a99dc1','#cfc0d5','#a19bb7'],rock:['#635775','#736787','#524961','#80708d'],trees:['#656889','#81819c']},
 {top:['#c3a8c1','#d2b6ce','#b3a1b8','#b2a0bb'],rock:['#73617d','#5a4c69','#92768f','#64556e'],trees:['#77627f','#aa83a1']}];
 ctx.setLineDash([4,7]);ctx.strokeStyle='#d3c7edd4';ctx.lineWidth=2;ctx.beginPath();ctx.moveTo(155,283);ctx.bezierCurveTo(290,350,256,180,385,180);ctx.bezierCurveTo(474,163,485,279,581,242);ctx.stroke();ctx.setLineDash([]);
 island(385,170,105,themes[1],1);island(580,244,92,themes[2],2);island(147,283,134,themes[0],0);
}
function relic(i){
 const shapes=[
 '<path d="m72 13 24 36-22 44-29-36z" fill="#6fbc99"/><path d="m72 13 2 80-29-36z" fill="#d3ffd2"/><path d="m72 13 10 37-8 43 22-44z" fill="#96e6ae"/><path d="M45 57 29 41 25 61l22 21z" fill="#92cda4"/><path d="m94 64 16-17-1 24-19 16z" fill="#ddf6c2"/>',
 '<circle cx="70" cy="55" r="34" fill="#bf9de8"/><circle cx="66" cy="48" r="28" fill="#ddc2ff"/><circle cx="60" cy="42" r="15" fill="#f0deff"/><ellipse cx="70" cy="55" rx="57" ry="13" transform="rotate(-24 70 55)" fill="none" stroke="#f2d8fc" stroke-width="4"/><circle cx="108" cy="26" r="4" fill="#fff1d3"/>',
 '<path d="m44 29 28-10 22 14-28 11z" fill="#ffe5c6"/><path d="m44 29 22 15v35L44 65z" fill="#daa986"/><path d="m66 44 28-11v34L66 79z" fill="#edc59b"/><path d="m67 51 10 6-9 11-11-6z" fill="#fff0d7"/><path d="m89 67 14-6 10 7-15 6z" fill="#fbe7c5"/><path d="m89 67 9 7v15l-9-6z" fill="#c48b7f"/><path d="m98 74 15-6v14l-15 7z" fill="#edc59b"/>'];
 return '<svg aria-hidden="true" viewBox="0 0 140 106"><ellipse cx="70" cy="93" rx="37" ry="5" fill="#111423" opacity=".3"/>'+shapes[i]+'</svg>'
}
