import fs from 'node:fs';
const read=p=>fs.readFileSync(p,'utf8').replace(/^\uFEFF/,'');
const home=read('landing.html');
const values={HOME:home,STYLE:home.match(/<style>([\s\S]*?)<\/style>/)[1],PHOTO:fs.readFileSync('mountains.jpg').toString('base64'),LESSONS:JSON.parse(read('lessons.json'))};
fs.mkdirSync('dist/server',{recursive:true});
fs.writeFileSync('dist/server/index.js',Object.entries(values).map(([k,v])=>'const '+k+' = '+JSON.stringify(v)+';').join('\n')+'\n'+read('worker.mjs'));
