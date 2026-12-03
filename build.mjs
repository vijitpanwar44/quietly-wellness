import fs from 'node:fs';
import { build } from 'esbuild';
const read=p=>fs.readFileSync(p,'utf8').replace(/^\uFEFF/,'');
const home=read('landing.html').replace(/<style>[\s\S]*?<\/style>/,'<style>'+read('theme.css')+'\n'+read('atlas.css')+'</style>');
const values={HOME:home.replace('/* ATLAS_INTERFACE */',()=>read('atlas-art.js')+'\n'+read('atlas-hub.js')),STYLE:home.match(/<style>([\s\S]*?)<\/style>/)[1],PHOTO:fs.readFileSync('portrait.jpg').toString('base64'),LESSONS:JSON.parse(read('lessons.json'))};
fs.mkdirSync('dist/server',{recursive:true});
await build({bundle:true,format:'esm',platform:'browser',target:'es2022',outfile:'dist/server/index.js',stdin:{resolveDir:process.cwd(),contents:Object.entries(values).map(([k,v])=>'const '+k+' = '+JSON.stringify(v)+';').join('\n')+'\n'+read('worker.mjs')}});
fs.mkdirSync('public',{recursive:true});
fs.copyFileSync('portrait.jpg','public/portrait.jpg');
