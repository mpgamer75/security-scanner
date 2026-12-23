// Browser checks of the HTML report: search, sort, links, print, no-JS, layout, contrast.
// Usage: python3 tests/browser/samples.py . DIR && node tests/browser/report.test.js DIR
const {chromium}=require('playwright');const d=require('path').resolve(process.argv[2]);let bad=0;
const ok=(n,c,x='')=>{if(!c)bad++;console.log((c?'ok   ':'FAIL ')+n+(c?'':' '+JSON.stringify(x)))};
(async()=>{const b=await chromium.launch();const errs=[];
const open=async(f,o={},h='')=>{const c=await b.newContext({viewport:{width:1440,height:900},...o});const p=await c.newPage();p.on('pageerror',e=>errs.push(e.message));await p.goto('file://'+d+'/'+f+h);await p.waitForTimeout(o.wait||0);return p};
const shown=p=>p.$$eval('tr.frow:not(.hidden)',r=>r.length);
let p=await open('huge.html');
for(const [q,n] of [['10.0.0.1',3],['10.0.0.1:2',1],['nuclei 10.0.0.1 252',1],['zzz',0]]){await p.fill('#finding-search',q);ok('search '+q,await shown(p)==n,await shown(p))}
await p.click('#clear-filters');ok('focus after clear',await p.evaluate(()=>document.activeElement.id)=='finding-search');
await p.click('.stat[data-sev=critical]');ok('stat pressed + chip',await p.$eval('.stat[data-sev=critical]',e=>e.getAttribute('aria-pressed'))=='true'&&await shown(p)==120);
await p.click('.stat[data-sev=critical]');
await p.focus('th[data-sort=host] button');await p.keyboard.press('Enter');
let h=await p.$$eval('tr.frow',r=>r.slice(0,4).map(x=>x.dataset.host));ok('keyboard numeric host sort',h[0]=='10.0.0.0'&&h[3]=='10.0.0.1',h);ok('aria-sort',await p.$eval('th[data-sort=host]',e=>e.getAttribute('aria-sort'))=='ascending');
p=await open('rich.html');
await p.click('th[data-sort=source] button');let so=await p.$$eval('tr.frow',r=>r.map(x=>x.dataset.source));ok('source sort',JSON.stringify(so)==JSON.stringify([...so].sort()),so);
const btn=p.locator('.expand-btn').first();await btn.click();await p.fill('#finding-search','zzz');await p.fill('#finding-search','');ok('evidence state survives filter',await btn.getAttribute('aria-expanded')=='true'&&await p.$$eval('.evidence-row',r=>r.filter(x=>getComputedStyle(x).display!='none').length)==1);
const id=await p.$eval('tr.frow[data-title^="ssl-heart"]',e=>e.id);let q=await open('rich.html',{},'#'+id);ok('deep link opens',await q.$eval('#'+id+' + tr',e=>getComputedStyle(e).display!='none'));
ok('columns match',await p.$$eval('.svc-tbl',t=>t.every(x=>x.querySelectorAll('th').length==x.querySelector('tbody tr').children.length)));
await p.evaluate(()=>{navigator.clipboard.writeText=()=>Promise.reject()});const[dl]=await Promise.all([p.waitForEvent('download'),p.click('#copy-markdown')]);ok('markdown fallback',dl.suggestedFilename()=='assessment.md');
await p.emulateMedia({media:'print'});ok('print: all evidence',await p.$$eval('.evidence-row',r=>r.every(x=>getComputedStyle(x).display!='none')));
await p.emulateMedia({media:'screen'});await p.click('.chip[data-sev-filter=critical]');await p.emulateMedia({media:'print'});ok('print filtered: 2',await p.$$eval('.evidence-row',r=>r.filter(x=>getComputedStyle(x).display!='none').length)==2);
q=await open('rich.html',{colorScheme:'dark'});await q.emulateMedia({media:'print',colorScheme:'dark'});ok('print light from dark',await q.$eval('.f-title',e=>getComputedStyle(e).color)=='rgb(20, 24, 31)');await q.pdf({path:d+'/rich.pdf',format:'A4'});
q=await open('rich.html',{javaScriptEnabled:false});ok('no JS: evidence shown, toolbar hidden',await q.locator('.evidence').first().isVisible()&&!await q.locator('.toolbar').isVisible());
for(const f of ['rich','empty','huge'])for(const w of [320,390,768,1100,1440]){q=await open(f+'.html',{viewport:{width:w,height:800}});const m=await q.evaluate(()=>{const l=[...document.querySelectorAll('.masthead,.statusline,.layout,.foot,.gaps')].map(e=>Math.round(e.getBoundingClientRect().left));return[document.documentElement.scrollWidth,l]});ok(f+' '+w+' no overflow, aligned gutter',m[0]<=w&&new Set(m[1]).size==1&&m[1][0]>=9,m)}
// contrast
for(const cs of ['light','dark']){q=await open('rich.html',{colorScheme:cs});await q.waitForTimeout(700);const low=await q.evaluate(()=>{const P=c=>{const m=c.match(/[\d.]+/g).map(Number);return c.startsWith('color(')?[m[0]*255,m[1]*255,m[2]*255,m[3]??1]:[m[0],m[1],m[2],m[3]??1]};const L=c=>{const f=v=>{v/=255;return v<=.03928?v/12.92:((v+.055)/1.055)**2.4};return .2126*f(c[0])+.7152*f(c[1])+.0722*f(c[2])};const out={};for(const e of document.querySelectorAll('body *')){if(![...e.childNodes].some(n=>n.nodeType==3&&n.data.trim())||!e.offsetParent||e.matches('.f-link,.roe,option,[aria-hidden=true]'))continue;let st=[],x=e;while(x){const c=P(getComputedStyle(x).backgroundColor);st.push(c);if(c[3]==1)break;x=x.parentElement}let bg=[255,255,255];for(const c of st.reverse())bg=bg.map((v,i)=>v*(1-c[3])+c[i]*c[3]);const a=L(P(getComputedStyle(e).color)),k=L(bg),r=(Math.max(a,k)+.05)/(Math.min(a,k)+.05);if(r<4.5)out[e.className||e.tagName]=r.toFixed(2)}return out});ok('contrast '+cs,!Object.keys(low).length,low)}
ok('no JS errors',!errs.length,errs);console.log(bad?bad+' FAILED':'ALL OK');await b.close();process.exit(bad?1:0)})().catch(e=>{console.error(e);process.exit(1)})
