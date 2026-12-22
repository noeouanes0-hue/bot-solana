// Scan des wallets PumpSwap : écoute le marché, puis rejoue l'historique de chaque candidat
// comme si on l'avait copié (prix après son échange, frais compris, vente à sa première vente).
import fs from "node:fs";
const RPC="https://solana-rpc.publicnode.com",AMM="pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA",WSOL="So11111111111111111111111111111111111111112";
const LISTEN=+(process.env.LISTEN||240)*1e3,MAX=+(process.env.MAX||60),TXS=+(process.env.TXS||120),OUT=process.env.OUT||"wallets.json",END=Date.now()+(+(process.env.BUDGET||1080))*1e3;
const EV=[["Program data: Z/RSHyz1d3",1],["Program data: Pi83CqUD3C",0]],H=36e5,sleep=ms=>new Promise(r=>setTimeout(r,ms));
const A58="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz",b58=b=>{let x=BigInt("0x"+b.toString("hex")),o="";while(x>0n){o=A58[Number(x%58n)]+o;x/=58n}for(const c of b){if(c)break;o="1"+o}return o};
const u=(b,o)=>Number(b.readBigUInt64LE(o));
export function decode(s,i,buy){const d=Buffer.from(s.slice(i+14,i+262),"base64");if(d.length<184)return null;const k=buy?1:-1,ba=u(d,16),qa=u(d,64),b=u(d,48)-k*ba,q=u(d,56)+k*qa;return b>0&&q>0?{buy,t:u(d,8)*1e3,ba,qa,r:q/b,q,pool:b58(d.subarray(120,152)),w:b58(d.subarray(152,184))}:null}
let calls=0;
async function rpc(method,params){for(let i=0;i<4;i++){try{calls++;const r=await fetch(RPC,{method:"POST",signal:AbortSignal.timeout(12e3),headers:{"content-type":"application/json"},body:JSON.stringify({jsonrpc:"2.0",id:1,method,params})});if(r.ok){const j=await r.json();if(!j.error)return j.result;if(j.error.code===-32015)return null}}catch{}await sleep(1e3*2**i)}return null}
const listen=()=>new Promise(res=>{const S=new Map;let w,stop=false;const go=()=>{w=new WebSocket(RPC.replace("https","wss"));w.onopen=()=>w.send(JSON.stringify({jsonrpc:"2.0",id:1,method:"logsSubscribe",params:[{mentions:[AMM]},{commitment:"processed"}]}));
 w.onmessage=({data:m})=>{if(typeof m!=="string"||!m.includes('"err":null'))return;for(const[p,buy]of EV)for(let i=m.indexOf(p);i>=0;i=m.indexOf(p,i+20)){const e=decode(m,i,buy);if(!e||e.qa<1e8||e.q<5e10)continue;const o=S.get(e.w)||{n:0,p:new Set};o.n++;o.p.add(e.pool);S.set(e.w,o)}};
 w.onerror=()=>{};w.onclose=()=>{if(!stop)setTimeout(go,2e3)}};go();setTimeout(()=>{stop=true;w.close();res(S)},LISTEN)});
export function replay(E,now,price){ // allers-retours tels que le bot les copierait
 const open=new Map,R=[];for(const e of E.sort((a,b)=>a.t-b.t)){const o=open.get(e.pool);if(e.buy){if(!o&&e.qa>=5e7&&e.q>=5e10)open.set(e.pool,e)}else if(o){R.push(e.r/o.r*.98-1);open.delete(e.pool)}}
 let held=0;for(const[k,o]of open)if(now-o.t>H/6){held++;const p=price.get(k);R.push(p>0?Math.min(3,p/(o.r*1e-3)*.98-1):-1)}
 return{R:R.map(x=>Math.min(3,x)),held}}
export const stats=R=>{const N=R.length;if(!N)return{N,m:0,lo:-1,win:0};const m=R.reduce((a,b)=>a+b,0)/N,s=Math.sqrt(R.reduce((a,b)=>a+(b-m)**2,0)/Math.max(1,N-1));return{N,m,lo:m-1.64*(s+.1)/Math.sqrt(N),win:R.filter(x=>x>0).length/N}};
async function judge(a){const now=Date.now(),L=await rpc("getSignaturesForAddress",[a,{limit:300}]);if(!L)return null;if(!L.length)return{a,no:"vide"};
 const good=L.filter(x=>!x.err).slice(0,TXS),E=[];let miss=0;for(let i=0;i<good.length;i+=5){if(Date.now()>END)return null;for(const t of await Promise.all(good.slice(i,i+5).map(x=>rpc("getTransaction",[x.signature,{encoding:"json",maxSupportedTransactionVersion:1}])))){if(!t)miss++;for(const l of t?.meta?.logMessages||[])for(const[p,buy]of EV)if(l.startsWith(p)){const e=decode(l,0,buy);if(e&&e.w===a)E.push(e)}}}
 if(miss>good.length*.1)return null;
 const price=new Map,P=[...new Set(E.map(e=>e.pool))],bad=new Set;for(let i=0;i<P.length;i+=30){try{const r=await fetch("https://api.dexscreener.com/latest/dex/pairs/solana/"+P.slice(i,i+30).join(","),{signal:AbortSignal.timeout(12e3)});if(!r.ok)return null;for(const y of(await r.json()).pairs||[])if(y.quoteToken?.address===WSOL)price.set(y.pairAddress,y.liquidity?.usd>2e3?+y.priceNative:0);else bad.add(y.pairAddress)}catch{return null}await sleep(250)}
 const{R,held}=replay(E.filter(e=>!bad.has(e.pool)),now,price),s=stats(R);
 return{a,N:s.N,m:+s.m.toFixed(4),lo:+s.lo.toFixed(4),win:+s.win.toFixed(3),held,h:Math.round((now-(E[0]?.t||now))/H),last:E.at(-1)?.t||0,at:now}}
async function main(){let old={list:[],seen:{}};try{old={...old,...JSON.parse(fs.readFileSync(OUT,"utf8"))};old.seen=JSON.parse(fs.readFileSync("seen.json","utf8"))}catch{}
 const now=Date.now(),seen=Object.fromEntries(Object.entries(old.seen).filter(([,t])=>now-t<72*H).sort((a,b)=>b[1]-a[1]).slice(0,4000)),S=await listen();
 const C=[...S].filter(([a,o])=>!seen[a]).sort(()=>Math.random()-.5).map(x=>x[0]);
 const again=old.list.map(x=>x.a),todo=[...again,...C.filter(a=>!again.includes(a))].slice(0,3000),out=[],no={};let done=0,deep=0;
 for(const a of todo){if(Date.now()>END||deep>=MAX+again.length)break;const r=await judge(a);if(!r){const p=old.list.find(x=>x.a===a);if(p)out.push(p);no.erreur=(no.erreur||0)+1;continue}done++;if(!r.no)deep++;if(!r.no&&r.N>=8&&r.lo>0&&now-r.last<48*H)out.push(r);else{seen[a]=now;const k=r.no||(r.N<8?"trop peu de trades":r.m<=0?"perdant à copier":r.lo<=0?"pas assez sûr":"inactif");no[k]=(no[k]||0)+1}}
 for(const p of old.list)if(!out.some(x=>x.a===p.a)&&!seen[p.a])out.push(p);
 const res={v:1,at:Date.now(),vus:S.size,juges:done,refus:no,total:(old.total||0)+done,list:out.sort((a,b)=>b.lo-a.lo).slice(0,25)};fs.writeFileSync(OUT,JSON.stringify(res));fs.writeFileSync("seen.json",JSON.stringify(seen));console.log(JSON.stringify({...res,seen:Object.keys(seen).length,calls},null,1))}
if(process.argv[1]?.endsWith("scan.mjs"))await main().then(()=>process.exit(0));
