const crypto=require('crypto'), fs=require('fs'), path=require('path');
const sha=s=>crypto.createHash('sha256').update(Buffer.from(s,'utf8')).digest('hex');
const hmac=(k,m)=>crypto.createHmac('sha256',Buffer.from(k,'utf8')).update(Buffer.from(m,'utf8')).digest('hex');
const commit=(m,p,s)=>sha(`${m}|${p}|${s}`).slice(0,32);
const csv=x=>x===''?[]:x.split(',');
function verifyReason(b,pr,n,me,ak,sig,iss,con,ref){
  if(b!==ref.backend)return"backend_mismatch";
  if(!iss.includes(n))return"nonce_unknown";
  if(con.includes(n))return"nonce_replayed";
  if(!ref.impl.includes(b))return"backend_unavailable";
  const key=ref.aks[ak];
  if(key===undefined||hmac(key,`${b}|${pr}|${n}|${me}`)!==sig)return"ak_signature_invalid";
  if(!ref.allowed.includes(me))return"measurement_not_known_good";
  return"attested";
}
const f=process.argv[2]||path.join(__dirname,'..','conformance','vectors.tsv');
let ref={},fail=0,total=0;
for(const line of fs.readFileSync(f,'utf8').split('\n')){
  if(!line)continue;const F=line.split('\t');total++;
  if(F[0]==='REF')ref={backend:F[1],allowed:csv(F[2]),aks:Object.fromEntries(csv(F[3]).map(x=>{const i=x.indexOf(':');return[x.slice(0,i),x.slice(i+1)];})),impl:csv(F[4])};
  else if(F[0]==='SHA'){if(sha(F[1])!==F[2]){fail++;console.log('FAIL SHA',F[1]);}}
  else if(F[0]==='HMAC'){if(hmac(F[1],F[2])!==F[3]){fail++;console.log('FAIL HMAC');}}
  else if(F[0]==='COMMIT'){if(commit(F[1],F[2],F[3])!==F[4]){fail++;console.log('FAIL COMMIT');}}
  else if(F[0]==='VERIFY'){const r=verifyReason(F[1],F[2],F[3],F[4],F[5],F[6],csv(F[7]),csv(F[8]),ref);const c=commit(F[4],F[2],F[9]);if(r!==F[10]||c!==F[11]){fail++;console.log('FAIL VERIFY',F[3],r,'vs',F[10]);}}
}
console.log(fail===0?`node: CONFORMANT (${total} vectors)`:`node: ${fail} FAIL`);process.exit(fail?1:0);
