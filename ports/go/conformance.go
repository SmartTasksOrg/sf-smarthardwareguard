package main
import ("bufio";"crypto/hmac";"crypto/sha256";"encoding/hex";"fmt";"os";"strings")
func sha(s string) string { h:=sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
func hmc(k,m string) string { mac:=hmac.New(sha256.New,[]byte(k)); mac.Write([]byte(m)); return hex.EncodeToString(mac.Sum(nil)) }
func commit(m,p,s string) string { return sha(m+"|"+p+"|"+s)[:32] }
func csv(x string) []string { if x==""{return []string{}}; return strings.Split(x,",") }
func has(a []string,v string) bool { for _,x:=range a { if x==v {return true} }; return false }
type Ref struct{backend string; allowed []string; aks map[string]string; impl []string}
func vr(b,pr,n,me,ak,sig string, iss,con []string, r Ref) string {
 if b!=r.backend {return "backend_mismatch"}
 if !has(iss,n){return "nonce_unknown"}
 if has(con,n){return "nonce_replayed"}
 if !has(r.impl,b){return "backend_unavailable"}
 key,ok:=r.aks[ak]
 if !ok || hmc(key,b+"|"+pr+"|"+n+"|"+me)!=sig {return "ak_signature_invalid"}
 if !has(r.allowed,me){return "measurement_not_known_good"}
 return "attested"
}
func main(){
 f:="../conformance/vectors.tsv"; if len(os.Args)>1 {f=os.Args[1]}
 file,_:=os.Open(f); defer file.Close()
 sc:=bufio.NewScanner(file); sc.Buffer(make([]byte,1<<20),1<<20)
 var ref Ref; fail:=0; total:=0
 for sc.Scan(){
  line:=sc.Text(); if line==""{continue}; F:=strings.Split(line,"\t"); total++
  switch F[0]{
  case "REF":
   aks:=map[string]string{}
   for _,x:=range csv(F[3]){ i:=strings.Index(x,":"); aks[x[:i]]=x[i+1:] }
   ref=Ref{F[1],csv(F[2]),aks,csv(F[4])}
  case "SHA": if sha(F[1])!=F[2]{fail++}
  case "HMAC": if hmc(F[1],F[2])!=F[3]{fail++}
  case "COMMIT": if commit(F[1],F[2],F[3])!=F[4]{fail++}
  case "VERIFY":
   r:=vr(F[1],F[2],F[3],F[4],F[5],F[6],csv(F[7]),csv(F[8]),ref); c:=commit(F[4],F[2],F[9])
   if r!=F[10]||c!=F[11]{fail++; fmt.Println("FAIL",F[3],r,"vs",F[10])}
  }
 }
 if fail==0 { fmt.Printf("go: CONFORMANT (%d vectors)\n",total) } else { fmt.Printf("go: %d FAIL\n",fail); os.Exit(1) }
}
