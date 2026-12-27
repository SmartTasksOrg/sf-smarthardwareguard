// sf-smarthardwareguard — C++ port conformance check (reuses the embedded SHA-256/HMAC core).
#include <string>
#include <vector>
#include <fstream>
#include <sstream>
#include <iostream>
#include <map>
extern "C" {
#include "../c/sha256.h"
}

static std::string sha(const std::string& m){ char h[65]; sha256_hex(m.data(), m.size(), h); return h; }
static std::string hmac(const std::string& k,const std::string& m){
  char h[65]; hmac_sha256_hex(k.data(), k.size(), m.data(), m.size(), h); return h;
}
static std::string commit(const std::string& m,const std::string& p,const std::string& s){
  return sha(m + "|" + p + "|" + s).substr(0,32);
}
static std::vector<std::string> csv(const std::string& s){
  std::vector<std::string> v; if(s.empty()) return v;
  std::stringstream ss(s); std::string t; while(std::getline(ss,t,',')) v.push_back(t); return v;
}
static bool has(const std::vector<std::string>& v,const std::string& x){
  for(auto& e:v) if(e==x) return true; return false;
}
static std::vector<std::string> tabs(const std::string& line){
  std::vector<std::string> v; std::string cur;
  for(char c: line){ if(c=='\t'){ v.push_back(cur); cur.clear(); } else cur.push_back(c); }
  v.push_back(cur); return v;
}

struct Ref { std::string backend; std::vector<std::string> allowed, impl; std::map<std::string,std::string> aks; };

static std::string verify_reason(const std::string& b,const std::string& pr,const std::string& n,
    const std::string& me,const std::string& ak,const std::string& sig,
    const std::vector<std::string>& iss,const std::vector<std::string>& con,const Ref& ref){
  if(b!=ref.backend) return "backend_mismatch";
  if(!has(iss,n)) return "nonce_unknown";
  if(has(con,n)) return "nonce_replayed";
  if(!has(ref.impl,b)) return "backend_unavailable";
  auto it=ref.aks.find(ak);
  if(it==ref.aks.end() || hmac(it->second, b+"|"+pr+"|"+n+"|"+me)!=sig) return "ak_signature_invalid";
  if(!has(ref.allowed,me)) return "measurement_not_known_good";
  return "attested";
}

int main(int argc,char**argv){
  std::string path = argc>1?argv[1]:"../conformance/vectors.tsv";
  std::ifstream in(path); if(!in){ std::cerr<<"open fail\n"; return 2; }
  std::string line; Ref ref; int fail=0,total=0;
  while(std::getline(in,line)){
    if(!line.empty() && line.back()=='\r') line.pop_back();
    if(line.empty()) continue;
    auto F=tabs(line); total++;
    auto G=[&](size_t i){ return i<F.size()?F[i]:std::string(); };
    if(F[0]=="REF"){
      ref.backend=G(1); ref.allowed=csv(G(2)); ref.impl=csv(G(4)); ref.aks.clear();
      for(auto& kv: csv(G(3))){ auto p=kv.find(':'); if(p!=std::string::npos) ref.aks[kv.substr(0,p)]=kv.substr(p+1); }
    } else if(F[0]=="SHA"){ if(sha(G(1))!=G(2)){ fail++; std::cout<<"FAIL SHA\n"; } }
    else if(F[0]=="HMAC"){ if(hmac(G(1),G(2))!=G(3)){ fail++; std::cout<<"FAIL HMAC\n"; } }
    else if(F[0]=="COMMIT"){ if(commit(G(1),G(2),G(3))!=G(4)){ fail++; std::cout<<"FAIL COMMIT\n"; } }
    else if(F[0]=="VERIFY"){
      auto r=verify_reason(G(1),G(2),G(3),G(4),G(5),G(6),csv(G(7)),csv(G(8)),ref);
      auto c=commit(G(4),G(2),G(9));
      if(r!=G(10)||c!=G(11)){ fail++; std::cout<<"FAIL VERIFY "<<G(3)<<": "<<r<<" vs "<<G(10)<<"\n"; }
    }
  }
  std::cout<<(fail==0?("cpp: CONFORMANT ("+std::to_string(total)+" vectors)"):("cpp: "+std::to_string(fail)+" FAIL"))<<"\n";
  return fail?1:0;
}
