require 'digest'; require 'openssl'
def sha256hex(s) Digest::SHA256.hexdigest(s) end
def hmachex(k,m) OpenSSL::HMAC.hexdigest('SHA256',k,m) end
def commitv(m,p,s) sha256hex("#{m}|#{p}|#{s}")[0,32] end
def csv(x) x=='' ? [] : x.split(',') end
def verify_reason(b,pr,n,me,ak,sig,iss,con,ref)
  return "backend_mismatch" if b!=ref[:backend]
  return "nonce_unknown" unless iss.include?(n)
  return "nonce_replayed" if con.include?(n)
  return "backend_unavailable" unless ref[:impl].include?(b)
  key=ref[:aks][ak]
  return "ak_signature_invalid" if key.nil? || hmachex(key,"#{b}|#{pr}|#{n}|#{me}")!=sig
  return "measurement_not_known_good" unless ref[:allowed].include?(me)
  "attested"
end
f=ARGV[0]||File.join(__dir__,'..','conformance','vectors.tsv')
ref={};fail=0;total=0
File.read(f).split("\n").each do |line|
  next if line==''
  g=line.split("\t");total+=1
  case g[0]
  when 'REF' then aks={};csv(g[3]).each{|x| i=x.index(':');aks[x[0...i]]=x[(i+1)..]};ref={backend:g[1],allowed:csv(g[2]),aks:aks,impl:csv(g[4])}
  when 'SHA' then fail+=1 if sha256hex(g[1])!=g[2]
  when 'HMAC' then fail+=1 if hmachex(g[1],g[2])!=g[3]
  when 'COMMIT' then fail+=1 if commitv(g[1],g[2],g[3])!=g[4]
  when 'VERIFY' then r=verify_reason(g[1],g[2],g[3],g[4],g[5],g[6],csv(g[7]),csv(g[8]),ref);c=commitv(g[4],g[2],g[9]);(fail+=1;puts "FAIL #{g[3]} #{r} vs #{g[10]}") if r!=g[10]||c!=g[11]
  end
end
puts fail==0 ? "ruby: CONFORMANT (#{total} vectors)" : "ruby: #{fail} FAIL"
exit(fail==0 ? 0 : 1)
