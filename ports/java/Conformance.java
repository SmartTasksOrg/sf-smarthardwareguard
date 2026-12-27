import java.nio.file.*;import java.util.*;import java.security.MessageDigest;import javax.crypto.Mac;import javax.crypto.spec.SecretKeySpec;
public class Conformance {
 static String hex(byte[] b){StringBuilder s=new StringBuilder();for(byte x:b)s.append(String.format("%02x",x));return s.toString();}
 static String sha(String s)throws Exception{return hex(MessageDigest.getInstance("SHA-256").digest(s.getBytes("UTF-8")));}
 static String hmac(String k,String m)throws Exception{Mac mac=Mac.getInstance("HmacSHA256");mac.init(new SecretKeySpec(k.getBytes("UTF-8"),"HmacSHA256"));return hex(mac.doFinal(m.getBytes("UTF-8")));}
 static String commit(String m,String p,String s)throws Exception{return sha(m+"|"+p+"|"+s).substring(0,32);}
 static List<String> csv(String x){return x.isEmpty()?new ArrayList<>():Arrays.asList(x.split(","));}
 static String backend; static List<String> allowed,impl; static Map<String,String> aks;
 static String vr(String b,String pr,String n,String me,String ak,String sig,List<String> iss,List<String> con)throws Exception{
   if(!b.equals(backend))return"backend_mismatch";
   if(!iss.contains(n))return"nonce_unknown";
   if(con.contains(n))return"nonce_replayed";
   if(!impl.contains(b))return"backend_unavailable";
   String key=aks.get(ak);
   if(key==null||!hmac(key,b+"|"+pr+"|"+n+"|"+me).equals(sig))return"ak_signature_invalid";
   if(!allowed.contains(me))return"measurement_not_known_good";
   return"attested";}
 public static void main(String[] a)throws Exception{
   String f=a.length>0?a[0]:"../conformance/vectors.tsv"; int fail=0,total=0;
   for(String line:Files.readAllLines(Paths.get(f))){ if(line.isEmpty())continue; String[] F=line.split("\t",-1); total++;
     switch(F[0]){
       case "REF": backend=F[1];allowed=csv(F[2]);aks=new HashMap<>();for(String x:csv(F[3])){int i=x.indexOf(':');aks.put(x.substring(0,i),x.substring(i+1));}impl=csv(F[4]);break;
       case "SHA": if(!sha(F[1]).equals(F[2]))fail++;break;
       case "HMAC": if(!hmac(F[1],F[2]).equals(F[3]))fail++;break;
       case "COMMIT": if(!commit(F[1],F[2],F[3]).equals(F[4]))fail++;break;
       case "VERIFY": String r=vr(F[1],F[2],F[3],F[4],F[5],F[6],csv(F[7]),csv(F[8]));String c=commit(F[4],F[2],F[9]);if(!r.equals(F[10])||!c.equals(F[11])){fail++;System.out.println("FAIL "+F[3]+" "+r);}break;
     }
   }
   System.out.println(fail==0?"java: CONFORMANT ("+total+" vectors)":"java: "+fail+" FAIL");
   System.exit(fail==0?0:1);
 }
}
