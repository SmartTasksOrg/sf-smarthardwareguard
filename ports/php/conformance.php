<?php
function sha256hex($s){return hash('sha256',$s);}
function hmachex($k,$m){return hash_hmac('sha256',$m,$k);}
function commitv($m,$p,$s){return substr(sha256hex("$m|$p|$s"),0,32);}
function csv($x){return $x===''?[]:explode(',',$x);}
function verifyReason($b,$pr,$n,$me,$ak,$sig,$iss,$con,$ref){
  if($b!==$ref['backend'])return"backend_mismatch";
  if(!in_array($n,$iss,true))return"nonce_unknown";
  if(in_array($n,$con,true))return"nonce_replayed";
  if(!in_array($b,$ref['impl'],true))return"backend_unavailable";
  $key=$ref['aks'][$ak]??null;
  if($key===null||hmachex($key,"$b|$pr|$n|$me")!==$sig)return"ak_signature_invalid";
  if(!in_array($me,$ref['allowed'],true))return"measurement_not_known_good";
  return"attested";}
$f=$argv[1]??__DIR__.'/../conformance/vectors.tsv';
$ref=[];$fail=0;$total=0;
foreach(explode("\n",file_get_contents($f)) as $line){ if($line==='')continue;$F=explode("\t",$line);$total++;
  if($F[0]==='REF'){$aks=[];foreach(csv($F[3]) as $x){$i=strpos($x,':');$aks[substr($x,0,$i)]=substr($x,$i+1);}$ref=['backend'=>$F[1],'allowed'=>csv($F[2]),'aks'=>$aks,'impl'=>csv($F[4])];}
  elseif($F[0]==='SHA'){if(sha256hex($F[1])!==$F[2]){$fail++;}}
  elseif($F[0]==='HMAC'){if(hmachex($F[1],$F[2])!==$F[3]){$fail++;}}
  elseif($F[0]==='COMMIT'){if(commitv($F[1],$F[2],$F[3])!==$F[4]){$fail++;}}
  elseif($F[0]==='VERIFY'){$r=verifyReason($F[1],$F[2],$F[3],$F[4],$F[5],$F[6],csv($F[7]),csv($F[8]),$ref);$c=commitv($F[4],$F[2],$F[9]);if($r!==$F[10]||$c!==$F[11]){$fail++;echo "FAIL VERIFY {$F[3]} $r vs {$F[10]}\n";}}
}
echo $fail===0?"php: CONFORMANT ($total vectors)\n":"php: $fail FAIL\n";exit($fail?1:0);
