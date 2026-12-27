/* sf-smarthardwareguard — C port conformance check (embedded SHA-256/HMAC). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sha256.h"

/* commit(m,p,s) = sha256_hex(m|p|s)[:32] */
static void commit(const char *m,const char *p,const char *s,char out[33]){
  char buf[1024], h[65];
  snprintf(buf,sizeof(buf),"%s|%s|%s",m,p,s);
  sha256_hex(buf,strlen(buf),h);
  memcpy(out,h,32); out[32]=0;
}

/* split s on ',' ; returns 1 if token `tok` is present */
static int in_csv(const char *s,const char *tok){
  if(!s||!*s) return 0;
  char tmp[2048]; strncpy(tmp,s,sizeof(tmp)-1); tmp[sizeof(tmp)-1]=0;
  char *save=NULL,*t=strtok_r(tmp,",",&save);
  while(t){ if(strcmp(t,tok)==0) return 1; t=strtok_r(NULL,",",&save); }
  return 0;
}

/* REF state */
static char ref_backend[64]="", ref_allowed[1024]="", ref_aks[1024]="", ref_impl[256]="";

/* lookup ak key in "id:key,id2:key2" */
static int ak_lookup(const char *ak,char *out,size_t n){
  char tmp[1024]; strncpy(tmp,ref_aks,sizeof(tmp)-1); tmp[sizeof(tmp)-1]=0;
  char *save=NULL,*t=strtok_r(tmp,",",&save);
  while(t){ char *c=strchr(t,':'); if(c){ *c=0; if(strcmp(t,ak)==0){ strncpy(out,c+1,n-1); out[n-1]=0; return 1; } } t=strtok_r(NULL,",",&save); }
  return 0;
}

static const char* verify_reason(const char *b,const char *pr,const char *n,const char *me,
                                 const char *ak,const char *sig,const char *iss,const char *con){
  if(strcmp(b,ref_backend)!=0) return "backend_mismatch";
  if(!in_csv(iss,n)) return "nonce_unknown";
  if(in_csv(con,n)) return "nonce_replayed";
  if(!in_csv(ref_impl,b)) return "backend_unavailable";
  char key[512]; if(!ak_lookup(ak,key,sizeof(key))) return "ak_signature_invalid";
  char body[1024],mac[65];
  snprintf(body,sizeof(body),"%s|%s|%s|%s",b,pr,n,me);
  hmac_sha256_hex(key,strlen(key),body,strlen(body),mac);
  if(strcmp(mac,sig)!=0) return "ak_signature_invalid";
  if(!in_csv(ref_allowed,me)) return "measurement_not_known_good";
  return "attested";
}

/* split a line into tab fields (keeps empties), up to maxf */
static int split_tab(char *line,char **f,int maxf){
  int n=0; char *p=line;
  f[n++]=p;
  for(;*p;p++){ if(*p=='\t'){ *p=0; if(n<maxf) f[n++]=p+1; } }
  return n;
}

int main(int argc,char**argv){
  const char *path=argc>1?argv[1]:"../conformance/vectors.tsv";
  FILE *fp=fopen(path,"r"); if(!fp){ perror("open"); return 2; }
  char line[8192]; int fail=0,total=0;
  while(fgets(line,sizeof(line),fp)){
    size_t L=strlen(line); while(L&&(line[L-1]=='\n'||line[L-1]=='\r')) line[--L]=0;
    if(!L) continue;
    char *f[16]; int nf=split_tab(line,f,16); total++;
    if(strcmp(f[0],"REF")==0){
      strncpy(ref_backend,nf>1?f[1]:"",sizeof(ref_backend)-1);
      strncpy(ref_allowed,nf>2?f[2]:"",sizeof(ref_allowed)-1);
      strncpy(ref_aks,nf>3?f[3]:"",sizeof(ref_aks)-1);
      strncpy(ref_impl,nf>4?f[4]:"",sizeof(ref_impl)-1);
    } else if(strcmp(f[0],"SHA")==0){
      char h[65]; sha256_hex(f[1],strlen(f[1]),h);
      if(strcmp(h,f[2])!=0){ fail++; printf("FAIL SHA '%s'\n",f[1]); }
    } else if(strcmp(f[0],"HMAC")==0){
      char h[65]; hmac_sha256_hex(f[1],strlen(f[1]),f[2],strlen(f[2]),h);
      if(strcmp(h,f[3])!=0){ fail++; printf("FAIL HMAC\n"); }
    } else if(strcmp(f[0],"COMMIT")==0){
      char c[33]; commit(f[1],f[2],nf>3?f[3]:"",c);
      if(strcmp(c,f[4])!=0){ fail++; printf("FAIL COMMIT\n"); }
    } else if(strcmp(f[0],"VERIFY")==0){
      /* b pr n me ak sig iss con salt reason commit */
      const char *r=verify_reason(f[1],f[2],f[3],f[4],f[5],f[6],nf>7?f[7]:"",nf>8?f[8]:"");
      char c[33]; commit(f[4],f[2],nf>9?f[9]:"",c);
      if(strcmp(r,f[10])!=0||strcmp(c,f[11])!=0){ fail++; printf("FAIL VERIFY %s: %s vs %s\n",f[3],r,f[10]); }
    }
  }
  fclose(fp);
  if(fail==0) printf("c: CONFORMANT (%d vectors)\n",total); else printf("c: %d FAIL\n",fail);
  return fail?1:0;
}
