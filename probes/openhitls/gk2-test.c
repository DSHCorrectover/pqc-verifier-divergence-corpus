#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypt_mldsa.h"
#include "crypt_eal_rand.h"
#include "crypt_algid.h"
static uint8_t *rf(const char*p,uint32_t*l){FILE*f=fopen(p,"rb");if(!f)return NULL;fseek(f,0,SEEK_END);long n=ftell(f);fseek(f,0,SEEK_SET);uint8_t*b=malloc(n);fread(b,1,n,f);fclose(f);*l=n;return b;}
int main(){
  // 前置：初始化默认 DRBG
  int ri = CRYPT_EAL_RandInit(CRYPT_RAND_AES256_CTR, NULL, NULL, NULL, 0);
  printf("RandInit rc=%d\n", ri);
  CRYPT_ML_DSA_Ctx *ctx = CRYPT_ML_DSA_NewCtx();
  int32_t id = CRYPT_MLDSA_TYPE_MLDSA_65;
  CRYPT_ML_DSA_Ctrl(ctx, CRYPT_CTRL_SET_PARA_BY_ID, &id, sizeof(id));
  int flag=1; CRYPT_ML_DSA_Ctrl(ctx, CRYPT_CTRL_SET_DETERMINISTIC_FLAG, &flag, sizeof(flag));
  int gk = CRYPT_ML_DSA_GenKey(ctx);
  printf("GenKey rc=%d\n", gk);
  if(gk!=0){ printf("GenKey failed, abort\n"); return 1; }
  uint32_t msgL; uint8_t *msg = rf("/tmp/r-msg.bin",&msgL);
  uint8_t sig[5000]; uint32_t sigL=sizeof(sig);
  int rc = CRYPT_ML_DSA_Sign(ctx, 0, msg, msgL, sig, &sigL);
  printf("det-sign rc=%d actualLen=%u\n", rc, sigL);
  if(rc==0){ FILE*f=fopen("/tmp/gk2-det.bin","wb"); fwrite(sig,1,sigL,f); fclose(f); }
  CRYPT_MlDsaPub pub; uint8_t pkbuf[1952]; pub.data=pkbuf; pub.len=1952;
  int gp=CRYPT_ML_DSA_GetPubKey(ctx,&pub);
  printf("GetPubKey rc=%d\n", gp);
  if(gp==0){ FILE*f=fopen("/tmp/gk2-pk.bin","wb"); fwrite(pkbuf,1,1952,f); fclose(f); }
  printf("self-verify: %d\n", CRYPT_ML_DSA_Verify(ctx,0,msg,msgL,sig,sigL));
  // 再测：导入 noble sk (r-sk.bin) 后 det-sign —— 同 ctx 复用
  return 0;
}
