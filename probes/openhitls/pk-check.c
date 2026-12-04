#include <stdio.h>
#include <stdlib.h>
#include "crypt_mldsa.h"
static uint8_t *rf(const char*p,uint32_t*l){FILE*f=fopen(p,"rb");if(!f)return NULL;fseek(f,0,SEEK_END);long n=ftell(f);fseek(f,0,SEEK_SET);uint8_t*b=malloc(n);fread(b,1,n,f);fclose(f);*l=n;return b;}
int main(){
  CRYPT_ML_DSA_Ctx *ctx = CRYPT_ML_DSA_NewCtx();
  int32_t id = CRYPT_MLDSA_TYPE_MLDSA_65;
  CRYPT_ML_DSA_Ctrl(ctx, CRYPT_CTRL_SET_PARA_BY_ID, &id, sizeof(id));
  uint32_t skL, pkL;
  uint8_t *sk=rf("/tmp/r-sk.bin",&skL);
  uint8_t *pk=rf("/tmp/r-pk.bin",&pkL);
  CRYPT_MlDsaPrv prv={.data=sk,.len=skL};
  printf("SetPrvKey rc=%d (skLen=%u)\n", CRYPT_ML_DSA_SetPrvKey(ctx,&prv), skL);
  CRYPT_MlDsaPub pub; uint8_t pkbuf[1952]; pub.data=pkbuf; pub.len=1952;
  int gp=CRYPT_ML_DSA_GetPubKey(ctx,&pub);
  printf("GetPubKey rc=%d\n", gp);
  FILE*f=fopen("/tmp/derived-pk.bin","wb"); fwrite(pkbuf,1,1952,f); fclose(f);
  // 对照：导入 pk 后 GetPrvKey 推导？
  CRYPT_MlDsaPub pubin={.data=pk,.len=pkL};
  printf("SetPubKey rc=%d\n", CRYPT_ML_DSA_SetPubKey(ctx,&pubin));
  return 0;
}
