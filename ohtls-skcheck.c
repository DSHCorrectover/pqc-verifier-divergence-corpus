#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypt_mldsa.h"
#include "crypt_algid.h"
static uint8_t *readfile(const char *p, uint32_t *len){
    FILE *f = fopen(p, "rb"); if(!f) return NULL;
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *b = malloc(n); fread(b,1,n,f); fclose(f); *len=n; return b;
}
int main(){
    CRYPT_ML_DSA_Ctx *ctx = CRYPT_ML_DSA_NewCtx();
    int32_t id = CRYPT_MLDSA_TYPE_MLDSA_65;
    CRYPT_ML_DSA_Ctrl(ctx, CRYPT_CTRL_SET_PARA_BY_ID, &id, sizeof(id));
    uint32_t skLen; uint8_t *sk = readfile("/tmp/n65-sk.bin", &skLen);
    CRYPT_MlDsaPrv prv = { .data = sk, .len = skLen };
    printf("setprv rc=%d\n", CRYPT_ML_DSA_SetPrvKey(ctx, &prv));
    uint8_t back[5000]; uint32_t backLen = sizeof(back);
    CRYPT_MlDsaPrv got = { .data = back, .len = backLen };
    int rc = CRYPT_ML_DSA_GetPrvKey(ctx, &got);
    printf("getprv rc=%d len=%u\n", rc, got.len);
    if (rc==0 && got.len==skLen) {
        int same = memcmp(sk, got.data, skLen)==0;
        printf("sk roundtrip identical: %s\n", same?"YES":"NO");
        if(!same){ for(int i=0;i<skLen;i++) if(sk[i]!=got.data[i]){ printf("first diff at %d\n", i); break; } }
    }
    return 0;
}
