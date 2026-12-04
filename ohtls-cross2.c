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
    if (CRYPT_ML_DSA_Ctrl(ctx, CRYPT_CTRL_SET_PARA_BY_ID, &id, sizeof(id)) != 0){ printf("ctrl fail\n"); return 2; }
    uint32_t skLen, msgLen, pkLen, sigLen;
    uint8_t *sk = readfile("/tmp/n65-sk.bin", &skLen);
    uint8_t *pk = readfile("/tmp/n65-pk.bin", &pkLen);
    uint8_t *msg = readfile("/tmp/pqccorpus/t-msg.bin", &msgLen);
    int flag = 1;
    if (CRYPT_ML_DSA_Ctrl(ctx, CRYPT_CTRL_SET_DETERMINISTIC_FLAG, &flag, sizeof(flag)) != 0){ printf("det flag fail\n"); }
    CRYPT_MlDsaPrv prv = { .data = sk, .len = skLen };
    printf("setprv rc=%d\n", CRYPT_ML_DSA_SetPrvKey(ctx, &prv));
    CRYPT_MlDsaPub pub = { .data = pk, .len = pkLen };
    printf("setpub rc=%d\n", CRYPT_ML_DSA_SetPubKey(ctx, &pub));
    uint8_t sig[5000]; sigLen = sizeof(sig);
    int rc = CRYPT_ML_DSA_Sign(ctx, 0, msg, msgLen, sig, &sigLen);
    printf("det-sign rc=%d sigLen=%u\n", rc, sigLen);
    if (rc == 0) { int32_t src = CRYPT_ML_DSA_Verify(ctx, 0, msg, msgLen, sig, sigLen); printf("self-verify own det-sig: rc=%d %s\n", src, src==0?"ACCEPT":"REJECT"); }
    if (rc == 0) { FILE *f=fopen("/tmp/ohtls-sig.bin","wb"); fwrite(sig,1,sigLen,f); fclose(f); }
    uint8_t *nsig = readfile("/tmp/n65-sig.bin", &sigLen);
    rc = CRYPT_ML_DSA_Verify(ctx, 0, msg, msgLen, nsig, sigLen);
    printf("verify noble sig: rc=%d %s\n", rc, rc==0?"ACCEPT":"REJECT");
    return 0;
}
