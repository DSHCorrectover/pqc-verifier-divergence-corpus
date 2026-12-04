#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypt_mldsa.h"
#include "crypt_algid.h"
static uint8_t *readfile(const char *p, uint32_t *len){
    FILE *f = fopen(p, "rb"); if(!f) return NULL;
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc(n); fread(buf, 1, n, f); fclose(f); *len = n; return buf;
}
int main(int argc, char **argv){
    if (argc < 5) { fprintf(stderr, "usage: %s <44|65|87> pkfile(spki or raw) msgfile sigfile\n", argv[0]); return 2; }
    int32_t algid = strcmp(argv[1],"44")==0 ? CRYPT_MLDSA_TYPE_MLDSA_44 :
                    strcmp(argv[1],"65")==0 ? CRYPT_MLDSA_TYPE_MLDSA_65 :
                    CRYPT_MLDSA_TYPE_MLDSA_87;
    uint32_t rawLen = strcmp(argv[1],"44")==0 ? 1312 : strcmp(argv[1],"65")==0 ? 1952 : 2592;
    uint32_t pkLen, msgLen, sigLen;
    uint8_t *pkBuf = readfile(argv[2], &pkLen);
    uint8_t *msg = readfile(argv[3], &msgLen);
    uint8_t *sig = readfile(argv[4], &sigLen);
    if(!pkBuf||!msg||!sig){ fprintf(stderr,"read fail\n"); return 2; }
    uint8_t *pk = pkBuf;                      // SPKI(22B prefix) + raw
    if (pkLen > rawLen) { pk = pkBuf + (pkLen - rawLen); pkLen = rawLen; }
    CRYPT_ML_DSA_Ctx *ctx = CRYPT_ML_DSA_NewCtx();
    int32_t id = algid;
    if (CRYPT_ML_DSA_Ctrl(ctx, CRYPT_CTRL_SET_PARA_BY_ID, &id, sizeof(id)) != 0){ printf("ctrl-fail\n"); return 3; }
    CRYPT_MlDsaPub pub = { .data = pk, .len = pkLen };
    if (CRYPT_ML_DSA_SetPubKey(ctx, &pub) != 0){ printf("setkey-fail\n"); return 3; }
    int32_t rc = CRYPT_ML_DSA_Verify(ctx, 0, msg, msgLen, sig, sigLen);
    printf("rc=%d %s\n", rc, rc==0 ? "accept" : "reject");
    return rc==0 ? 0 : 1;
}
