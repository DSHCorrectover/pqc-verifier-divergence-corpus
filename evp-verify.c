// EVP 层 ML-DSA 验证探针（剥 CLI 层噪音）—— gcc evp-verify.c -lcrypto
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdio.h>
int main(int argc, char** argv) {
    // argv: pub.pem sigfile msgfile
    FILE* f = fopen(argv[1], "r");
    EVP_PKEY* pk = PEM_read_PUBKEY(f, NULL, NULL, NULL); fclose(f);
    // read sig
    f = fopen(argv[2], "rb"); fseek(f,0,SEEK_END); long sl = ftell(f); fseek(f,0,SEEK_SET);
    unsigned char* sig = malloc(sl); fread(sig,1,sl,f); fclose(f);
    // read msg
    f = fopen(argv[3], "rb"); fseek(f,0,SEEK_END); long ml = ftell(f); fseek(f,0,SEEK_SET);
    unsigned char* msg = malloc(ml ? ml : 1); if (ml) fread(msg,1,ml,f); fclose(f);
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    int ok = EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pk);
    int rc = EVP_DigestVerify(ctx, sig, sl, msg, ml);
    printf("EVP_VERIFY=%s (siglen=%ld msglen=%ld)\n", rc==1?"accept":(rc==0?"reject":"error"), sl, ml);
    return rc==1 ? 0 : 1;
}
