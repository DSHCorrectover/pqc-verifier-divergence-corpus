#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <oqs/oqs.h>
int main(void) {
    if (!OQS_SIG_alg_is_enabled(OQS_SIG_alg_ml_dsa_44)) { printf("ML-DSA-44 not enabled\n"); return 1; }
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_44);
    uint8_t *sk = malloc(sig->length_secret_key);
    uint8_t *pk = malloc(sig->length_public_key);
    const char *msg = "correctover pqc baseline";
    size_t mlen = strlen(msg);
    if (OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS) { printf("keygen fail\n"); return 1; }
    printf("sk=%zu pk=%zu sig=%zu\n", sig->length_secret_key, sig->length_public_key, sig->length_signature);
    uint8_t *sg = malloc(sig->length_signature);
    size_t sglen = sig->length_signature;
    OQS_STATUS rc = OQS_SIG_sign(sig, sg, &sglen, (const uint8_t *)msg, mlen, sk);
    int vok = 0;
    { OQS_STATUS vv = OQS_SIG_verify(sig, (const uint8_t *)msg, mlen, sg, sglen, pk); vok = (vv == OQS_SUCCESS); }
    printf("pristine: sign=%s verify=%d\n", rc==OQS_SUCCESS?"OK":"FAIL", vok);
    const size_t probes[2] = {300, 1500};
    const char *names[2] = {"s1@300", "t0@1500"};
    for (int i = 0; i < 2; i++) {
        uint8_t *sk2 = malloc(sig->length_secret_key);
        memcpy(sk2, sk, sig->length_secret_key);
        sk2[probes[i]] = 0xFF;
        size_t l2 = sig->length_signature;
        OQS_STATUS r2 = OQS_SIG_sign(sig, sg, &l2, (const uint8_t *)msg, mlen, sk2);
        int v2 = 0;
        if (r2 == OQS_SUCCESS) { OQS_STATUS vv2 = OQS_SIG_verify(sig, (const uint8_t *)msg, mlen, sg, l2, pk); v2 = (vv2 == OQS_SUCCESS); }
        printf("%s: %s (verify vs original pk=%d)\n", names[i], r2==OQS_SUCCESS?"ACCEPT(malformed signed)":"REJECT", v2);
        free(sk2);
    }
    free(sk); free(pk); free(sg); OQS_SIG_free(sig);
    return 0;
}
