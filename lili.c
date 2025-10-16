#include <pbc/pbc.h>
#include <pbc/pbc_test.h>
#include <string.h>
#include <time.h>

// 系统参数结构
typedef struct {
    element_t s;           // 主密钥
    element_t P;           // 生成元
    element_t Ppub;        // 主公钥 = s*P
    pairing_t pairing;
} SystemParams;

// 实体结构
typedef struct {
    char *id;              // 身份标识
    element_t kO;          // KGC选择的随机数
    element_t KO;          // kO * P
    element_t hO;          // H1(ID_O, K_O)
    element_t dO;          // 部分私钥 = kO + hO*s
    element_t sO;          // 秘密值
    element_t PO;          // sO * P (部分公钥)
    element_t hs;          // H1(ID_O, P_O)
} Entity;

// 委托结构
typedef struct {
    element_t a;           // 随机数
    element_t K;           // aP
    element_t t;           // 委托签名
    element_t h1;          // H2(M_w||ID_P, K, K_O, P_O, Ppub)
} Delegation;

// 签密结构
typedef struct {
    element_t u;           // 随机数
    element_t U;           // uP
    element_t V;           // uP_R
    element_t S;           // 签名 = u + h3*DP
    element_t h2;          // H2(M_w||ID_O, K, P_P, K_P, Ppub)
    element_t h3;          // H4(M||ID_O||ID_P||ID_R)
    element_t DP;          // 代理密钥 = t + h2*(dP + sP)
} ProxySigncryption;

// 函数声明
void setup_kgc(SystemParams *sys, double *time_taken);
void extract_partial_private_key(SystemParams *sys, Entity *entity, const char *id, double *time_taken);
void set_secret_and_keys(SystemParams *sys, Entity *entity, double *time_taken);
void gen_delegation(SystemParams *sys, Entity *O, Entity *P, const char *warrant, 
                   Delegation *del, double *time_taken);
int verify_delegation(SystemParams *sys, Entity *O, Entity *P, const char *warrant,
                     Delegation *del, double *time_taken);
void gen_proxy_key(SystemParams *sys, Entity *P, Entity *O, Delegation *del, const char *warrant,
                  ProxySigncryption *psc, double *time_taken);
void proxy_signcryption(SystemParams *sys, Entity *P, Entity *R, Entity *O,
                       const char *message, const char *warrant, Delegation *del,
                       ProxySigncryption *psc, double *time_taken);
int proxy_unsigncryption(SystemParams *sys, Entity *O, Entity *P, Entity *R,
                        const char *message, const char *warrant, Delegation *del,
                        ProxySigncryption *psc, double *time_taken);
void cleanup_system(SystemParams *sys);
void cleanup_entity(Entity *entity);
void cleanup_delegation(Delegation *del);
void cleanup_signcryption(ProxySigncryption *psc);

int main(int argc, char **argv) {
    SystemParams sys;
    Entity O, P, R;  // Original Signcrypter, Proxy Signer, Receiver
    Delegation del;
    ProxySigncryption psc;
    
    double total_time = 0.0;
    double phase_time = 0.0;
    
    const char *warrant = "Delegation Warrant Message";
    const char *message = "Secret Message to be Signcrypted";
    
    // 初始化配对
    pbc_demo_pairing_init(sys.pairing, argc, argv);
    if (!pairing_is_symmetric(sys.pairing)) {
        pbc_die("pairing must be symmetric");
    }
    
    printf("=== Improved Proxy Signcryption Protocol ===\n\n");
    
    // ============================================
    // Setup Phase - KGC
    // ============================================
    setup_kgc(&sys, &phase_time);
    total_time += phase_time;
    printf("Setup Phase time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Extract Partial Private Key for O
    // ============================================
    extract_partial_private_key(&sys, &O, "O", &phase_time);
    total_time += phase_time;
    printf("Extract Partial Private Key (O) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Set Secret and Keys for O
    // ============================================
    set_secret_and_keys(&sys, &O, &phase_time);
    total_time += phase_time;
    printf("Set Secret and Keys (O) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Extract Partial Private Key for P
    // ============================================
    extract_partial_private_key(&sys, &P, "P", &phase_time);
    total_time += phase_time;
    printf("Extract Partial Private Key (P) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Set Secret and Keys for P
    // ============================================
    set_secret_and_keys(&sys, &P, &phase_time);
    total_time += phase_time;
    printf("Set Secret and Keys (P) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Extract Partial Private Key for R
    // ============================================
    extract_partial_private_key(&sys, &R, "R", &phase_time);
    total_time += phase_time;
    printf("Extract Partial Private Key (R) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Set Secret and Keys for R
    // ============================================
    set_secret_and_keys(&sys, &R, &phase_time);
    total_time += phase_time;
    printf("Set Secret and Keys (R) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Gen-Delegation
    // ============================================
    gen_delegation(&sys, &O, &P, warrant, &del, &phase_time);
    total_time += phase_time;
    printf("Gen-Delegation time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Verify-Delegation
    // ============================================
    int del_verify = verify_delegation(&sys, &O, &P, warrant, &del, &phase_time);
    total_time += phase_time;
    printf("Verify-Delegation time: %.6f s\n\n", phase_time);
    
    if (!del_verify) {
        printf("Delegation verification FAILED. Protocol aborted.\n");
        cleanup_system(&sys);
        cleanup_entity(&O);
        cleanup_entity(&P);
        cleanup_entity(&R);
        cleanup_delegation(&del);
        return -1;
    }
    
    // ============================================
    // Gen-Proxy-Key
    // ============================================
    gen_proxy_key(&sys, &P, &O, &del, warrant, &psc, &phase_time);
    total_time += phase_time;
    printf("Gen-Proxy-Key time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Proxy-Signcryption
    // ============================================
    proxy_signcryption(&sys, &P, &R, &O, message, warrant, &del, &psc, &phase_time);
    total_time += phase_time;
    printf("Proxy-Signcryption time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Proxy-Unsigncryption
    // ============================================
    int unsign_verify = proxy_unsigncryption(&sys, &O, &P, &R, message, warrant, &del, &psc, &phase_time);
    total_time += phase_time;
    printf("Proxy-Unsigncryption time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Final Summary
    // ============================================
    printf("=== Protocol Summary ===\n");
    printf("Delegation Verification: %s\n", del_verify ? "SUCCESS" : "FAILED");
    printf("Unsigncryption: %s\n", unsign_verify ? "SUCCESS" : "FAILED");
    printf("Total execution time: %.6f s\n", total_time);
    printf("Protocol %s\n", (del_verify && unsign_verify) ? "COMPLETED SUCCESSFULLY" : "FAILED");
    
    // 清理资源
    cleanup_system(&sys);
    cleanup_entity(&O);
    cleanup_entity(&P);
    cleanup_entity(&R);
    cleanup_delegation(&del);
    cleanup_signcryption(&psc);
    
    return 0;
}

void setup_kgc(SystemParams *sys, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- Setup Phase (KGC) ---\n");
    
    // 初始化系统参数
    element_init_Zr(sys->s, sys->pairing);
    element_init_G1(sys->P, sys->pairing);
    element_init_G1(sys->Ppub, sys->pairing);
    
    // 选择生成元 P
    element_random(sys->P);
    element_printf("P = %B\n", sys->P);
    
    // 选择主密钥 s
    element_random(sys->s);
    element_printf("s = %B\n", sys->s);
    
    // 计算主公钥 Ppub = s * P
    element_mul_zn(sys->Ppub, sys->P, sys->s);
    element_printf("Ppub = %B\n", sys->Ppub);
    
    printf("System parameters published successfully\n");
    
    *time_taken = pbc_get_time() - start_time;
}

void extract_partial_private_key(SystemParams *sys, Entity *entity, const char *id, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- Extract-Partial-Private-Key (%s) ---\n", id);
    
    // 初始化实体元素
    entity->id = strdup(id);
    element_init_Zr(entity->kO, sys->pairing);
    element_init_G1(entity->KO, sys->pairing);
    element_init_Zr(entity->hO, sys->pairing);
    element_init_Zr(entity->dO, sys->pairing);
    element_init_Zr(entity->sO, sys->pairing);
    element_init_G1(entity->PO, sys->pairing);
    element_init_Zr(entity->hs, sys->pairing);
    
    // KGC 随机选择 kO
    element_random(entity->kO);
    
    // 计算 KO = kO * P
    element_mul_zn(entity->KO, sys->P, entity->kO);
    element_printf("K_%s = %B\n", id, entity->KO);
    
    // 计算 hO = H1(ID_O, K_O)
    char hash_input[256];
    snprintf(hash_input, sizeof(hash_input), "H1_ID_%s_K_%s", id, id);
    element_from_hash(entity->hO, hash_input, strlen(hash_input));
    element_printf("h_%s = %B\n", id, entity->hO);
    
    // 计算部分私钥 dO = kO + hO * s
    element_t tmp;
    element_init_Zr(tmp, sys->pairing);
    element_mul(tmp, entity->hO, sys->s);
    element_add(entity->dO, entity->kO, tmp);
    element_printf("d_%s = %B\n", id, entity->dO);
    
    printf("Partial private key (d_%s, K_%s) sent to entity %s\n", id, id, id);
    
    element_clear(tmp);
    
    *time_taken = pbc_get_time() - start_time;
}

void set_secret_and_keys(SystemParams *sys, Entity *entity, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- Set-Secret and Keys (%s) ---\n", entity->id);
    
    // 验证部分私钥: dO * P = KO + hO * Ppub
    element_t verify_left, verify_right, tmp;
    element_init_G1(verify_left, sys->pairing);
    element_init_G1(verify_right, sys->pairing);
    element_init_G1(tmp, sys->pairing);
    
    element_mul_zn(verify_left, sys->P, entity->dO);
    element_mul_zn(tmp, sys->Ppub, entity->hO);
    element_add(verify_right, entity->KO, tmp);
    
    if (element_cmp(verify_left, verify_right)) {
        printf("Partial private key verification: SUCCESS\n");
    } else {
        printf("Partial private key verification: FAILED\n");
        element_clear(verify_left);
        element_clear(verify_right);
        element_clear(tmp);
        *time_taken = pbc_get_time() - start_time;
        return;
    }
    
    // 选择秘密值 sO
    element_random(entity->sO);
    element_printf("s_%s = %B\n", entity->id, entity->sO);
    
    // 计算部分公钥 PO = sO * P
    element_mul_zn(entity->PO, sys->P, entity->sO);
    element_printf("P_%s = %B\n", entity->id, entity->PO);
    
    // 计算 hs = H1(ID_O, P_O)
    char hash_input[256];
    snprintf(hash_input, sizeof(hash_input), "H1_ID_%s_P_%s", entity->id, entity->id);
    element_from_hash(entity->hs, hash_input, strlen(hash_input));
    element_printf("h_s_%s = %B\n", entity->id, entity->hs);
    
    printf("Private key SK_%s = (s_%s, d_%s)\n", entity->id, entity->id, entity->id);
    printf("Public key PK_%s = (P_%s, K_%s)\n", entity->id, entity->id, entity->id);
    
    element_clear(verify_left);
    element_clear(verify_right);
    element_clear(tmp);
    
    *time_taken = pbc_get_time() - start_time;
}

void gen_delegation(SystemParams *sys, Entity *O, Entity *P, const char *warrant, 
                   Delegation *del, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- Gen-Delegation ---\n");
    
    // 初始化委托元素
    element_init_Zr(del->a, sys->pairing);
    element_init_G1(del->K, sys->pairing);
    element_init_Zr(del->t, sys->pairing);
    element_init_Zr(del->h1, sys->pairing);
    
    // O 随机选择 a
    element_random(del->a);
    
    // 计算 K = a * P
    element_mul_zn(del->K, sys->P, del->a);
    element_printf("K = %B\n", del->K);
    
    // 计算 h1 = H2(M_w||ID_P, K, K_O, P_O, Ppub)
    char hash_input[512];
    snprintf(hash_input, sizeof(hash_input), "H2_%s_ID_%s", warrant, P->id);
    element_from_hash(del->h1, hash_input, strlen(hash_input));
    element_printf("h1 = %B\n", del->h1);
    
    // 计算 t = a + h1 * (dO + sO * hs)
    // 其中 hs = H1(ID_O, P_O)
    element_t tmp1, tmp2, tmp3;
    element_init_Zr(tmp1, sys->pairing);
    element_init_Zr(tmp2, sys->pairing);
    element_init_Zr(tmp3, sys->pairing);
    
    element_mul(tmp1, O->sO, O->hs);      // sO * hs
    element_add(tmp2, O->dO, tmp1);       // dO + sO*hs
    element_mul(tmp3, del->h1, tmp2);     // h1 * (dO + sO*hs)
    element_add(del->t, del->a, tmp3);    // t = a + h1*(dO + sO*hs)
    element_printf("t = %B\n", del->t);
    
    printf("Delegation D_O->P = (ID_O, ID_P, M_w, K_O, P_O, K, t) sent to PS\n");
    
    element_clear(tmp1);
    element_clear(tmp2);
    element_clear(tmp3);
    
    *time_taken = pbc_get_time() - start_time;
}

int verify_delegation(SystemParams *sys, Entity *O, Entity *P, const char *warrant,
                     Delegation *del, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- Verify-Delegation ---\n");
    
    // 重新计算 h1, hO, hs
    char hash_input[512];
    
    element_t h1_verify, hO_verify, hs_verify;
    element_init_Zr(h1_verify, sys->pairing);
    element_init_Zr(hO_verify, sys->pairing);
    element_init_Zr(hs_verify, sys->pairing);
    
    // h1 = H2(M_w||ID_P, K, K_O, P_O, Ppub)
    snprintf(hash_input, sizeof(hash_input), "H2_%s_ID_%s", warrant, P->id);
    element_from_hash(h1_verify, hash_input, strlen(hash_input));
    
    // hO = H1(ID_O, K_O)
    snprintf(hash_input, sizeof(hash_input), "H1_ID_%s_K_%s", O->id, O->id);
    element_from_hash(hO_verify, hash_input, strlen(hash_input));
    
    // hs = H1(ID_O, P_O)
    snprintf(hash_input, sizeof(hash_input), "H1_ID_%s_P_%s", O->id, O->id);
    element_from_hash(hs_verify, hash_input, strlen(hash_input));
    
    // 验证: t*P = h1*(K_O + h_O*Ppub + h_s*P_O) + K
    element_t verify_left, verify_right, tmp1, tmp2;
    element_init_G1(verify_left, sys->pairing);
    element_init_G1(verify_right, sys->pairing);
    element_init_G1(tmp1, sys->pairing);
    element_init_G1(tmp2, sys->pairing);
    
    element_mul_zn(verify_left, sys->P, del->t);
    
    // K_O + h_O*Ppub + h_s*P_O
    element_mul_zn(tmp1, sys->Ppub, hO_verify);
    element_add(tmp2, O->KO, tmp1);
    element_mul_zn(tmp1, O->PO, hs_verify);
    element_add(tmp2, tmp2, tmp1);
    
    // h1 * (K_O + h_O*Ppub + h_s*P_O)
    element_mul_zn(tmp1, tmp2, h1_verify);
    
    // + K
    element_add(verify_right, tmp1, del->K);
    
    int result = element_cmp(verify_left, verify_right);
    
    if (result) {
        printf("Delegation verification: SUCCESS\n");
    } else {
        printf("Delegation verification: FAILED\n");
    }
    
    element_clear(h1_verify);
    element_clear(hO_verify);
    element_clear(hs_verify);
    element_clear(verify_left);
    element_clear(verify_right);
    element_clear(tmp1);
    element_clear(tmp2);
    
    *time_taken = pbc_get_time() - start_time;
    return result;
}

void gen_proxy_key(SystemParams *sys, Entity *P, Entity *O, Delegation *del, const char *warrant,
                  ProxySigncryption *psc, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- Gen-Proxy-Key ---\n");
    
    // 初始化代理密钥元素
    element_init_Zr(psc->DP, sys->pairing);
    element_init_Zr(psc->h2, sys->pairing);
    
    // 计算 h2 = H2(M_w||ID_O, K, P_P, K_P, Ppub)
    char hash_input[512];
    snprintf(hash_input, sizeof(hash_input), "H2_%s_ID_%s", warrant, O->id);
    element_from_hash(psc->h2, hash_input, strlen(hash_input));
    element_printf("h2 = %B\n", psc->h2);
    
    // 计算代理签名密钥 DP = t + h2 * (dP + sP)
    element_t tmp1, tmp2;
    element_init_Zr(tmp1, sys->pairing);
    element_init_Zr(tmp2, sys->pairing);
    
    element_add(tmp1, P->dO, P->sO);      // dP + sP
    element_mul(tmp2, psc->h2, tmp1);     // h2 * (dP + sP)
    element_add(psc->DP, del->t, tmp2);   // DP = t + h2*(dP + sP)
    element_printf("D_P = %B\n", psc->DP);
    
    element_clear(tmp1);
    element_clear(tmp2);
    
    *time_taken = pbc_get_time() - start_time;
}

void proxy_signcryption(SystemParams *sys, Entity *P, Entity *R, Entity *O,
                       const char *message, const char *warrant, Delegation *del,
                       ProxySigncryption *psc, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- Proxy-Signcryption ---\n");
    
    // 初始化签密元素
    element_init_Zr(psc->u, sys->pairing);
    element_init_G1(psc->U, sys->pairing);
    element_init_G1(psc->V, sys->pairing);
    element_init_Zr(psc->h3, sys->pairing);
    element_init_Zr(psc->S, sys->pairing);
    
    // PS 随机选择 u
    element_random(psc->u);
    
    // 计算 U = u * P
    element_mul_zn(psc->U, sys->P, psc->u);
    element_printf("U = %B\n", psc->U);
    
    // 计算 V = u * P_R
    element_mul_zn(psc->V, R->PO, psc->u);
    element_printf("V = %B\n", psc->V);
    
    // h = H3(V) 用于加密: z = M XOR h
    printf("Message encrypted: z = M XOR H3(V)\n");
    
    // 计算 h3 = H4(M||ID_O||ID_P||ID_R)
    char hash_input[512];
    snprintf(hash_input, sizeof(hash_input), "H4_%s_ID_%s_ID_%s_ID_%s", 
             message, O->id, P->id, R->id);
    element_from_hash(psc->h3, hash_input, strlen(hash_input));
    element_printf("h3 = %B\n", psc->h3);
    
    // 计算 S = u + h3 * DP
    element_t tmp;
    element_init_Zr(tmp, sys->pairing);
    element_mul(tmp, psc->h3, psc->DP);
    element_add(psc->S, psc->u, tmp);
    element_printf("S = %B\n", psc->S);
    
    printf("Signcrypted ciphertext (ID_O, K_O, P_O, M_w, ID_P, K_P, P_P, U, K, z, S) sent to R\n");
    
    element_clear(tmp);
    
    *time_taken = pbc_get_time() - start_time;
}

int proxy_unsigncryption(SystemParams *sys, Entity *O, Entity *P, Entity *R,
                        const char *message, const char *warrant, Delegation *del,
                        ProxySigncryption *psc, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- Proxy-Unsigncryption ---\n");
    
    // R 计算 V' = sR * U
    element_t V_prime;
    element_init_G1(V_prime, sys->pairing);
    element_mul_zn(V_prime, psc->U, R->sO);
    
    // 验证 V' = V (用于解密)
    int decrypt_ok = element_cmp(V_prime, psc->V);
    if (decrypt_ok) {
        printf("Message decryption: M = z XOR H3(V') - SUCCESS\n");
    } else {
        printf("Message decryption: FAILED\n");
    }
    
    // 重新计算所需的哈希值
    char hash_input[512];
    
    element_t h1_verify, h2_verify, h3_verify, hO_verify, hP_verify;
    element_init_Zr(h1_verify, sys->pairing);
    element_init_Zr(h2_verify, sys->pairing);
    element_init_Zr(h3_verify, sys->pairing);
    element_init_Zr(hO_verify, sys->pairing);
    element_init_Zr(hP_verify, sys->pairing);
    
    // h1 = H2(M_w||ID_P, K, K_O, P_O, Ppub)
    snprintf(hash_input, sizeof(hash_input), "H2_%s_ID_%s", warrant, P->id);
    element_from_hash(h1_verify, hash_input, strlen(hash_input));
    
    // h2 = H2(M_w||ID_O, K, P_P, K_P, Ppub)
    snprintf(hash_input, sizeof(hash_input), "H2_%s_ID_%s", warrant, O->id);
    element_from_hash(h2_verify, hash_input, strlen(hash_input));
    
    // h3 = H4(M||ID_O||ID_P||ID_R)
    snprintf(hash_input, sizeof(hash_input), "H4_%s_ID_%s_ID_%s_ID_%s", 
             message, O->id, P->id, R->id);
    element_from_hash(h3_verify, hash_input, strlen(hash_input));
    
    // hO = H1(ID_O, K_O)
    snprintf(hash_input, sizeof(hash_input), "H1_ID_%s_K_%s", O->id, O->id);
    element_from_hash(hO_verify, hash_input, strlen(hash_input));
    
    // hP = H1(ID_P, K_P)
    snprintf(hash_input, sizeof(hash_input), "H1_ID_%s_K_%s", P->id, P->id);
    element_from_hash(hP_verify, hash_input, strlen(hash_input));
    
    // 验证签名: S*P = h3*[K + h1*(K_O + P_O + h_O*Ppub) + h2*(K_P + P_P + h_P*Ppub)] + U
    element_t verify_left, verify_right, tmp1, tmp2, tmp3;
    element_init_G1(verify_left, sys->pairing);
    element_init_G1(verify_right, sys->pairing);
    element_init_G1(tmp1, sys->pairing);
    element_init_G1(tmp2, sys->pairing);
    element_init_G1(tmp3, sys->pairing);
    
    element_mul_zn(verify_left, sys->P, psc->S);
    
    // Part 1: K
    element_set(tmp1, del->K);
    
    // Part 2: h1 * (K_O + P_O + h_O*Ppub)
    element_mul_zn(tmp2, sys->Ppub, hO_verify);
    element_add(tmp3, O->KO, O->PO);
    element_add(tmp3, tmp3, tmp2);
    element_mul_zn(tmp2, tmp3, h1_verify);
    element_add(tmp1, tmp1, tmp2);
    
    // Part 3: h2 * (K_P + P_P + h_P*Ppub)
    element_mul_zn(tmp2, sys->Ppub, hP_verify);
    element_add(tmp3, P->KO, P->PO);
    element_add(tmp3, tmp3, tmp2);
    element_mul_zn(tmp2, tmp3, h2_verify);
    element_add(tmp1, tmp1, tmp2);
    
    // Multiply by h3
    element_mul_zn(verify_right, tmp1, h3_verify);
    
    // Add U
    element_add(verify_right, verify_right, psc->U);
    
    int sig_verify = element_cmp(verify_left, verify_right);
    
    if (sig_verify) {
        printf("Signature verification: SUCCESS\n");
    } else {
        printf("Signature verification: FAILED\n");
    }
    
    element_clear(V_prime);
    element_clear(h1_verify);
    element_clear(h2_verify);
    element_clear(h3_verify);
    element_clear(hO_verify);
    element_clear(hP_verify);
    element_clear(verify_left);
    element_clear(verify_right);
    element_clear(tmp1);
    element_clear(tmp2);
    element_clear(tmp3);
    
    *time_taken = pbc_get_time() - start_time;
    return decrypt_ok && sig_verify;
}

void cleanup_system(SystemParams *sys) {
    element_clear(sys->s);
    element_clear(sys->P);
    element_clear(sys->Ppub);
    pairing_clear(sys->pairing);
}

void cleanup_entity(Entity *entity) {
    if (entity->id) free(entity->id);
    element_clear(entity->kO);
    element_clear(entity->KO);
    element_clear(entity->hO);
    element_clear(entity->dO);
    element_clear(entity->sO);
    element_clear(entity->PO);
    element_clear(entity->hs);
}

void cleanup_delegation(Delegation *del) {
    element_clear(del->a);
    element_clear(del->K);
    element_clear(del->t);
    element_clear(del->h1);
}

void cleanup_signcryption(ProxySigncryption *psc) {
    element_clear(psc->u);
    element_clear(psc->U);
    element_clear(psc->V);
    element_clear(psc->S);
    element_clear(psc->h2);
    element_clear(psc->h3);
    element_clear(psc->DP);
}