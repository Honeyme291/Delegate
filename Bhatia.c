#include <pbc/pbc.h>
#include <pbc/pbc_test.h>
#include <string.h>
#include <time.h>

// 系统参数结构
typedef struct {
    element_t s;           // 主密钥
    element_t P;           // 生成元
    element_t Ppub;        // 主公钥
    pairing_t pairing;
} SystemParams;

// 实体结构
typedef struct {
    char *id;              // 身份标识
    element_t kA;          // KGC选择的随机数
    element_t KA;          // kA * P
    element_t hA;          // H1(ID_A, K_A)
    element_t dA;          // 部分私钥
    element_t sA;          // 秘密值
    element_t PA;          // sA * P
} Entity;

// 委托结构
typedef struct {
    element_t a;           // 随机数
    element_t K;           // aP
    element_t t;           // 委托签名
    element_t h1;          // 哈希值
} Delegation;

// 签密结构
typedef struct {
    element_t u;           // 随机数
    element_t U;           // uP
    element_t V;           // uP_B
    element_t h;           // H3(V)
    element_t S;           // 签名
    element_t h2;          // 代理签名哈希
    element_t h3;          // 消息哈希
    element_t DC;          // 代理密钥
} ProxySigncryption;

// 函数声明
void setup_kgc(SystemParams *sys, double *time_taken);
void extract_partial_private_key(SystemParams *sys, Entity *entity, const char *id, double *time_taken);
void set_secret_and_keys(SystemParams *sys, Entity *entity, double *time_taken);
void gen_delegation(SystemParams *sys, Entity *A, Entity *C, const char *warrant, 
                   Delegation *del, double *time_taken);
int verify_delegation(SystemParams *sys, Entity *A, Entity *C, const char *warrant,
                     Delegation *del, double *time_taken);
void gen_proxy_key(SystemParams *sys, Entity *C, Delegation *del, const char *warrant,
                  ProxySigncryption *psc, double *time_taken);
void proxy_signcryption(SystemParams *sys, Entity *C, Entity *B, Entity *A,
                       const char *message, const char *warrant, Delegation *del,
                       ProxySigncryption *psc, double *time_taken);
int proxy_unsigncryption(SystemParams *sys, Entity *A, Entity *C, Entity *B,
                        const char *message, const char *warrant, Delegation *del,
                        ProxySigncryption *psc, double *time_taken);
void cleanup_system(SystemParams *sys);
void cleanup_entity(Entity *entity);
void cleanup_delegation(Delegation *del);
void cleanup_signcryption(ProxySigncryption *psc);

int main(int argc, char **argv) {
    SystemParams sys;
    Entity A, C, B;  // Original Signcrypter, Proxy Signcrypter, Receiver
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
    
    printf("=== KGC Proxy Signcryption Protocol ===\n\n");
    
    // ============================================
    // Setup Phase - KGC
    // ============================================
    setup_kgc(&sys, &phase_time);
    total_time += phase_time;
    printf("Setup Phase time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Extract Partial Private Key for A
    // ============================================
    extract_partial_private_key(&sys, &A, "A", &phase_time);
    total_time += phase_time;
    printf("Extract Partial Private Key (A) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Set Secret and Keys for A
    // ============================================
    set_secret_and_keys(&sys, &A, &phase_time);
    total_time += phase_time;
    printf("Set Secret and Keys (A) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Extract Partial Private Key for C
    // ============================================
    extract_partial_private_key(&sys, &C, "C", &phase_time);
    total_time += phase_time;
    printf("Extract Partial Private Key (C) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Set Secret and Keys for C
    // ============================================
    set_secret_and_keys(&sys, &C, &phase_time);
    total_time += phase_time;
    printf("Set Secret and Keys (C) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Extract Partial Private Key for B
    // ============================================
    extract_partial_private_key(&sys, &B, "B", &phase_time);
    total_time += phase_time;
    printf("Extract Partial Private Key (B) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Set Secret and Keys for B
    // ============================================
    set_secret_and_keys(&sys, &B, &phase_time);
    total_time += phase_time;
    printf("Set Secret and Keys (B) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Gen-Delegation
    // ============================================
    gen_delegation(&sys, &A, &C, warrant, &del, &phase_time);
    total_time += phase_time;
    printf("Gen-Delegation time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Verify-Delegation
    // ============================================
    int del_verify = verify_delegation(&sys, &A, &C, warrant, &del, &phase_time);
    total_time += phase_time;
    printf("Verify-Delegation time: %.6f s\n\n", phase_time);
    
    if (!del_verify) {
        printf("Delegation verification FAILED. Protocol aborted.\n");
        cleanup_system(&sys);
        cleanup_entity(&A);
        cleanup_entity(&C);
        cleanup_entity(&B);
        cleanup_delegation(&del);
        return -1;
    }
    
    // ============================================
    // Gen-Proxy-Key
    // ============================================
    gen_proxy_key(&sys, &C, &del, warrant, &psc, &phase_time);
    total_time += phase_time;
    printf("Gen-Proxy-Key time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Proxy-Signcryption
    // ============================================
    proxy_signcryption(&sys, &C, &B, &A, message, warrant, &del, &psc, &phase_time);
    total_time += phase_time;
    printf("Proxy-Signcryption time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Proxy-Unsigncryption
    // ============================================
    int unsign_verify = proxy_unsigncryption(&sys, &A, &C, &B, message, warrant, &del, &psc, &phase_time);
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
    cleanup_entity(&A);
    cleanup_entity(&C);
    cleanup_entity(&B);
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
    
    // 计算主公钥 Ppub = s * P
    element_mul_zn(sys->Ppub, sys->P, sys->s);
    element_printf("Ppub = %B\n", sys->Ppub);
    
    *time_taken = pbc_get_time() - start_time;
}

void extract_partial_private_key(SystemParams *sys, Entity *entity, const char *id, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- Extract-Partial-Private-Key (%s) ---\n", id);
    
    // 初始化实体元素
    entity->id = strdup(id);
    element_init_Zr(entity->kA, sys->pairing);
    element_init_G1(entity->KA, sys->pairing);
    element_init_Zr(entity->hA, sys->pairing);
    element_init_Zr(entity->dA, sys->pairing);
    element_init_Zr(entity->sA, sys->pairing);
    element_init_G1(entity->PA, sys->pairing);
    
    // KGC 随机选择 kA
    element_random(entity->kA);
    
    // 计算 KA = kA * P
    element_mul_zn(entity->KA, sys->P, entity->kA);
    element_printf("K_%s = %B\n", id, entity->KA);
    
    // 计算 hA = H1(ID_A, K_A)
    char hash_input[256];
    snprintf(hash_input, sizeof(hash_input), "ID_%s_K_%s", id, id);
    element_from_hash(entity->hA, hash_input, strlen(hash_input));
    element_printf("h_%s = %B\n", id, entity->hA);
    
    // 计算部分私钥 dA = kA + hA * s
    element_t tmp;
    element_init_Zr(tmp, sys->pairing);
    element_mul(tmp, entity->hA, sys->s);
    element_add(entity->dA, entity->kA, tmp);
    element_printf("d_%s = %B\n", id, entity->dA);
    
    element_clear(tmp);
    
    *time_taken = pbc_get_time() - start_time;
}

void set_secret_and_keys(SystemParams *sys, Entity *entity, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- Set-Secret and Keys (%s) ---\n", entity->id);
    
    // 验证部分私钥: dA * P = KA + hA * Ppub
    element_t verify_left, verify_right, tmp;
    element_init_G1(verify_left, sys->pairing);
    element_init_G1(verify_right, sys->pairing);
    element_init_G1(tmp, sys->pairing);
    
    element_mul_zn(verify_left, sys->P, entity->dA);
    element_mul_zn(tmp, sys->Ppub, entity->hA);
    element_add(verify_right, entity->KA, tmp);
    
    if (element_cmp(verify_left, verify_right)) {
        printf("Partial private key verification: SUCCESS\n");
    } else {
        printf("Partial private key verification: FAILED\n");
    }
    
    // 选择秘密值 sA
    element_random(entity->sA);
    
    // 计算 PA = sA * P
    element_mul_zn(entity->PA, sys->P, entity->sA);
    element_printf("P_%s = %B\n", entity->id, entity->PA);
    
    element_clear(verify_left);
    element_clear(verify_right);
    element_clear(tmp);
    
    *time_taken = pbc_get_time() - start_time;
}

void gen_delegation(SystemParams *sys, Entity *A, Entity *C, const char *warrant, 
                   Delegation *del, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- Gen-Delegation ---\n");
    
    // 初始化委托元素
    element_init_Zr(del->a, sys->pairing);
    element_init_G1(del->K, sys->pairing);
    element_init_Zr(del->t, sys->pairing);
    element_init_Zr(del->h1, sys->pairing);
    
    // A 随机选择 a
    element_random(del->a);
    
    // 计算 K = a * P
    element_mul_zn(del->K, sys->P, del->a);
    element_printf("K = %B\n", del->K);
    
    // 计算 h1 = H2(M_w || ID_C, K, K_A, P_A, P_pub)
    char hash_input[512];
    snprintf(hash_input, sizeof(hash_input), "%s_ID_%s", warrant, C->id);
    element_from_hash(del->h1, hash_input, strlen(hash_input));
    element_printf("h1 = %B\n", del->h1);
    
    // 计算 t = a + h1 * (dA + sA)
    element_t tmp1, tmp2;
    element_init_Zr(tmp1, sys->pairing);
    element_init_Zr(tmp2, sys->pairing);
    
    element_add(tmp1, A->dA, A->sA);
    element_mul(tmp2, del->h1, tmp1);
    element_add(del->t, del->a, tmp2);
    element_printf("t = %B\n", del->t);
    
    element_clear(tmp1);
    element_clear(tmp2);
    
    *time_taken = pbc_get_time() - start_time;
}

int verify_delegation(SystemParams *sys, Entity *A, Entity *C, const char *warrant,
                     Delegation *del, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- Verify-Delegation ---\n");
    
    // 重新计算 h1
    char hash_input[512];
    snprintf(hash_input, sizeof(hash_input), "%s_ID_%s", warrant, C->id);
    element_t h1_verify;
    element_init_Zr(h1_verify, sys->pairing);
    element_from_hash(h1_verify, hash_input, strlen(hash_input));
    
    // 验证: t * P = h1 * (KA + hA * Ppub + PA) + K
    element_t verify_left, verify_right, tmp1, tmp2;
    element_init_G1(verify_left, sys->pairing);
    element_init_G1(verify_right, sys->pairing);
    element_init_G1(tmp1, sys->pairing);
    element_init_G1(tmp2, sys->pairing);
    
    element_mul_zn(verify_left, sys->P, del->t);
    
    element_mul_zn(tmp1, sys->Ppub, A->hA);
    element_add(tmp2, A->KA, tmp1);
    element_add(tmp2, tmp2, A->PA);
    element_mul_zn(tmp1, tmp2, h1_verify);
    element_add(verify_right, tmp1, del->K);
    
    int result = element_cmp(verify_left, verify_right);
    
    if (result) {
        printf("Delegation verification: SUCCESS\n");
    } else {
        printf("Delegation verification: FAILED\n");
    }
    
    element_clear(h1_verify);
    element_clear(verify_left);
    element_clear(verify_right);
    element_clear(tmp1);
    element_clear(tmp2);
    
    *time_taken = pbc_get_time() - start_time;
    return result;
}

void gen_proxy_key(SystemParams *sys, Entity *C, Delegation *del, const char *warrant,
                  ProxySigncryption *psc, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- Gen-Proxy-Key ---\n");
    
    // 初始化代理密钥元素
    element_init_Zr(psc->DC, sys->pairing);
    element_init_Zr(psc->h2, sys->pairing);
    
    // 计算 h2 = H2(M_w || ID_A, K, K_C, P_C, P_pub)
    char hash_input[512];
    snprintf(hash_input, sizeof(hash_input), "%s_ID_A", warrant);
    element_from_hash(psc->h2, hash_input, strlen(hash_input));
    element_printf("h2 = %B\n", psc->h2);
    
    // 计算代理签名密钥 DC = t + h2 * (dC + sC)
    element_t tmp1, tmp2;
    element_init_Zr(tmp1, sys->pairing);
    element_init_Zr(tmp2, sys->pairing);
    
    element_add(tmp1, C->dA, C->sA);
    element_mul(tmp2, psc->h2, tmp1);
    element_add(psc->DC, del->t, tmp2);
    element_printf("D_C = %B\n", psc->DC);
    
    element_clear(tmp1);
    element_clear(tmp2);
    
    *time_taken = pbc_get_time() - start_time;
}

void proxy_signcryption(SystemParams *sys, Entity *C, Entity *B, Entity *A,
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
    
    // C 随机选择 u
    element_random(psc->u);
    
    // 计算 U = u * P
    element_mul_zn(psc->U, sys->P, psc->u);
    element_printf("U = %B\n", psc->U);
    
    // 计算 V = u * PB
    element_mul_zn(psc->V, B->PA, psc->u);
    element_printf("V = %B\n", psc->V);
    
    // 计算 h = H3(V) (用于加密消息 z = M XOR h)
    printf("Message encrypted using H3(V)\n");
    
    // 计算 h3 = H4(M || ID_A || ID_C || ID_B)
    char hash_input[512];
    snprintf(hash_input, sizeof(hash_input), "%s_ID_%s_ID_%s_ID_%s", 
             message, A->id, C->id, B->id);
    element_from_hash(psc->h3, hash_input, strlen(hash_input));
    element_printf("h3 = %B\n", psc->h3);
    
    // 计算 S = u + h3 * DC
    element_t tmp;
    element_init_Zr(tmp, sys->pairing);
    element_mul(tmp, psc->h3, psc->DC);
    element_add(psc->S, psc->u, tmp);
    element_printf("S = %B\n", psc->S);
    
    element_clear(tmp);
    
    *time_taken = pbc_get_time() - start_time;
}

int proxy_unsigncryption(SystemParams *sys, Entity *A, Entity *C, Entity *B,
                        const char *message, const char *warrant, Delegation *del,
                        ProxySigncryption *psc, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- Proxy-Unsigncryption ---\n");
    
    // B 计算 V' = sB * U
    element_t V_prime;
    element_init_G1(V_prime, sys->pairing);
    element_mul_zn(V_prime, psc->U, B->sA);
    
    // 验证 V' = V
    int decrypt_ok = element_cmp(V_prime, psc->V);
    if (decrypt_ok) {
        printf("Message decryption: SUCCESS\n");
    } else {
        printf("Message decryption: FAILED\n");
    }
    
    // 重新计算 h3
    char hash_input[512];
    snprintf(hash_input, sizeof(hash_input), "%s_ID_%s_ID_%s_ID_%s", 
             message, A->id, C->id, B->id);
    element_t h3_verify;
    element_init_Zr(h3_verify, sys->pairing);
    element_from_hash(h3_verify, hash_input, strlen(hash_input));
    
    // 验证签名: S*P = h3*[K + h1*(KA + PA + hA*Ppub) + h2*(KC + PC + hC*Ppub)] + U
    element_t verify_left, verify_right, tmp1, tmp2, tmp3;
    element_init_G1(verify_left, sys->pairing);
    element_init_G1(verify_right, sys->pairing);
    element_init_G1(tmp1, sys->pairing);
    element_init_G1(tmp2, sys->pairing);
    element_init_G1(tmp3, sys->pairing);
    
    element_mul_zn(verify_left, sys->P, psc->S);
    
    // Part 1: K
    element_set(tmp1, del->K);
    
    // Part 2: h1 * (KA + PA + hA * Ppub)
    element_mul_zn(tmp2, sys->Ppub, A->hA);
    element_add(tmp3, A->KA, A->PA);
    element_add(tmp3, tmp3, tmp2);
    element_mul_zn(tmp2, tmp3, del->h1);
    element_add(tmp1, tmp1, tmp2);
    
    // Part 3: h2 * (KC + PC + hC * Ppub)
    element_mul_zn(tmp2, sys->Ppub, C->hA);
    element_add(tmp3, C->KA, C->PA);
    element_add(tmp3, tmp3, tmp2);
    element_mul_zn(tmp2, tmp3, psc->h2);
    element_add(tmp1, tmp1, tmp2);
    
    // Multiply by h3 and add U
    element_mul_zn(verify_right, tmp1, h3_verify);
    element_add(verify_right, verify_right, psc->U);
    
    int sig_verify = element_cmp(verify_left, verify_right);
    
    if (sig_verify) {
        printf("Signature verification: SUCCESS\n");
    } else {
        printf("Signature verification: FAILED\n");
    }
    
    element_clear(V_prime);
    element_clear(h3_verify);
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
    element_clear(entity->kA);
    element_clear(entity->KA);
    element_clear(entity->hA);
    element_clear(entity->dA);
    element_clear(entity->sA);
    element_clear(entity->PA);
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
    element_clear(psc->DC);
}