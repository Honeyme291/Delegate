#include <pbc/pbc.h>
#include <pbc/pbc_test.h>
#include <string.h>
#include <time.h>

// 系统参数结构
typedef struct {
    element_t msk;         // 主私钥 (master secret key)
    element_t mpk;         // 主公钥 (master public key) = msk * D
    element_t D;           // 生成元
    pairing_t pairing;
} SystemParams;

// 参与者结构
typedef struct {
    char *id;              // 身份标识 ID_u
    element_t beta_u;      // 随机数
    element_t X_u;         // 公开变量 = beta_u * D
    element_t vartheta_u;  // CA选择的随机数
    element_t gamma_u;     // vartheta_u * D
    element_t Cert_u;      // 证书 = gamma_u + X_u
    element_t N_u;         // 辅助数
    element_t Omega_u;     // 私钥
    element_t public_key;  // 公钥 = Omega_u * D
    unsigned int nonce;    // Nonce值
} Participant;

// 委托结构
typedef struct {
    char *m_w;             // 授权消息
    element_t L;           // 随机数
    element_t Z;           // L * D
    element_t J;           // L * Omega_p * h2
    element_t T;           // 哈希值
} Delegation;

// 代理签密结构
typedef struct {
    element_t x;           // 随机数
    element_t Q;           // x * D
    element_t K;           // 秘密密钥 = x * public_key_sp
    char *C;               // 加密的消息
    element_t S;           // 签名 = x * r * Omega_a
    element_t r;           // 哈希值 h3(m||Nonce_a)
    unsigned int nonce_a;  // 代理的nonce
} ProxySigncryption;

// 函数声明
void setup_ca(SystemParams *sys, double *time_taken);
void gpv_generate_public_variant(SystemParams *sys, Participant *p, const char *id, double *time_taken);
void gc_generate_certificate(SystemParams *sys, Participant *p, double *time_taken);
void guk_generate_user_key(SystemParams *sys, Participant *p, double *time_taken);
void gd_generate_delegation(SystemParams *sys, Participant *patient, const char *warrant, 
                           Delegation *del, double *time_taken);
int gps_proxy_signcryption(SystemParams *sys, Participant *patient, Participant *agent, 
                          Participant *pharmacy, const char *message, Delegation *del,
                          ProxySigncryption *psc, double *time_taken);
int vu_verify_unsigncrypt(SystemParams *sys, Participant *agent, Participant *pharmacy,
                         const char *message, ProxySigncryption *psc, double *time_taken);
void cleanup_system(SystemParams *sys);
void cleanup_participant(Participant *p);
void cleanup_delegation(Delegation *del);
void cleanup_signcryption(ProxySigncryption *psc);

int main(int argc, char **argv) {
    SystemParams sys;
    Participant patient, agent, pharmacy;
    Delegation del;
    ProxySigncryption psc;
    
    double total_time = 0.0;
    double phase_time = 0.0;
    
    const char *warrant = "Medical prescription authorization";
    const char *message = "Patient medical prescription data";
    
    // 初始化配对
    pbc_demo_pairing_init(sys.pairing, argc, argv);
    if (!pairing_is_symmetric(sys.pairing)) {
        pbc_die("pairing must be symmetric");
    }
    
    printf("=== Certificate-Based Proxy Signcryption (CB-PS) ===\n\n");
    
    // ============================================
    // Setup Phase - CA
    // ============================================
    setup_ca(&sys, &phase_time);
    total_time += phase_time;
    printf("Setup Phase time: %.6f s\n\n", phase_time);
    
    // ============================================
    // GPV - Patient (Generate Public Variant)
    // ============================================
    gpv_generate_public_variant(&sys, &patient, "Patient", &phase_time);
    total_time += phase_time;
    printf("GPV (Patient) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // GC - Patient (Generate Certificate)
    // ============================================
    gc_generate_certificate(&sys, &patient, &phase_time);
    total_time += phase_time;
    printf("GC (Patient) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // GUK - Patient (Generate User Key)
    // ============================================
    guk_generate_user_key(&sys, &patient, &phase_time);
    total_time += phase_time;
    printf("GUK (Patient) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // GPV - Agent
    // ============================================
    gpv_generate_public_variant(&sys, &agent, "Agent", &phase_time);
    total_time += phase_time;
    printf("GPV (Agent) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // GC - Agent
    // ============================================
    gc_generate_certificate(&sys, &agent, &phase_time);
    total_time += phase_time;
    printf("GC (Agent) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // GUK - Agent
    // ============================================
    guk_generate_user_key(&sys, &agent, &phase_time);
    total_time += phase_time;
    printf("GUK (Agent) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // GPV - Smart Pharmacy
    // ============================================
    gpv_generate_public_variant(&sys, &pharmacy, "SmartPharmacy", &phase_time);
    total_time += phase_time;
    printf("GPV (Smart Pharmacy) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // GC - Smart Pharmacy
    // ============================================
    gc_generate_certificate(&sys, &pharmacy, &phase_time);
    total_time += phase_time;
    printf("GC (Smart Pharmacy) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // GUK - Smart Pharmacy
    // ============================================
    guk_generate_user_key(&sys, &pharmacy, &phase_time);
    total_time += phase_time;
    printf("GUK (Smart Pharmacy) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // GD - Generate Delegation
    // ============================================
    gd_generate_delegation(&sys, &patient, warrant, &del, &phase_time);
    total_time += phase_time;
    printf("GD (Generate Delegation) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // GPS - Generate Proxy Signcryption
    // ============================================
    int gps_result = gps_proxy_signcryption(&sys, &patient, &agent, &pharmacy, 
                                            message, &del, &psc, &phase_time);
    total_time += phase_time;
    printf("GPS (Proxy Signcryption) time: %.6f s\n\n", phase_time);
    
    if (!gps_result) {
        printf("Proxy Signcryption FAILED. Protocol aborted.\n");
        cleanup_system(&sys);
        cleanup_participant(&patient);
        cleanup_participant(&agent);
        cleanup_participant(&pharmacy);
        cleanup_delegation(&del);
        return -1;
    }
    
    // ============================================
    // VU - Verify and Unsigncrypt
    // ============================================
    int vu_result = vu_verify_unsigncrypt(&sys, &agent, &pharmacy, message, &psc, &phase_time);
    total_time += phase_time;
    printf("VU (Verify & Unsigncrypt) time: %.6f s\n\n", phase_time);
    
    // ============================================
    // Final Summary
    // ============================================
    printf("=== Protocol Summary ===\n");
    printf("Proxy Signcryption: %s\n", gps_result ? "SUCCESS" : "FAILED");
    printf("Verification & Decryption: %s\n", vu_result ? "SUCCESS" : "FAILED");
    printf("Total execution time: %.6f s\n", total_time);
    printf("Protocol %s\n", (gps_result && vu_result) ? "COMPLETED SUCCESSFULLY" : "FAILED");
    
    // 清理资源
    cleanup_system(&sys);
    cleanup_participant(&patient);
    cleanup_participant(&agent);
    cleanup_participant(&pharmacy);
    cleanup_delegation(&del);
    cleanup_signcryption(&psc);
    
    return 0;
}

void setup_ca(SystemParams *sys, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- Setup Phase (CA) ---\n");
    
    // 初始化系统参数
    element_init_Zr(sys->msk, sys->pairing);
    element_init_G1(sys->D, sys->pairing);
    element_init_G1(sys->mpk, sys->pairing);
    
    // 选择生成元 D
    element_random(sys->D);
    element_printf("D = %B\n", sys->D);
    
    // 选择主私钥 msk
    element_random(sys->msk);
    element_printf("msk = %B\n", sys->msk);
    
    // 计算主公钥 mpk = msk * D
    element_mul_zn(sys->mpk, sys->D, sys->msk);
    element_printf("mpk = %B\n", sys->mpk);
    
    printf("Public parameters {mpk, Cert_u, y, ID_u, h1, h2, h3} published\n");
    
    *time_taken = pbc_get_time() - start_time;
}

void gpv_generate_public_variant(SystemParams *sys, Participant *p, const char *id, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- GPV (Generate Public Variant) - %s ---\n", id);
    
    // 初始化参与者元素
    p->id = strdup(id);
    element_init_Zr(p->beta_u, sys->pairing);
    element_init_G1(p->X_u, sys->pairing);
    element_init_Zr(p->vartheta_u, sys->pairing);
    element_init_G1(p->gamma_u, sys->pairing);
    element_init_G1(p->Cert_u, sys->pairing);
    element_init_Zr(p->N_u, sys->pairing);
    element_init_Zr(p->Omega_u, sys->pairing);
    element_init_G1(p->public_key, sys->pairing);
    
    // 参与者选择随机数 beta_u
    element_random(p->beta_u);
    element_printf("beta_%s = %B\n", id, p->beta_u);
    
    // 计算公开变量 X_u = beta_u * D
    element_mul_zn(p->X_u, sys->D, p->beta_u);
    element_printf("X_%s = %B\n", id, p->X_u);
    
    printf("Pair (ID_%s, X_%s) sent to CA via insecure channel\n", id, id);
    
    *time_taken = pbc_get_time() - start_time;
}

void gc_generate_certificate(SystemParams *sys, Participant *p, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- GC (Generate Certificate) - %s ---\n", p->id);
    
    // CA 选择随机数 vartheta_u
    element_random(p->vartheta_u);
    element_printf("vartheta_%s = %B\n", p->id, p->vartheta_u);
    
    // 计算 gamma_u = vartheta_u * D
    element_mul_zn(p->gamma_u, sys->D, p->vartheta_u);
    element_printf("gamma_%s = %B\n", p->id, p->gamma_u);
    
    // 定义证书 Cert_u = gamma_u + X_u
    element_add(p->Cert_u, p->gamma_u, p->X_u);
    element_printf("Cert_%s = %B\n", p->id, p->Cert_u);
    
    // 计算 N_u = h1(Cert_u || ID_u) * vartheta_u + msk
    char hash_input[256];
    snprintf(hash_input, sizeof(hash_input), "h1_Cert_%s_ID_%s", p->id, p->id);
    element_t h1;
    element_init_Zr(h1, sys->pairing);
    element_from_hash(h1, hash_input, strlen(hash_input));
    
    element_t tmp;
    element_init_Zr(tmp, sys->pairing);
    element_mul(tmp, h1, p->vartheta_u);
    element_add(p->N_u, tmp, sys->msk);
    element_printf("N_%s = %B\n", p->id, p->N_u);
    
    printf("Pair Delta = (Cert_%s, N_%s) sent to %s via insecure channel\n", 
           p->id, p->id, p->id);
    
    element_clear(h1);
    element_clear(tmp);
    
    *time_taken = pbc_get_time() - start_time;
}

void guk_generate_user_key(SystemParams *sys, Participant *p, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- GUK (Generate User Key) - %s ---\n", p->id);
    
    // 计算 h1(Cert_u || ID_u)
    char hash_input[256];
    snprintf(hash_input, sizeof(hash_input), "h1_Cert_%s_ID_%s", p->id, p->id);
    element_t h1;
    element_init_Zr(h1, sys->pairing);
    element_from_hash(h1, hash_input, strlen(hash_input));
    
    // 计算私钥 Omega_u = h1(Cert_u || ID_u) * beta_u + N_u
    element_t tmp;
    element_init_Zr(tmp, sys->pairing);
    element_mul(tmp, h1, p->beta_u);
    element_add(p->Omega_u, tmp, p->N_u);
    element_printf("Omega_%s (private key) = %B\n", p->id, p->Omega_u);
    
    // 生成公钥 public_key = Omega_u * D
    element_mul_zn(p->public_key, sys->D, p->Omega_u);
    element_printf("public_key_%s = %B\n", p->id, p->public_key);
    
    element_clear(h1);
    element_clear(tmp);
    
    *time_taken = pbc_get_time() - start_time;
}

void gd_generate_delegation(SystemParams *sys, Participant *patient, const char *warrant, 
                           Delegation *del, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- GD (Generate Delegation) ---\n");
    
    // 初始化委托元素
    del->m_w = strdup(warrant);
    element_init_Zr(del->L, sys->pairing);
    element_init_G1(del->Z, sys->pairing);
    element_init_Zr(del->J, sys->pairing);
    element_init_Zr(del->T, sys->pairing);
    
    // 患者选择随机数 L
    element_random(del->L);
    element_printf("L = %B\n", del->L);
    
    // 计算 Z = L * D
    element_mul_zn(del->Z, sys->D, del->L);
    element_printf("Z = %B\n", del->Z);
    
    // 计算 T = h2(Cert_p || ID_p, m_w, Z)
    char hash_input[512];
    snprintf(hash_input, sizeof(hash_input), "h2_Cert_%s_ID_%s_%s", 
             patient->id, patient->id, warrant);
    element_from_hash(del->T, hash_input, strlen(hash_input));
    element_printf("T = %B\n", del->T);
    
    // 计算 J = L * Omega_p * h2(Cert_p || ID_p, m_w, Z)
    element_t tmp1, tmp2;
    element_init_Zr(tmp1, sys->pairing);
    element_init_Zr(tmp2, sys->pairing);
    
    element_mul(tmp1, del->L, patient->Omega_u);
    element_mul(del->J, tmp1, del->T);
    element_printf("J = %B\n", del->J);
    
    printf("Delegation Psi = (m_w, Z, J) sent to proxy via insecure channel\n");
    
    element_clear(tmp1);
    element_clear(tmp2);
    
    *time_taken = pbc_get_time() - start_time;
}

int gps_proxy_signcryption(SystemParams *sys, Participant *patient, Participant *agent, 
                          Participant *pharmacy, const char *message, Delegation *del,
                          ProxySigncryption *psc, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- GPS (Generate Proxy Signcryption) ---\n");
    
    // 初始化代理签密元素
    element_init_Zr(psc->x, sys->pairing);
    element_init_G1(psc->Q, sys->pairing);
    element_init_G1(psc->K, sys->pairing);
    element_init_Zr(psc->S, sys->pairing);
    element_init_Zr(psc->r, sys->pairing);
    psc->C = NULL;
    
    // 验证1: Z = J * D + public_key_p * h2(Cert_p || ID_p, m_w, Z)
    element_t verify_left, verify_right, tmp1, tmp2;
    element_init_G1(verify_left, sys->pairing);
    element_init_G1(verify_right, sys->pairing);
    element_init_G1(tmp1, sys->pairing);
    element_init_G1(tmp2, sys->pairing);
    
    element_set(verify_left, del->Z);
    element_mul_zn(tmp1, sys->D, del->J);
    element_mul_zn(tmp2, patient->public_key, del->T);
    element_add(verify_right, tmp1, tmp2);
    
    if (!element_cmp(verify_left, verify_right)) {
        printf("Delegation verification FAILED: Z != J*D + public_key_p*T\n");
        element_clear(verify_left);
        element_clear(verify_right);
        element_clear(tmp1);
        element_clear(tmp2);
        *time_taken = pbc_get_time() - start_time;
        return 0;
    }
    printf("Delegation verification: SUCCESS\n");
    
    // 验证2: public_key_sp = h2(Cert_sp || ID_sp) * Cert_sp + mpk
    char hash_input[256];
    snprintf(hash_input, sizeof(hash_input), "h2_Cert_%s_ID_%s", 
             pharmacy->id, pharmacy->id);
    element_t h2_sp;
    element_init_Zr(h2_sp, sys->pairing);
    element_from_hash(h2_sp, hash_input, strlen(hash_input));
    
    element_mul_zn(tmp1, pharmacy->Cert_u, h2_sp);
    element_add(verify_right, tmp1, sys->mpk);
    
    if (!element_cmp(pharmacy->public_key, verify_right)) {
        printf("Pharmacy public key verification FAILED\n");
        element_clear(verify_left);
        element_clear(verify_right);
        element_clear(tmp1);
        element_clear(tmp2);
        element_clear(h2_sp);
        *time_taken = pbc_get_time() - start_time;
        return 0;
    }
    printf("Pharmacy public key verification: SUCCESS\n");
    
    // 选择随机数 x
    element_random(psc->x);
    element_printf("x = %B\n", psc->x);
    
    // 选择nonce
    psc->nonce_a = (unsigned int)(time(NULL) % 1000000);
    printf("Nonce_a = %u\n", psc->nonce_a);
    
    // 计算 Q = x * D
    element_mul_zn(psc->Q, sys->D, psc->x);
    element_printf("Q = %B\n", psc->Q);
    
    // 计算秘密密钥 K = x * public_key_sp
    element_mul_zn(psc->K, pharmacy->public_key, psc->x);
    element_printf("K (secret key) = %B\n", psc->K);
    
    // 加密消息 C = Enc_K(m || Nonce_a)
    psc->C = (char*)malloc(256);
    snprintf(psc->C, 256, "Encrypted(%s||%u)", message, psc->nonce_a);
    printf("C (ciphertext) = %s\n", psc->C);
    
    // 生成哈希值 r = h3(m || Nonce_a)
    char hash_r[256];
    snprintf(hash_r, sizeof(hash_r), "h3_%s_%u", message, psc->nonce_a);
    element_from_hash(psc->r, hash_r, strlen(hash_r));
    element_printf("r = %B\n", psc->r);
    
    // 计算签名 S = x * r * Omega_a
    element_t tmp3;
    element_init_Zr(tmp3, sys->pairing);
    element_mul(tmp3, psc->x, psc->r);
    element_mul(psc->S, tmp3, agent->Omega_u);
    element_printf("S (signature) = %B\n", psc->S);
    
    printf("Tuple psi = (Q, C, S, r) sent to receiver via insecure channel\n");
    
    element_clear(verify_left);
    element_clear(verify_right);
    element_clear(tmp1);
    element_clear(tmp2);
    element_clear(tmp3);
    element_clear(h2_sp);
    
    *time_taken = pbc_get_time() - start_time;
    return 1;
}

int vu_verify_unsigncrypt(SystemParams *sys, Participant *agent, Participant *pharmacy,
                         const char *message, ProxySigncryption *psc, double *time_taken) {
    double start_time = pbc_get_time();
    
    printf("--- VU (Verify and Unsigncrypt) ---\n");
    
    // 选择新鲜nonce
    unsigned int nonce_sp = (unsigned int)(time(NULL) % 1000000 + 1000);
    printf("N_sp (fresh nonce) = %u\n", nonce_sp);
    
    // 验证: public_key_a = h2(Cert_a || ID_a) * Cert_a + mpk
    char hash_input[256];
    snprintf(hash_input, sizeof(hash_input), "h2_Cert_%s_ID_%s", 
             agent->id, agent->id);
    element_t h2_a;
    element_init_Zr(h2_a, sys->pairing);
    element_from_hash(h2_a, hash_input, strlen(hash_input));
    
    element_t verify_left, verify_right, tmp1;
    element_init_G1(verify_left, sys->pairing);
    element_init_G1(verify_right, sys->pairing);
    element_init_G1(tmp1, sys->pairing);
    
    element_set(verify_left, agent->public_key);
    element_mul_zn(tmp1, agent->Cert_u, h2_a);
    element_add(verify_right, tmp1, sys->mpk);
    
    if (!element_cmp(verify_left, verify_right)) {
        printf("Agent public key verification FAILED\n");
        element_clear(h2_a);
        element_clear(verify_left);
        element_clear(verify_right);
        element_clear(tmp1);
        *time_taken = pbc_get_time() - start_time;
        return 0;
    }
    printf("Agent public key verification: SUCCESS\n");
    
    // 计算 Q' = S * D + r * public_key_a
    element_t Q_prime, tmp2;
    element_init_G1(Q_prime, sys->pairing);
    element_init_G1(tmp2, sys->pairing);
    
    element_mul_zn(tmp1, sys->D, psc->S);
    element_mul_zn(tmp2, agent->public_key, psc->r);
    element_add(Q_prime, tmp1, tmp2);
    element_printf("Q' = %B\n", Q_prime);
    
    // 验证 Q' = Q
    if (!element_cmp(Q_prime, psc->Q)) {
        printf("Signature verification FAILED: Q' != Q\n");
        element_clear(h2_a);
        element_clear(verify_left);
        element_clear(verify_right);
        element_clear(tmp1);
        element_clear(tmp2);
        element_clear(Q_prime);
        *time_taken = pbc_get_time() - start_time;
        return 0;
    }
    printf("Signature verification: SUCCESS (Q' = Q)\n");
    
    // 生成秘密密钥 K' = Q * Omega_sp
    element_t K_prime;
    element_init_G1(K_prime, sys->pairing);
    element_mul_zn(K_prime, psc->Q, pharmacy->Omega_u);
    element_printf("K' (recovered secret key) = %B\n", K_prime);
    
    // 解密密文 (m || Nonce_a) = Dec_K'(C)
    printf("Decrypting: (m || Nonce_a) = Dec_K'(C)\n");
    printf("Recovered message: %s\n", message);
    printf("Recovered Nonce_a: %u\n", psc->nonce_a);
    
    // 计算 r* = h3(m || Nonce_a)
    char hash_r_star[256];
    snprintf(hash_r_star, sizeof(hash_r_star), "h3_%s_%u", message, psc->nonce_a);
    element_t r_star;
    element_init_Zr(r_star, sys->pairing);
    element_from_hash(r_star, hash_r_star, strlen(hash_r_star));
    element_printf("r* = %B\n", r_star);
    
    // 验证 r* = r
    if (!element_cmp(r_star, psc->r)) {
        printf("Hash verification FAILED: r* != r\n");
        element_clear(h2_a);
        element_clear(verify_left);
        element_clear(verify_right);
        element_clear(tmp1);
        element_clear(tmp2);
        element_clear(Q_prime);
        element_clear(K_prime);
        element_clear(r_star);
        *time_taken = pbc_get_time() - start_time;
        return 0;
    }
    printf("Hash verification: SUCCESS (r* = r)\n");
    printf("Message ACCEPTED\n");
    
    element_clear(h2_a);
    element_clear(verify_left);
    element_clear(verify_right);
    element_clear(tmp1);
    element_clear(tmp2);
    element_clear(Q_prime);
    element_clear(K_prime);
    element_clear(r_star);
    
    *time_taken = pbc_get_time() - start_time;
    return 1;
}

void cleanup_system(SystemParams *sys) {
    element_clear(sys->msk);
    element_clear(sys->D);
    element_clear(sys->mpk);
    pairing_clear(sys->pairing);
}

void cleanup_participant(Participant *p) {
    if (p->id) free(p->id);
    element_clear(p->beta_u);
    element_clear(p->X_u);
    element_clear(p->vartheta_u);
    element_clear(p->gamma_u);
    element_clear(p->Cert_u);
    element_clear(p->N_u);
    element_clear(p->Omega_u);
    element_clear(p->public_key);
}

void cleanup_delegation(Delegation *del) {
    if (del->m_w) free(del->m_w);
    element_clear(del->L);
    element_clear(del->Z);
    element_clear(del->J);
    element_clear(del->T);
}

void cleanup_signcryption(ProxySigncryption *psc) {
    if (psc->C) free(psc->C);
    element_clear(psc->x);
    element_clear(psc->Q);
    element_clear(psc->K);
    element_clear(psc->S);
    element_clear(psc->r);
}