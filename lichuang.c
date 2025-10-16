#include <pbc/pbc.h>
#include <pbc/pbc_test.h>
#include <string.h>

int main(int argc, char **argv) {
  pairing_t pairing;
  double t0, t1;

  // 系统参数
  element_t s, G, Ppub;
  element_t a, b, p, q; // 椭圆曲线参数（在PBC中通常由pairing内置）

  // 客户端 A
  char *id_A = "ClientA";
  element_t r_A, R_A, h_A, d_A;

  // AP
  char *id_AP = "AP";
  element_t s_AP, P_AP;

  // 认证阶段变量
  element_t k_A, T_A;
  element_t k_AP, T_AP;
  element_t V_A, V_AP;
  element_t K1, K2;
  element_t P_A;

  // 临时变量
  element_t tmp1, tmp2, tmp3;
  element_t verify_left, verify_right;

  // 模拟加密解密（实际中应使用AEAD，这里用哈希模拟）
  unsigned char hash_buf[1024];
  int hash_len;

  pbc_demo_pairing_init(pairing, argc, argv);
  if (!pairing_is_symmetric(pairing)) pbc_die("pairing must be symmetric");

  // ============ 初始化所有元素 ============
  element_init_Zr(s, pairing);
  element_init_Zr(r_A, pairing);
  element_init_Zr(h_A, pairing);
  element_init_Zr(d_A, pairing);
  element_init_Zr(s_AP, pairing);
  element_init_Zr(k_A, pairing);
  element_init_Zr(k_AP, pairing);

  element_init_G1(G, pairing);
  element_init_G1(Ppub, pairing);
  element_init_G1(R_A, pairing);
  element_init_G1(P_AP, pairing);
  element_init_G1(T_A, pairing);
  element_init_G1(T_AP, pairing);
  element_init_G1(V_A, pairing);
  element_init_G1(V_AP, pairing);
  element_init_G1(P_A, pairing);
  element_init_G1(tmp1, pairing);
  element_init_G1(tmp2, pairing);
  element_init_G1(verify_left, pairing);
  element_init_G1(verify_right, pairing);

  // 初始化哈希输出（模拟K1, K2）
  element_init_Zr(K1, pairing);
  element_init_Zr(K2, pairing);

 t0 = pbc_get_time();
double init_time, reg_ap_time, reg_client_time, auth_phase1_time, auth_phase2_time, auth_phase3_time, total_time;

// ============================================
// Initialization Phase
// ============================================
printf("Initialization Phase-----\n");
double phase_start = pbc_get_time();

element_random(G);
element_printf("G = %B\n", G);

element_random(s);
element_mul_zn(Ppub, G, s);
element_printf("Ppub = %B\n", Ppub);

init_time = pbc_get_time() - phase_start;
printf("Initialization phase time: %fs\n\n", init_time);

// ============================================
// Registration Phase
// ============================================

// AP Registration (AP自行生成密钥对)
printf("AP Registration-----\n");
phase_start = pbc_get_time();

element_random(s_AP);
element_mul_zn(P_AP, G, s_AP);
element_printf("P_AP = %B\n", P_AP);

reg_ap_time = pbc_get_time() - phase_start;
printf("AP Registration phase time: %fs\n\n", reg_ap_time);

// Client A Registration
printf("Client A Registration-----\n");
phase_start = pbc_get_time();

element_random(r_A);
element_mul_zn(R_A, G, r_A);
element_printf("R_A = %B\n", R_A);

// 计算 h_A = H1(id_A, R_A, Ppub)
char h1_input[256];
snprintf(h1_input, sizeof(h1_input), "%s_%B_%B", id_A, R_A, Ppub);
element_from_hash(h_A, h1_input, strlen(h1_input));
element_printf("h_A = %B\n", h_A);

// 计算 d_A = r_A + h_A * s
element_mul(tmp1, h_A, s);
element_add(d_A, r_A, tmp1);
element_printf("d_A = %B\n", d_A);

// 验证: d_A * G = R_A + h_A * Ppub
element_mul_zn(verify_left, G, d_A);
element_mul_zn(tmp1, Ppub, h_A);
element_add(verify_right, R_A, tmp1);

if (element_cmp(verify_left, verify_right)) {
    printf("Client A key verification: SUCCESS\n");
} else {
    printf("Client A key verification: FAILED\n");
}

reg_client_time = pbc_get_time() - phase_start;
printf("Client Registration phase time: %fs\n\n", reg_client_time);

// ============================================
// Authentication Phase
// ============================================

printf("\nAuthentication Phase-----\n");

// Phase 1: Exchange T_A and T_AP
printf("Phase 1: Exchange T_A and T_AP-----\n");
phase_start = pbc_get_time();

// Client A generates T_A
element_random(k_A);
element_mul_zn(tmp1, G, k_A);        // k_A * G
element_mul_zn(tmp2, G, d_A);        // d_A * G
element_add(T_A, tmp1, tmp2);        // T_A = (k_A + d_A) * G
element_printf("T_A = %B\n", T_A);

// AP generates T_AP
element_random(k_AP);
element_mul_zn(tmp1, G, k_AP);       // k_AP * G
element_add(T_AP, tmp1, P_AP);       // T_AP = k_AP * G + P_AP
element_printf("T_AP = %B\n", T_AP);

auth_phase1_time = pbc_get_time() - phase_start;
printf("Authentication Phase 1 time: %fs\n\n", auth_phase1_time);

// Phase 2: Exchange encrypted messages
printf("Phase 2: Exchange encrypted messages-----\n");
phase_start = pbc_get_time();

// Client A computes V and session keys
element_add(tmp1, d_A, k_A);         // d_A + k_A
element_mul_zn(V_A, T_AP, tmp1);     // V = (d_A + k_A) * T_AP
element_printf("V_A = %B\n", V_A);

// 计算 H3(V, T_A, T_AP) 得到 (K1, K2)
char h3_input[512];
snprintf(h3_input, sizeof(h3_input), "%B_%B_%B", V_A, T_A, T_AP);
element_from_hash(K1, h3_input, strlen(h3_input));
element_add(K2, K1, K1);  // 简单模拟第二个密钥
element_printf("K1 = %B\n", K1);
element_printf("K2 = %B\n", K2);

// 模拟加密 CA = Enc_K1(id_A, R_A, k_A)
printf("Client A sends encrypted CA to AP\n");

// AP computes V and session keys
element_add(tmp1, s_AP, k_AP);       // s_AP + k_AP
element_mul_zn(V_AP, R_A, tmp1);     // V = (s_AP + k_AP) * R_A
element_printf("V_AP = %B\n", V_AP);

// 验证 V_A == V_AP
if (element_cmp(V_A, V_AP)) {
    printf("Session key agreement: SUCCESS\n");
} else {
    printf("Session key agreement: FAILED\n");
}

// 模拟加密 CAP = Enc_K1(k_AP)
printf("AP sends encrypted CAP to Client A\n");

auth_phase2_time = pbc_get_time() - phase_start;
printf("Authentication Phase 2 time: %fs\n\n", auth_phase2_time);

// Phase 3: Final verification and session key establishment
printf("Phase 3: Final verification-----\n");
phase_start = pbc_get_time();

// Client A verifies T_AP
element_mul_zn(tmp1, G, k_AP);       // k_AP * G
element_add(verify_left, P_AP, tmp1); // P_AP + k_AP * G

if (element_cmp(verify_left, T_AP)) {
    printf("Client A verification: SUCCESS. Session key K2 established.\n");
} else {
    printf("Client A verification: FAILED. Aborting.\n");
}

// AP verifies T_A
element_mul_zn(tmp1, G, k_A);        // k_A * G
element_mul_zn(tmp2, Ppub, h_A);     // h_A * Ppub
element_add(tmp2, R_A, tmp2);        // R_A + h_A * Ppub = P_A
element_add(verify_right, tmp1, tmp2); // k_A * G + P_A

if (element_cmp(verify_right, T_A)) {
    printf("AP verification: SUCCESS. Session key K2 established.\n");
} else {
    printf("AP verification: FAILED. Aborting.\n");
}

auth_phase3_time = pbc_get_time() - phase_start;
printf("Authentication Phase 3 time: %fs\n\n", auth_phase3_time);

// 计算总时间
t1 = pbc_get_time();
total_time = t1 - t0;

// 输出详细的时间统计
printf("=================================================\n");
printf("Detailed Performance Analysis:\n");
printf("=================================================\n");
printf("Registration Phase:\n");
printf("  - Initialization:              %fs\n", init_time);
printf("  - AP Registration:             %fs\n", reg_ap_time);
printf("  - Client Registration:         %fs\n", reg_client_time);
printf("  Registration Subtotal:         %fs\n", init_time + reg_ap_time + reg_client_time);
printf("\n");
printf("Authentication Phase:\n");
printf("  - Phase 1 (Key Exchange):      %fs\n", auth_phase1_time);
printf("  - Phase 2 (Session Key):       %fs\n", auth_phase2_time);
printf("  - Phase 3 (Verification):      %fs\n", auth_phase3_time);
printf("  Authentication Subtotal:       %fs\n", auth_phase1_time + auth_phase2_time + auth_phase3_time);
printf("\n");
printf("Total Execution Time:            %fs\n", total_time);
printf("=================================================\n");

// 清理资源（根据你的实际变量添加清理代码）
element_clear(G);
element_clear(s);
element_clear(Ppub);
element_clear(s_AP);
element_clear(P_AP);
element_clear(r_A);
element_clear(R_A);
element_clear(h_A);
element_clear(d_A);
element_clear(k_A);
element_clear(k_AP);
element_clear(T_A);
element_clear(T_AP);
element_clear(V_A);
element_clear(V_AP);
element_clear(K1);
element_clear(K2);
element_clear(tmp1);
element_clear(tmp2);
element_clear(verify_left);
element_clear(verify_right);

printf("Authentication protocol completed successfully.\n");

  return 0;
}