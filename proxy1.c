#include <pbc/pbc.h>
#include <pbc/pbc_test.h>

int main(int argc, char **argv) {
  pairing_t pairing;
  double t0, t1;
  
  // 基础参数
  element_t s, P, Ppub;
  
  // Original Signer (O)
  element_t xO, yO, uO, XO, YO, h0O;
  
  // Proxy Signcrypter (P)
  element_t xP, yP, uP, XP, YP, h0P;
  
  // Receiver (R)
  element_t xR, yR, uR, XR, YR, h0R;
  
  // Delegation
  element_t v, V, sigma, h1, h2, h3;
  
  // Signcryption
  element_t t, T, k, eta, h4, h5, h6;
  
  // 临时变量
  element_t tmp1, tmp2, tmp3, tmp4, tmp5;
  element_t verify_left, verify_right;
  
  pbc_demo_pairing_init(pairing, argc, argv);
  if (!pairing_is_symmetric(pairing)) pbc_die("pairing must be symmetric");
  
  // ============ 初始化所有元素 ============
  element_init_Zr(s, pairing);
  element_init_Zr(xO, pairing);
  element_init_Zr(yO, pairing);
  element_init_Zr(uO, pairing);
  element_init_Zr(h0O, pairing);
  element_init_Zr(xP, pairing);
  element_init_Zr(yP, pairing);
  element_init_Zr(uP, pairing);
  element_init_Zr(h0P, pairing);
  element_init_Zr(xR, pairing);
  element_init_Zr(yR, pairing);
  element_init_Zr(uR, pairing);
  element_init_Zr(h0R, pairing);
  element_init_Zr(v, pairing);
  element_init_Zr(sigma, pairing);
  element_init_Zr(h1, pairing);
  element_init_Zr(h2, pairing);
  element_init_Zr(h3, pairing);
  element_init_Zr(t, pairing);
  element_init_Zr(eta, pairing);
  element_init_Zr(h4, pairing);
  element_init_Zr(h5, pairing);
  element_init_Zr(h6, pairing);
  element_init_Zr(tmp1, pairing);
  element_init_Zr(tmp2, pairing);
  element_init_Zr(tmp3, pairing);
  
  element_init_G1(P, pairing);
  element_init_G1(Ppub, pairing);
  element_init_G1(XO, pairing);
  element_init_G1(YO, pairing);
  element_init_G1(XP, pairing);
  element_init_G1(YP, pairing);
  element_init_G1(XR, pairing);
  element_init_G1(YR, pairing);
  element_init_G1(V, pairing);
  element_init_G1(T, pairing);
  element_init_G1(k, pairing);
  element_init_G1(tmp4, pairing);
  element_init_G1(tmp5, pairing);
  element_init_G1(verify_left, pairing);
  element_init_G1(verify_right, pairing);
  
  t0 = pbc_get_time();
  
  // ============================================
  // Setup Phase
  // ============================================
  printf("Setup Phase-----\n");
  
  element_random(P);
  element_printf("P = %B\n", P);
  
  element_random(s);
  element_mul_zn(Ppub, P, s);
  element_printf("Ppub = %B\n", Ppub);
  
  // ============================================
  // Original Signer Registration
  // ============================================
  printf("Original Signer Register-----\n");
  
  element_random(xO);
  element_mul_zn(XO, P, xO);
  element_printf("XO = %B\n", XO);
  
  element_random(uO);
  element_mul_zn(YO, P, uO);
  element_printf("YO = %B\n", YO);
  
  element_from_hash(h0O, "ID_O_XO_YO_Ppub", 15);
  element_mul(tmp1, s, h0O);
  element_add(yO, uO, tmp1);
  element_printf("yO = %B\n", yO);
  
  // Verify yO*P = YO + h0O*Ppub
  element_mul_zn(verify_left, P, yO);
  element_mul_zn(tmp4, Ppub, h0O);
  element_add(verify_right, YO, tmp4);
  
  if (!element_cmp(verify_left, verify_right)) {
    printf("Original Signer key verification: SUCCESS\n");
  } else {
    printf("Original Signer key verification: FAILED\n");
  }
  
  // ============================================
  // Proxy Signcrypter Registration
  // ============================================
  printf("Proxy Signcrypter Register-----\n");
  
  element_random(xP);
  element_mul_zn(XP, P, xP);
  element_printf("XP = %B\n", XP);
  
  element_random(uP);
  element_mul_zn(YP, P, uP);
  element_printf("YP = %B\n", YP);
  
  element_from_hash(h0P, "ID_P_XP_YP_Ppub", 15);
  element_mul(tmp1, s, h0P);
  element_add(yP, uP, tmp1);
  element_printf("yP = %B\n", yP);
  
  element_mul_zn(verify_left, P, yP);
  element_mul_zn(tmp4, Ppub, h0P);
  element_add(verify_right, YP, tmp4);
  
  if (!element_cmp(verify_left, verify_right)) {
    printf("Proxy Signcrypter key verification: SUCCESS\n");
  } else {
    printf("Proxy Signcrypter key verification: FAILED\n");
  }
  
  // ============================================
  // Receiver Registration
  // ============================================
  printf("Receiver Register-----\n");
  
  element_random(xR);
  element_mul_zn(XR, P, xR);
  element_printf("XR = %B\n", XR);
  
  element_random(uR);
  element_mul_zn(YR, P, uR);
  element_printf("YR = %B\n", YR);
  
  element_from_hash(h0R, "ID_R_XR_YR_Ppub", 15);
  element_mul(tmp1, s, h0R);
  element_add(yR, uR, tmp1);
  element_printf("yR = %B\n", yR);
  
  element_mul_zn(verify_left, P, yR);
  element_mul_zn(tmp4, Ppub, h0R);
  element_add(verify_right, YR, tmp4);
  
  if (!element_cmp(verify_left, verify_right)) {
    printf("Receiver key verification: SUCCESS\n");
  } else {
    printf("Receiver key verification: FAILED\n");
  }
  
  // ============================================
  // Delegation Generation
  // ============================================
  printf("Delegation Generation-----\n");
  
  element_random(v);
  element_mul_zn(V, P, v);
  element_printf("V = %B\n", V);
  
  element_from_hash(h1, "H1_warrant_PKO_PKP_V", 20);
  element_from_hash(h2, "H2_warrant_PKO_PKP_V", 20);
  element_from_hash(h3, "H3_warrant_PKO_PKP_V", 20);
  
  // sigma = h1*yO + h2*xO + h3*v
  element_mul(tmp1, h1, yO);
  element_mul(tmp2, h2, xO);
  element_mul(tmp3, h3, v);
  element_add(sigma, tmp1, tmp2);
  element_add(sigma, sigma, tmp3);
  element_printf("sigma = %B\n", sigma);
  
  // ============================================
  // Delegation Verification
  // ============================================
  printf("Delegation Verification Phase-----\n");
  
  // Verify: σ*P = h1*(YO + h0O*Ppub) + h2*XO + h3*V
  element_mul_zn(verify_left, P, sigma);
  
  element_mul_zn(tmp4, Ppub, h0O);
  element_add(tmp4, YO, tmp4);
  element_mul_zn(tmp4, tmp4, h1);
  
  element_mul_zn(tmp5, XO, h2);
  element_add(verify_right, tmp4, tmp5);
  
  element_mul_zn(tmp4, V, h3);
  element_add(verify_right, verify_right, tmp4);
  
  if (!element_cmp(verify_left, verify_right)) {
    printf("Delegation verification: SUCCESS. Delegation is VALID.\n");
  } else {
    printf("Delegation verification: FAILED. Try again, please.\n");
  }
  
  // ============================================
  // Proxy Signcryption
  // ============================================
  printf("Proxy Signcryption Phase-----\n");
  
  element_random(t);
  element_mul_zn(T, P, t);
  element_printf("T = %B\n", T);
  
  // k = t*(XR + YR + h0R*Ppub)
  element_mul_zn(tmp4, Ppub, h0R);
  element_add(tmp4, XR, tmp4);
  element_add(tmp4, tmp4, YR);
  element_mul_zn(k, tmp4, t);
  element_printf("k = %B\n", k);
  
  element_from_hash(h4, "H4_C_omega_PKs_T_V", 20);
  element_from_hash(h5, "H5_C_omega_PKs_T_V", 20);
  element_from_hash(h6, "H6_C_omega_PKs_T_V", 20);
  
  // η = σ + h4*yP + h5*xP + h6*t
  element_mul(tmp1, h4, yP);
  element_mul(tmp2, h5, xP);
  element_mul(tmp3, h6, t);
  element_add(eta, sigma, tmp1);
  element_add(eta, eta, tmp2);
  element_add(eta, eta, tmp3);
  element_printf("eta = %B\n", eta);
  
  // ============================================
  // Proxy Unsigncryption
  // ============================================
  printf("Proxy Unsigncryption Phase-----\n");
  
  // Verify: η*P = h1*(YO+h0O*Ppub) + h2*XO + h3*V + h4*(YP+h0P*Ppub) + h5*XP + h6*T
  element_mul_zn(verify_left, P, eta);
  
  // Part 1: from delegation
  element_mul_zn(tmp4, Ppub, h0O);
  element_add(tmp4, YO, tmp4);
  element_mul_zn(tmp4, tmp4, h1);
  
  element_mul_zn(tmp5, XO, h2);
  element_add(verify_right, tmp4, tmp5);
  
  element_mul_zn(tmp4, V, h3);
  element_add(verify_right, verify_right, tmp4);
  
  // Part 2: from proxy signcryption
  element_mul_zn(tmp4, Ppub, h0P);
  element_add(tmp4, YP, tmp4);
  element_mul_zn(tmp4, tmp4, h4);
  element_add(verify_right, verify_right, tmp4);
  
  element_mul_zn(tmp4, XP, h5);
  element_add(verify_right, verify_right, tmp4);
  
  element_mul_zn(tmp4, T, h6);
  element_add(verify_right, verify_right, tmp4);
  
  if (!element_cmp(verify_left, verify_right)) {
    printf("Signature verification: SUCCESS\n");
    
    // Decrypt: k' = T*(xR + yR)
    element_add(tmp1, xR, yR);
    element_mul_zn(tmp4, T, tmp1);
    
    if (!element_cmp(tmp4, k)) {
      printf("Key recovery: SUCCESS. Message decryption: SUCCESS.\n");
    } else {
      printf("Key recovery: FAILED. Try again, please.\n");
    }
  } else {
    printf("Signature verification: FAILED. Ciphertext is INVALID.\n");
  }
  
  // ============================================
  // Cleanup
  // ============================================
  element_clear(s);
  element_clear(P);
  element_clear(Ppub);
  element_clear(xO);
  element_clear(yO);
  element_clear(uO);
  element_clear(XO);
  element_clear(YO);
  element_clear(h0O);
  element_clear(xP);
  element_clear(yP);
  element_clear(uP);
  element_clear(XP);
  element_clear(YP);
  element_clear(h0P);
  element_clear(xR);
  element_clear(yR);
  element_clear(uR);
  element_clear(XR);
  element_clear(YR);
  element_clear(h0R);
  element_clear(v);
  element_clear(V);
  element_clear(sigma);
  element_clear(h1);
  element_clear(h2);
  element_clear(h3);
  element_clear(t);
  element_clear(T);
  element_clear(k);
  element_clear(eta);
  element_clear(h4);
  element_clear(h5);
  element_clear(h6);
  element_clear(tmp1);
  element_clear(tmp2);
  element_clear(tmp3);
  element_clear(tmp4);
  element_clear(tmp5);
  element_clear(verify_left);
  element_clear(verify_right);
  
  pairing_clear(pairing);
  
  t1 = pbc_get_time();
  printf("All time = %fs\n", t1 - t0);
  printf("Have Good day.\n");
  
  return 0;
}