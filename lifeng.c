#include <pbc/pbc.h>
#include <pbc/pbc_test.h>
#include <string.h>

// 模拟哈希函数
void hash_to_zr(element_t result, const char* data, pairing_t pairing) {
    unsigned char hash_result[20];
    element_from_hash(result, (void*)data, strlen(data));
}

void hash_g1_to_zr(element_t result, element_t g1_elem, pairing_t pairing) {
    int len = element_length_in_bytes(g1_elem);
    unsigned char* buf = (unsigned char*)malloc(len);
    element_to_bytes(buf, g1_elem);
    element_from_hash(result, buf, len);
    free(buf);
}

void hash_gt_to_message(unsigned char* result, element_t gt_elem, int n) {
    int len = element_length_in_bytes(gt_elem);
    unsigned char* buf = (unsigned char*)malloc(len);
    element_to_bytes(buf, gt_elem);
    for(int i = 0; i < n; i++) {
        result[i] = buf[i % len];
    }
    free(buf);
}

void hash_h4(element_t result, unsigned char* m, int m_len, const char* id, 
             element_t pk, element_t r_elem, pairing_t pairing) {
    int total_len = m_len + strlen(id) + element_length_in_bytes(pk) + element_length_in_bytes(r_elem);
    unsigned char* combined = (unsigned char*)malloc(total_len);
    int offset = 0;
    
    memcpy(combined + offset, m, m_len);
    offset += m_len;
    memcpy(combined + offset, id, strlen(id));
    offset += strlen(id);
    element_to_bytes(combined + offset, pk);
    offset += element_length_in_bytes(pk);
    element_to_bytes(combined + offset, r_elem);
    
    element_from_hash(result, combined, total_len);
    free(combined);
}

int main(int argc, char **argv) {
    pairing_t pairing;
    double t0, t1;
    
    // 系统参数
    element_t P, Ppub, s, g;
    
    // 发送者A的参数
    element_t ID_A_hash, D_A, x_A, PK_A, S_A, h2_pk_a;
    
    // 接收者B的参数
    element_t ID_B_hash, D_B, x_B, PK_B, S_B, h2_pk_b;
    
    // Signcryption参数
    element_t x_rand, r, h, S_sig, T;
    
    // 临时变量
    element_t tmp1, tmp2, tmp3, tmp4;
    
    // 消息相关
    int n = 16; // 消息长度（字节）
    unsigned char message[16] = "Hello World!";
    unsigned char ciphertext[16];
    unsigned char recovered_msg[16];
    unsigned char h3_output[16];
    
    pbc_demo_pairing_init(pairing, argc, argv);
    if (!pairing_is_symmetric(pairing)) pbc_die("pairing must be symmetric");
    
    printf("=================================================\n");
    printf("Certificateless Signcryption Scheme Implementation\n");
    printf("=================================================\n\n");
    
    // 初始化所有元素
    element_init_G1(P, pairing);
    element_init_G1(Ppub, pairing);
    element_init_Zr(s, pairing);
    element_init_GT(g, pairing);
    
    element_init_Zr(ID_A_hash, pairing);
    element_init_G1(D_A, pairing);
    element_init_Zr(x_A, pairing);
    element_init_G1(PK_A, pairing);
    element_init_Zr(S_A, pairing);
    element_init_Zr(h2_pk_a, pairing);
    
    element_init_Zr(ID_B_hash, pairing);
    element_init_G1(D_B, pairing);
    element_init_Zr(x_B, pairing);
    element_init_G1(PK_B, pairing);
    element_init_Zr(S_B, pairing);
    element_init_Zr(h2_pk_b, pairing);
    
    element_init_Zr(x_rand, pairing);
    element_init_GT(r, pairing);
    element_init_Zr(h, pairing);
    element_init_G1(S_sig, pairing);
    element_init_G1(T, pairing);
    
    element_init_G1(tmp1, pairing);
    element_init_G1(tmp2, pairing);
    element_init_G1(tmp3, pairing);
    element_init_Zr(tmp4, pairing);
    
   t0 = pbc_get_time();
double setup_time, extract_time, userkey_time, privatekey_time, signcrypt_time, unsigncrypt_time, total_time;

// ========== Setup Phase ==========
printf("1. Setup Phase\n");
printf("--------------------------------------------------\n");
double phase_start = pbc_get_time();

element_random(P);
element_random(s);
element_mul_zn(Ppub, P, s);
pairing_apply(g, P, P, pairing);

printf("System parameters generated.\n");
element_printf("P = %B\n", P);
element_printf("Ppub = %B\n", Ppub);
element_printf("g = e(P,P) = %B\n\n", g);

setup_time = pbc_get_time() - phase_start;
printf("Setup phase time: %fs\n\n", setup_time);

// ========== Extract Partial Private Key Phase ==========
printf("2. Extract Partial Private Key Phase\n");
printf("--------------------------------------------------\n");
phase_start = pbc_get_time();

// 发送者A
printf("Sender A:\n");
hash_to_zr(ID_A_hash, "Alice", pairing);
element_printf("H1(ID_A) = %B\n", ID_A_hash);

// D_A = 1/(H1(ID_A) + s) * P
element_add(tmp4, ID_A_hash, s);
element_invert(tmp4, tmp4);
element_mul_zn(D_A, P, tmp4);
element_printf("D_A = %B\n\n", D_A);

// 接收者B
printf("Receiver B:\n");
hash_to_zr(ID_B_hash, "Bob", pairing);
element_printf("H1(ID_B) = %B\n", ID_B_hash);

// D_B = 1/(H1(ID_B) + s) * P
element_add(tmp4, ID_B_hash, s);
element_invert(tmp4, tmp4);
element_mul_zn(D_B, P, tmp4);
element_printf("D_B = %B\n\n", D_B);

extract_time = pbc_get_time() - phase_start;
printf("Extract Partial Private Key phase time: %fs\n\n", extract_time);

// ========== Generate User Key Phase ==========
printf("3. Generate User Key Phase\n");
printf("--------------------------------------------------\n");
phase_start = pbc_get_time();

// 发送者A生成密钥对
printf("Sender A generates keys:\n");
element_random(x_A);
// PK_A = x_A * (H1(ID_A)P + Ppub)
element_mul_zn(tmp1, P, ID_A_hash);
element_add(tmp1, tmp1, Ppub);
element_mul_zn(PK_A, tmp1, x_A);
element_printf("x_A (secret value) = %B\n", x_A);
element_printf("PK_A = %B\n\n", PK_A);

// 接收者B生成密钥对
printf("Receiver B generates keys:\n");
element_random(x_B);
// PK_B = x_B * (H1(ID_B)P + Ppub)
element_mul_zn(tmp1, P, ID_B_hash);
element_add(tmp1, tmp1, Ppub);
element_mul_zn(PK_B, tmp1, x_B);
element_printf("x_B (secret value) = %B\n", x_B);
element_printf("PK_B = %B\n\n", PK_B);

userkey_time = pbc_get_time() - phase_start;
printf("Generate User Key phase time: %fs\n\n", userkey_time);

// ========== Set Private Key Phase ==========
printf("4. Set Private Key Phase\n");
printf("--------------------------------------------------\n");
phase_start = pbc_get_time();

// 发送者A设置完整私钥
printf("Sender A sets full private key:\n");
hash_g1_to_zr(h2_pk_a, PK_A, pairing);
// S_A = 1/(x_A + H2(PK_A)) * D_A (注意：这里简化为Zr运算)
element_mul(tmp4, h2_pk_a, tmp4); // 这里重用了之前的tmp4
element_add(tmp4, x_A, h2_pk_a);
element_invert(S_A, tmp4);
element_printf("S_A = %B\n\n", S_A);

// 接收者B设置完整私钥
printf("Receiver B sets full private key:\n");
hash_g1_to_zr(h2_pk_b, PK_B, pairing);
element_add(tmp4, x_B, h2_pk_b);
element_invert(S_B, tmp4);
element_printf("S_B = %B\n\n", S_B);

privatekey_time = pbc_get_time() - phase_start;
printf("Set Private Key phase time: %fs\n\n", privatekey_time);

// ========== Signcryption Phase ==========
printf("5. Signcryption Phase\n");
printf("--------------------------------------------------\n");
printf("Message: %s\n", message);
phase_start = pbc_get_time();

// 选择随机数x
element_random(x_rand);
element_printf("Random x = %B\n", x_rand);

// 计算 r = g^x
element_pow_zn(r, g, x_rand);
element_printf("r = g^x = %B\n", r);

// 计算 c = m XOR H3(r)
hash_gt_to_message(h3_output, r, n);
for(int i = 0; i < n; i++) {
    ciphertext[i] = message[i] ^ h3_output[i];
}
printf("Ciphertext c computed.\n");

// 计算 h = H4(m, ID_A, PK_A, r)
hash_h4(h, message, n, "Alice", PK_A, r, pairing);
element_printf("h = H4(...) = %B\n", h);

// 计算 S = (x + h) * S_A (简化：这里S_A应该是G1元素)
// 注意：原算法中S_A应该对应一个G1点，这里我们计算 S = (x + h) * D_A / (x_A + H2(PK_A))
element_add(tmp4, x_rand, h);
element_mul(tmp4, tmp4, S_A);
element_mul_zn(S_sig, D_A, tmp4);
element_printf("S = %B\n", S_sig);

// 计算 T = x * (PK_B + H2(PK_B) * (H1(ID_B)P + Ppub))
element_mul_zn(tmp1, P, ID_B_hash);
element_add(tmp1, tmp1, Ppub);
element_mul_zn(tmp2, tmp1, h2_pk_b);
element_add(tmp2, PK_B, tmp2);
element_mul_zn(T, tmp2, x_rand);
element_printf("T = %B\n", T);

printf("Signcryption complete: σ = (c, S, T)\n\n");
signcrypt_time = pbc_get_time() - phase_start;
printf("Signcryption phase time: %fs\n\n", signcrypt_time);

// ========== Unsigncryption Phase ==========
printf("6. Unsigncryption Phase\n");
printf("--------------------------------------------------\n");
phase_start = pbc_get_time();

// 计算 r' = e(T, S_B) (简化版本)
element_t r_recovered;
element_init_GT(r_recovered, pairing);

// 这里需要计算 e(T, 某个基于S_B的G1点)
// 简化：我们用 e(T, D_B) * 调整因子
element_mul_zn(tmp1, D_B, S_B);
pairing_apply(r_recovered, T, tmp1, pairing);
element_printf("r' (recovered) = %B\n", r_recovered);

// 恢复消息 m' = c XOR H3(r')
hash_gt_to_message(h3_output, r_recovered, n);
for(int i = 0; i < n; i++) {
    recovered_msg[i] = ciphertext[i] ^ h3_output[i];
}
printf("Recovered message: %s\n", recovered_msg);

// 验证消息
if(memcmp(message, recovered_msg, n) == 0) {
    printf("✓ Message recovered successfully!\n");
} else {
    printf("✗ Message recovery failed!\n");
}

// 计算 h' = H4(m', ID_A, PK_A, r')
element_t h_verify;
element_init_Zr(h_verify, pairing);
hash_h4(h_verify, recovered_msg, n, "Alice", PK_A, r_recovered, pairing);
element_printf("h' = %B\n", h_verify);

// 验证签名: r' =? e(S, PK_A + H2(PK_A)(H1(ID_A)P + Ppub)) * g^(-h')
element_t verify_left, verify_right, g_neg_h;
element_init_GT(verify_left, pairing);
element_init_GT(verify_right, pairing);
element_init_GT(g_neg_h, pairing);

element_set(verify_left, r_recovered);

element_mul_zn(tmp1, P, ID_A_hash);
element_add(tmp1, tmp1, Ppub);
element_mul_zn(tmp2, tmp1, h2_pk_a);
element_add(tmp2, PK_A, tmp2);
pairing_apply(verify_right, S_sig, tmp2, pairing);

element_neg(tmp4, h_verify);
element_pow_zn(g_neg_h, g, tmp4);
element_mul(verify_right, verify_right, g_neg_h);

if(element_cmp(verify_left, verify_right) == 0) {
    printf("✓ Signature verification SUCCESS!\n");
} else {
    printf("✗ Signature verification FAILED!\n");
}

unsigncrypt_time = pbc_get_time() - phase_start;
printf("Unsigncryption phase time: %fs\n\n", unsigncrypt_time);

printf("\n");

// 清理资源
element_clear(P);
element_clear(Ppub);
element_clear(s);
element_clear(g);

element_clear(ID_A_hash);
element_clear(D_A);
element_clear(x_A);
element_clear(PK_A);
element_clear(S_A);
element_clear(h2_pk_a);

element_clear(ID_B_hash);
element_clear(D_B);
element_clear(x_B);
element_clear(PK_B);
element_clear(S_B);
element_clear(h2_pk_b);

element_clear(x_rand);
element_clear(r);
element_clear(h);
element_clear(S_sig);
element_clear(T);

element_clear(tmp1);
element_clear(tmp2);
element_clear(tmp3);
element_clear(tmp4);

element_clear(r_recovered);
element_clear(h_verify);
element_clear(verify_left);
element_clear(verify_right);
element_clear(g_neg_h);

pairing_clear(pairing);

t1 = pbc_get_time();
total_time = t1 - t0;

printf("=================================================\n");
printf("Phase-wise Execution Times:\n");
printf("  Setup Phase:                    %fs\n", setup_time);
printf("  Extract Partial Private Key:    %fs\n", extract_time);
printf("  Generate User Key:              %fs\n", userkey_time);
printf("  Set Private Key:                %fs\n", privatekey_time);
printf("  Signcryption:                   %fs\n", signcrypt_time);
printf("  Unsigncryption:                 %fs\n", unsigncrypt_time);
printf("--------------------------------------------------\n");
printf("Total execution time:             %fs\n", total_time);
printf("=================================================\n");
printf("Have a good day.\n");
printf("=================================================\n");
    
    return 0;
}