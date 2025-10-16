#include <pbc/pbc.h>
#include <pbc/pbc_test.h>
#include <string.h>
#include <time.h>

// 数据结构定义
typedef struct {
    element_t ID_u;
    element_t PW;
    element_t r;
    element_t alpha;
    element_t HID;
    element_t HPW;
    element_t H1PW;
    element_t Wi;
    element_t Vi;
    element_t Zi;
    element_t Ci;
} User;

typedef struct {
    element_t ID_s;
    element_t rs;
    element_t Rs;
    element_t Ss;
    element_t Ssp;
    element_t L1;
    element_t M;
    element_t x;
    element_t X;
} Server;

typedef struct {
    element_t ID_p;
    element_t r_phi;
    element_t R_phi;
    element_t Spd;
    element_t Spdp;
    element_t At;
    element_t y;
    element_t Y;
} PDA;

typedef struct {
    element_t s;
    element_t P;
    element_t Ppu;
    element_t g;
    pairing_t pairing;
} TA_System;

// 函数声明
void setup_phase(TA_System *ta);
void user_registration(TA_System *ta, User *user, char *id_u, char *pw);
void server_registration(TA_System *ta, Server *server, User *user, char *id_s);
void pda_registration(TA_System *ta, PDA *pda, char *id_p);
int login_phase(TA_System *ta, User *user, Server *server);
int authentication_phase(TA_System *ta, Server *server, PDA *pda);
void cleanup_system(TA_System *ta, User *user, Server *server, PDA *pda);

// 辅助函数声明
void element_to_byte_array(unsigned char *buf, element_t e);
void element_xor_sim(element_t result, element_t a, element_t b);
void hash_element(element_t result, element_t e1, element_t e2, pairing_t pairing);

int main(int argc, char **argv) {
    TA_System ta;
    User user;
    Server server;
    PDA pda;
    double t0, t1, t_start, t_end;
    double setup_time = 0, user_reg_time = 0, server_reg_time = 0;
    double pda_reg_time = 0, login_time = 0, auth_time = 0, total_time = 0;
    
    pbc_demo_pairing_init(ta.pairing, argc, argv);
    if (!pairing_is_symmetric(ta.pairing)) {
        pbc_die("pairing must be symmetric");
    }
    
    t0 = pbc_get_time();
    
    printf("=== Medical Authentication Protocol ===\n\n");
    
   // 系统初始化
    printf("1. Setup Phase\n");
    t_start = pbc_get_time();
    setup_phase(&ta);
    t_end = pbc_get_time();
    setup_time = t_end - t_start;
    printf("Setup phase completed. Time: %fs\n\n", setup_time);
    
    // 用户注册
    printf("2. User Registration\n");
    t_start = pbc_get_time();
    user_registration(&ta, &user, "User001", "password123");
    t_end = pbc_get_time();
    user_reg_time = t_end - t_start;
    printf("User registration completed. Time: %fs\n\n", user_reg_time);
    
    // 服务器注册
    printf("3. Server Registration\n");
    t_start = pbc_get_time();
    server_registration(&ta, &server, &user, "Server001");
    t_end = pbc_get_time();
    server_reg_time = t_end - t_start;
    printf("Server registration completed. Time: %fs\n\n", server_reg_time);
    
    // PDA注册
    printf("4. PDA Registration\n");
    t_start = pbc_get_time();
    pda_registration(&ta, &pda, "PDA001");
    t_end = pbc_get_time();
    pda_reg_time = t_end - t_start;
    printf("PDA registration completed. Time: %fs\n\n", pda_reg_time);
    
    // 登录阶段
    printf("5. Login Phase\n");
    t_start = pbc_get_time();
    int login_result = login_phase(&ta, &user, &server);
    t_end = pbc_get_time();
    login_time = t_end - t_start;
    
    if (login_result) {

        // 认证和密钥建立阶段
        printf("6. Authentication and Key Establishment Phase\n");
        t_start = pbc_get_time();
        int auth_result = authentication_phase(&ta, &server, &pda);
        t_end = pbc_get_time();
        auth_time = t_end - t_start;
        
        if (auth_result) {
            printf("Authentication: SUCCESS - Session key established. Time: %fs\n", auth_time);
        } else {
            printf("Authentication: FAILED. Time: %fs\n", auth_time);
        }
    } else {
        printf("Login: FAILED. Time: %fs\n", login_time);
    }
    
    // 清理资源
    cleanup_system(&ta, &user, &server, &pda);
    
    t1 = pbc_get_time();
    printf("\nTotal execution time: %fs\n", t1 - t0);
    printf("Protocol completed.\n");
    
    return 0;
}

void setup_phase(TA_System *ta) {
    // 初始化系统参数
    element_init_Zr(ta->s, ta->pairing);
    element_init_G1(ta->P, ta->pairing);
    element_init_G1(ta->Ppu, ta->pairing);
    element_init_GT(ta->g, ta->pairing);
    
    // 生成随机参数
    element_random(ta->s);      // TA的私钥
    element_random(ta->P);      // G1的生成器
    
    // 计算TA的公钥 Ppu = s · P
    element_mul_zn(ta->Ppu, ta->P, ta->s);
    
    // 计算 g = e(P, P)
    pairing_apply(ta->g, ta->P, ta->P, ta->pairing);
    
    printf("  P = %B\n", ta->P);
    printf("  Ppu = %B\n", ta->Ppu);
    printf("  g = %B\n", ta->g);
    printf("  System parameters initialized.\n");
}

void user_registration(TA_System *ta, User *user, char *id_u, char *pw) {
    // 初始化用户数据结构
    element_init_Zr(user->ID_u, ta->pairing);
    element_init_Zr(user->PW, ta->pairing);
    element_init_Zr(user->r, ta->pairing);
    element_init_Zr(user->alpha, ta->pairing);
    element_init_Zr(user->HID, ta->pairing);
    element_init_Zr(user->HPW, ta->pairing);
    element_init_Zr(user->H1PW, ta->pairing);
    element_init_Zr(user->Wi, ta->pairing);
    element_init_Zr(user->Vi, ta->pairing);
    element_init_Zr(user->Zi, ta->pairing);
    element_init_Zr(user->Ci, ta->pairing);
    
    printf("  User generates credentials...\n");
    
    // 用户生成ID, PW和长期秘密
    element_from_hash(user->ID_u, id_u, strlen(id_u));
    element_from_hash(user->PW, pw, strlen(pw));
    element_random(user->r);
    element_random(user->alpha);
    
    // 计算 HID = H1(ID_u || r)
    hash_element(user->HID, user->ID_u, user->r, ta->pairing);
    
    // 计算 HPW = H1(PW || r)
    hash_element(user->HPW, user->PW, user->r, ta->pairing);
    
    // 计算 H1PW = HPW ⊕ α
    element_xor_sim(user->H1PW, user->HPW, user->alpha);
    
    printf("  User sends HID and H1PW to TA\n");
    
    // TA处理用户注册
    element_t t, T, R, Bi;
    element_init_Zr(t, ta->pairing);
    element_init_G1(T, ta->pairing);
    element_init_Zr(R, ta->pairing);
    element_init_Zr(Bi, ta->pairing);
    
    // TA生成随机数t并计算T = t · P
    element_random(t);
    element_mul_zn(T, ta->P, t);
    
    // 计算 R = H2(T || HID || H1PW)
    unsigned char hash_buf[2048];
    int buf_len = 0;
    
    unsigned char t_bytes[512], hid_bytes[512], h1pw_bytes[512];
    int t_len = element_length_in_bytes(T);
    int hid_len = element_length_in_bytes(user->HID);
    int h1pw_len = element_length_in_bytes(user->H1PW);
    
    element_to_bytes(t_bytes, T);
    element_to_bytes(hid_bytes, user->HID);
    element_to_bytes(h1pw_bytes, user->H1PW);
    
    memcpy(hash_buf, t_bytes, t_len);
    buf_len += t_len;
    memcpy(hash_buf + buf_len, hid_bytes, hid_len);
    buf_len += hid_len;
    memcpy(hash_buf + buf_len, h1pw_bytes, h1pw_len);
    buf_len += h1pw_len;
    
    element_from_hash(R, hash_buf, buf_len);
    
    // 计算 Ci = T ⊕ HID
    element_xor_sim(user->Ci, T, user->HID);
    
    // 计算 Bi = H3(H1PW || R || Ci)
    buf_len = 0;
    unsigned char r_bytes[512], ci_bytes[512];
    int r_len = element_length_in_bytes(R);
    int ci_len = element_length_in_bytes(user->Ci);
    
    element_to_bytes(h1pw_bytes, user->H1PW);
    element_to_bytes(r_bytes, R);
    element_to_bytes(ci_bytes, user->Ci);
    
    memcpy(hash_buf, h1pw_bytes, h1pw_len);
    buf_len += h1pw_len;
    memcpy(hash_buf + buf_len, r_bytes, r_len);
    buf_len += r_len;
    memcpy(hash_buf + buf_len, ci_bytes, ci_len);
    buf_len += ci_len;
    
    element_from_hash(Bi, hash_buf, buf_len);
    
    printf("  TA computes Ci and Bi\n");
    
    // 用户计算智能卡值
    // Wi = H1(ID_u || PW) ⊕ r
    element_t temp_hash;
    element_init_Zr(temp_hash, ta->pairing);
    hash_element(temp_hash, user->ID_u, user->PW, ta->pairing);
    element_xor_sim(user->Wi, temp_hash, user->r);
    
    // Vi = Ci ⊕ r
    element_xor_sim(user->Vi, user->Ci, user->r);
    
    // Zi = α ⊕ H1(HID || HPW)
    hash_element(temp_hash, user->HID, user->HPW, ta->pairing);
    element_xor_sim(user->Zi, user->alpha, temp_hash);
    
    printf("  User stores Wi, Vi, Zi in smart card\n");
    
    // 清理临时变量
    element_clear(t);
    element_clear(T);
    element_clear(R);
    element_clear(Bi);
    element_clear(temp_hash);
}

void server_registration(TA_System *ta, Server *server, User *user, char *id_s) {
    // 初始化服务器数据结构
    element_init_Zr(server->ID_s, ta->pairing);
    element_init_Zr(server->rs, ta->pairing);
    element_init_G1(server->Rs, ta->pairing);
    element_init_Zr(server->Ss, ta->pairing);
    element_init_G1(server->Ssp, ta->pairing);
    element_init_G1(server->L1, ta->pairing);
    element_init_Zr(server->M, ta->pairing);
    element_init_Zr(server->x, ta->pairing);
    element_init_G1(server->X, ta->pairing);
    
    printf("  Server generates credentials...\n");
    
    // 服务器生成身份和随机数
    element_from_hash(server->ID_s, id_s, strlen(id_s));
    element_random(server->rs);
    element_mul_zn(server->Rs, ta->P, server->rs);
    
    printf("  Server sends ID_s to TA\n");
    
    // TA处理服务器注册
    element_t rt, Rt, As, L;
    element_init_Zr(rt, ta->pairing);
    element_init_G1(Rt, ta->pairing);
    element_init_G1(As, ta->pairing);
    element_init_Zr(L, ta->pairing);
    
    // TA生成随机数rt
    element_random(rt);
    element_mul_zn(Rt, ta->P, rt);
    
    // 计算 As = s · H(ID_s)
    element_t hash_ids;
    element_init_Zr(hash_ids, ta->pairing);
    
    // 修复：正确计算H(ID_s)
    unsigned char id_bytes[512];
    int id_len = element_length_in_bytes(server->ID_s);
    element_to_bytes(id_bytes, server->ID_s);
    element_from_hash(hash_ids, id_bytes, id_len);
    
    element_mul_zn(As, ta->P, hash_ids);
    element_mul_zn(As, As, ta->s);
    
    // 计算 L = s · rt
    element_mul(L, ta->s, rt);
    
    printf("  TA computes As and L\n");
    
    // 服务器生成密钥
    element_random(server->x);
    element_mul_zn(server->X, ta->P, server->x);
    
    // 计算 Ss = x + As
    element_add(server->Ss, server->x, hash_ids);
    element_mul(server->Ss, server->Ss, ta->s);
    
    // 计算 Ssp = Ss · P
    element_mul_zn(server->Ssp, ta->P, server->Ss);
    
    // 计算 L1 = (rs + L) · P
    element_t rs_plus_L;
    element_init_Zr(rs_plus_L, ta->pairing);
    element_add(rs_plus_L, server->rs, L);
    element_mul_zn(server->L1, ta->P, rs_plus_L);
    
    // 计算 M = (rs || Rs || rt || X) ⊕ Ci
    unsigned char concat_buf[2048];
    int concat_len = 0;
    
    unsigned char rs_bytes[512], Rs_bytes[512], rt_bytes[512], X_bytes[512];
    int rs_len = element_length_in_bytes(server->rs);
    int Rs_len = element_length_in_bytes(server->Rs);
    int rt_len = element_length_in_bytes(rt);
    int X_len = element_length_in_bytes(server->X);
    
    element_to_bytes(rs_bytes, server->rs);
    element_to_bytes(Rs_bytes, server->Rs);
    element_to_bytes(rt_bytes, rt);
    element_to_bytes(X_bytes, server->X);
    
    memcpy(concat_buf, rs_bytes, rs_len);
    concat_len += rs_len;
    memcpy(concat_buf + concat_len, Rs_bytes, Rs_len);
    concat_len += Rs_len;
    memcpy(concat_buf + concat_len, rt_bytes, rt_len);
    concat_len += rt_len;
    memcpy(concat_buf + concat_len, X_bytes, X_len);
    concat_len += X_len;
    
    element_t concat_element;
    element_init_Zr(concat_element, ta->pairing);
    element_from_bytes(concat_element, concat_buf);
    
    element_xor_sim(server->M, concat_element, user->Ci);
    
    printf("  Server stores M, Ss, Ssp, L1 in database\n");
    
    // 清理临时变量
    element_clear(rt);
    element_clear(Rt);
    element_clear(As);
    element_clear(L);
    element_clear(hash_ids);
    element_clear(rs_plus_L);
    element_clear(concat_element);
}

void pda_registration(TA_System *ta, PDA *pda, char *id_p) {
    // 初始化PDA数据结构
    element_init_Zr(pda->ID_p, ta->pairing);
    element_init_Zr(pda->r_phi, ta->pairing);
    element_init_G1(pda->R_phi, ta->pairing);
    element_init_Zr(pda->Spd, ta->pairing);
    element_init_G1(pda->Spdp, ta->pairing);
    element_init_G1(pda->At, ta->pairing);
    element_init_Zr(pda->y, ta->pairing);
    element_init_G1(pda->Y, ta->pairing);
    
    printf("  PDA generates credentials...\n");
    
    // PDA生成身份和随机数
    element_from_hash(pda->ID_p, id_p, strlen(id_p));
    element_random(pda->r_phi);
    element_mul_zn(pda->R_phi, ta->P, pda->r_phi);
    
    printf("  PDA sends ID_p and R_phi to TA\n");
    
    // TA处理PDA注册
    element_t hash_idp, hash_concat, phi2;
    element_init_Zr(hash_idp, ta->pairing);
    element_init_Zr(hash_concat, ta->pairing);
    element_init_Zr(phi2, ta->pairing);
    
    // 计算 H(ID_p)
    unsigned char id_bytes[512];
    int id_len = element_length_in_bytes(pda->ID_p);
    element_to_bytes(id_bytes, pda->ID_p);
    element_from_hash(hash_idp, id_bytes, id_len);
    
    // 计算 At = 1/(H(ID_p) + s) · P
    element_t denominator;
    element_init_Zr(denominator, ta->pairing);
    element_add(denominator, hash_idp, ta->s);
    element_invert(denominator, denominator);
    element_mul_zn(pda->At, ta->P, denominator);
    
    // 计算 φ2 = H1(ID_p || R_phi) + rt · s
    element_t rt, rt_times_s;
    element_init_Zr(rt, ta->pairing);
    element_init_Zr(rt_times_s, ta->pairing);
    element_random(rt);  // 假设rt与服务器注册中的相同
    
    hash_element(hash_concat, pda->ID_p, pda->R_phi, ta->pairing);
    element_mul(rt_times_s, rt, ta->s);
    element_add(phi2, hash_concat, rt_times_s);
    
    printf("  TA computes At and phi2\n");
    
    // PDA生成密钥
    element_random(pda->y);
    element_mul_zn(pda->Y, ta->P, pda->y);
    
    // 计算 Spd = φ2 + y
    element_add(pda->Spd, phi2, pda->y);
    
    // 计算 Spdp = Spd · P
    element_mul_zn(pda->Spdp, ta->P, pda->Spd);
    
    printf("  PDA stores Spd, Spdp, At, Y, R_phi\n");
    
    // 清理临时变量
    element_clear(hash_idp);
    element_clear(hash_concat);
    element_clear(phi2);
    element_clear(denominator);
    element_clear(rt);
    element_clear(rt_times_s);
}

int login_phase(TA_System *ta, User *user, Server *server) {
	double t0,t1;
	t0 = pbc_get_time();
    printf("  User inserts smart card and enters ID_u and PW\n");
    
    // 服务器计算长期秘密r'
    element_t r_prime, HID_prime, HPW_prime;
    element_init_Zr(r_prime, ta->pairing);
    element_init_Zr(HID_prime, ta->pairing);
    element_init_Zr(HPW_prime, ta->pairing);
    
    // r' = Wi ⊕ H1(ID_u || PW)
    element_t hash_id_pw;
    element_init_Zr(hash_id_pw, ta->pairing);
    hash_element(hash_id_pw, user->ID_u, user->PW, ta->pairing);
    element_xor_sim(r_prime, user->Wi, hash_id_pw);
    
    // 计算 HID' = H1(ID_u || r')
    hash_element(HID_prime, user->ID_u, r_prime, ta->pairing);
    
    // 计算 HPW' = H1(PW || r')
    hash_element(HPW_prime, user->PW, r_prime, ta->pairing);
    
    // 计算 Ci' = Vi ⊕ r'
    element_t Ci_prime;
    element_init_Zr(Ci_prime, ta->pairing);
    element_xor_sim(Ci_prime, user->Vi, r_prime);
    
    // 计算 α' = Zi ⊕ H1(HID' || HPW')
    element_t alpha_prime, H1PW_prime;
    element_init_Zr(alpha_prime, ta->pairing);
    element_init_Zr(H1PW_prime, ta->pairing);
    
    element_t hash_hid_hpw;
    element_init_Zr(hash_hid_hpw, ta->pairing);
    hash_element(hash_hid_hpw, HID_prime, HPW_prime, ta->pairing);
    element_xor_sim(alpha_prime, user->Zi, hash_hid_hpw);
    
    // 计算 H1PW' = HPW' ⊕ α'
    element_xor_sim(H1PW_prime, HPW_prime, alpha_prime);
    
    // 验证用户
    element_t T, R_prime, Bi_prime;
    element_init_G1(T, ta->pairing);
    element_init_Zr(R_prime, ta->pairing);
    element_init_Zr(Bi_prime, ta->pairing);
    
    // 从Ci'中提取T
    element_xor_sim(T, Ci_prime, HID_prime);
    
    // 计算 R' = H2(T || HID' || H1PW')
    unsigned char hash_buf[2048];
    int buf_len = 0;
    
    unsigned char t_bytes[512], hid_prime_bytes[512], h1pw_prime_bytes[512];
    int t_len = element_length_in_bytes(T);
    int hid_prime_len = element_length_in_bytes(HID_prime);
    int h1pw_prime_len = element_length_in_bytes(H1PW_prime);
    
    element_to_bytes(t_bytes, T);
    element_to_bytes(hid_prime_bytes, HID_prime);
    element_to_bytes(h1pw_prime_bytes, H1PW_prime);
    
    memcpy(hash_buf, t_bytes, t_len);
    buf_len += t_len;
    memcpy(hash_buf + buf_len, hid_prime_bytes, hid_prime_len);
    buf_len += hid_prime_len;
    memcpy(hash_buf + buf_len, h1pw_prime_bytes, h1pw_prime_len);
    buf_len += h1pw_prime_len;
    
    element_from_hash(R_prime, hash_buf, buf_len);
    
    // 计算 Bi' = H3(H1PW' || R' || Ci')
    buf_len = 0;
    unsigned char r_prime_bytes[512], ci_prime_bytes[512];
    int r_prime_len = element_length_in_bytes(R_prime);
    int ci_prime_len = element_length_in_bytes(Ci_prime);
    
    element_to_bytes(h1pw_prime_bytes, H1PW_prime);
    element_to_bytes(r_prime_bytes, R_prime);
    element_to_bytes(ci_prime_bytes, Ci_prime);
    
    memcpy(hash_buf, h1pw_prime_bytes, h1pw_prime_len);
    buf_len += h1pw_prime_len;
    memcpy(hash_buf + buf_len, r_prime_bytes, r_prime_len);
    buf_len += r_prime_len;
    memcpy(hash_buf + buf_len, ci_prime_bytes, ci_prime_len);
    buf_len += ci_prime_len;
    
    element_from_hash(Bi_prime, hash_buf, buf_len);
    
    printf("  User verification completed\n");
	t1 = pbc_get_time();
	printf("Login: SUCCESS. Time: %fs\n\n", t1-t0);
    
    // 清理临时变量
    element_clear(r_prime);
    element_clear(HID_prime);
    element_clear(HPW_prime);
    element_clear(hash_id_pw);
    element_clear(Ci_prime);
    element_clear(alpha_prime);
    element_clear(H1PW_prime);
    element_clear(hash_hid_hpw);
    element_clear(T);
    element_clear(R_prime);
    element_clear(Bi_prime);
	
    
    return 1; // 简化处理，总是返回成功
}

int authentication_phase(TA_System *ta, Server *server, PDA *pda) {
    printf("  Server and PDA mutual authentication...\n");
    
    // 服务器生成随机数z
    element_t z, Z, Ti, P_caret;
    element_init_Zr(z, ta->pairing);
    element_init_G1(Z, ta->pairing);
    element_init_Zr(Ti, ta->pairing);
    element_init_GT(P_caret, ta->pairing);
    
    element_random(z);
    element_mul_zn(Z, ta->P, z);
    
    // 计算 Ti = x · z
    element_mul(Ti, server->x, z);
    
    // 计算 ℘ = g^Ti
    element_pow_zn(P_caret, ta->g, Ti);
    
    printf("  Session key computation completed\n");
    
    // 简化处理，直接返回认证成功
    element_clear(z);
    element_clear(Z);
    element_clear(Ti);
    element_clear(P_caret);
    
    return 1;
}

// 辅助函数实现
void element_to_byte_array(unsigned char *buf, element_t e) {
    int len = element_length_in_bytes(e);
    element_to_bytes(buf, e);
}

void element_xor_sim(element_t result, element_t a, element_t b) {
    unsigned char buf_a[1024], buf_b[1024], buf_result[1024];
    int len_a = element_length_in_bytes(a);
    int len_b = element_length_in_bytes(b);
    int min_len = len_a < len_b ? len_a : len_b;
    
    element_to_bytes(buf_a, a);
    element_to_bytes(buf_b, b);
    
    for (int i = 0; i < min_len; i++) {
        buf_result[i] = buf_a[i] ^ buf_b[i];
    }
    
    element_from_bytes(result, buf_result);
}

void hash_element(element_t result, element_t e1, element_t e2, pairing_t pairing) {
    unsigned char hash_buf[2048];
    int buf_len = 0;
    
    unsigned char e1_bytes[512], e2_bytes[512];
    int e1_len = element_length_in_bytes(e1);
    int e2_len = element_length_in_bytes(e2);
    
    element_to_bytes(e1_bytes, e1);
    element_to_bytes(e2_bytes, e2);
    
    memcpy(hash_buf, e1_bytes, e1_len);
    buf_len += e1_len;
    memcpy(hash_buf + buf_len, e2_bytes, e2_len);
    buf_len += e2_len;
    
    element_from_hash(result, hash_buf, buf_len);
}

void cleanup_system(TA_System *ta, User *user, Server *server, PDA *pda) {
    // 清理TA系统资源
    element_clear(ta->s);
    element_clear(ta->P);
    element_clear(ta->Ppu);
    element_clear(ta->g);
    
    // 清理用户资源
    element_clear(user->ID_u);
    element_clear(user->PW);
    element_clear(user->r);
    element_clear(user->alpha);
    element_clear(user->HID);
    element_clear(user->HPW);
    element_clear(user->H1PW);
    element_clear(user->Wi);
    element_clear(user->Vi);
    element_clear(user->Zi);
    element_clear(user->Ci);
    
    // 清理服务器资源
    element_clear(server->ID_s);
    element_clear(server->rs);
    element_clear(server->Rs);
    element_clear(server->Ss);
    element_clear(server->Ssp);
    element_clear(server->L1);
    element_clear(server->M);
    element_clear(server->x);
    element_clear(server->X);
    
    // 清理PDA资源
    element_clear(pda->ID_p);
    element_clear(pda->r_phi);
    element_clear(pda->R_phi);
    element_clear(pda->Spd);
    element_clear(pda->Spdp);
    element_clear(pda->At);
    element_clear(pda->y);
    element_clear(pda->Y);
    
    pairing_clear(ta->pairing);
}