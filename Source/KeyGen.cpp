#include "KeyGen.h"
#include "PublicParam.h"

#include <pbc/pbc.h>
#include <cstring>
#include <fstream>
#include <iostream>

extern pairing_t pairing;
extern element_t P;

extern int n;
extern int t;

using namespace std;

void save_keys_to_file(element_t *keys, const char *filename)
{
    std::ofstream outfile(filename, std::ios::binary);

    for (int i = 1; i <= n; i++)
    {
        size_t key_size = element_length_in_bytes(keys[i]);
        unsigned char key_bytes[key_size];
        element_to_bytes(key_bytes, keys[i]);
        outfile.write((char *)key_bytes, key_size);
    }

    outfile.close();
}

void KeyGen(char *pw)
{
	cout << "***********************************KeyGen Phase*************************************" << endl;
	cout << "STEAD方案ServerKeyGen阶段：密钥服务器与云服务器CS生成密钥" << endl;
    
    // 步骤1：用户U在密钥服务器上进行注册
    cout << "步骤1：用户U在密钥服务器上进行注册..." << endl;
    
    // 生成用户主私钥s_eta
    element_t s_eta;
    element_init_Zr(s_eta, pairing);
    element_random(s_eta);
    cout << "✓ 用户主私钥s_eta生成完成" << endl;

    // 步骤2：密钥服务器生成用户公钥和密钥分片
    cout << "步骤2：密钥服务器生成用户公钥和密钥分片..." << endl;
    
    // 计算用户公钥PKU = P^s_eta
    element_t user_public_key;
    element_init_G1(user_public_key, pairing);
    element_pow_zn(user_public_key, P, s_eta);
    save_key_to_file(user_public_key, "../Store/user_public_key.bin");
    cout << "✓ 用户公钥PKU生成完成" << endl;

    // 使用(t,n)门限秘密分享将s_eta分发给n个密钥服务器
    element_t shares[n + 1]; // 密钥分片
    element_t coeff[t];      // 分享系数
    secretShare(s_eta, shares, coeff);
    save_keys_to_file(shares, "../Store/shared_secret_key.bin");
    cout << "✓ 用户私钥s_eta已分发给" << n << "个密钥服务器" << endl;

    // 计算每个密钥服务器的公钥
    element_t shared_public_key[n + 1];
    for (int i = 1; i <= n; i++)
    {
        element_init_G1(shared_public_key[i], pairing);
        element_pow_zn(shared_public_key[i], P, shares[i]);
    }
    save_keys_to_file(shared_public_key, "../Store/shared_public_key.bin");
    cout << "✓ 密钥服务器公钥生成完成" << endl;

    // 步骤3：云服务器CS生成去重相关密钥
    cout << "步骤3：云服务器CS生成去重相关密钥..." << endl;
    
    // 生成去重私钥（用于MLE密钥生成）
    element_t dedup_secret;  // 去重私钥（用户持有）
    element_init_Zr(dedup_secret, pairing);
    element_random(dedup_secret);
    save_key_to_file(dedup_secret, "../Store/dedup_secret.bin");
    cout << "✓ 去重私钥生成完成" << endl;

    // 生成去重公钥（用于验证）
    element_t dedup_pub;  // 去重公钥（公开，用于验证）
    element_init_G1(dedup_pub, pairing);
    element_pow_zn(dedup_pub, P, dedup_secret);
    save_key_to_file(dedup_pub, "../Store/dedup_pub.bin");
    cout << "✓ 去重公钥生成完成" << endl;

    // 步骤4：生成基于口令派生的密钥对
    cout << "步骤4：生成基于口令派生的密钥对..." << endl;
    
    // 使用H2哈希函数计算密码哈希
    element_t h_2;
    element_init_G1(h_2, pairing);
    element_from_hash(h_2, pw, strlen(pw)); // H2(pw)

    // 计算用户签名：σ = H2(pw)^s_eta
    element_t s_eta_mul_h2;
    element_init_G1(s_eta_mul_h2, pairing);
    element_pow_zn(s_eta_mul_h2, h_2, s_eta);

    // 生成基于口令的私钥：SK = H3(pw || σ)
    char s_eta_mul_h2_str[1024];
    element_snprint(s_eta_mul_h2_str, sizeof(s_eta_mul_h2_str), s_eta_mul_h2);
    char *input = new char[strlen(pw) + strlen(s_eta_mul_h2_str) + 1];
    strcpy(input, pw);
    strcat(input, s_eta_mul_h2_str);

    element_t SK; // 基于口令的私钥
    element_init_Zr(SK, pairing);
    element_from_hash(SK, input, strlen(input)); // H3(pw || σ)

    // 计算基于口令的公钥：PK = P^SK
    element_t PK;
    element_init_G1(PK, pairing);
    element_pow_zn(PK, P, SK);

    // 存储基于口令的公钥
    save_key_to_file(PK, "../Store/PK.bin");
    cout << "✓ 基于口令派生的密钥对生成完成" << endl;

    cout << "✓ STEAD方案ServerKeyGen阶段完成！" << endl;
    cout << "✓ 用户U已在" << n << "个密钥服务器上成功注册" << endl;
    cout << "✓ 云服务器CS已生成去重相关密钥" << endl;
}