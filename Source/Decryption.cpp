#include "Decryption.h"
#include "PublicParam.h"

#include <pbc/pbc.h>
#include <iostream>
#include <fstream>
#include <sstream>
#include <cstring>
#include <cryptopp/osrng.h>
#include <cryptopp/filters.h>
#include <cryptopp/hex.h>
#include <cryptopp/files.h>

using namespace std;

extern pairing_t pairing;
extern element_t P;

extern int n;
extern int t;


void Decryption(char *pw)
{
	cout << "***********************************Decryption Phase*********************************" << endl;
    
    // 步骤1：读取密文数据
    element_t R;
    element_init_G1(R, pairing);

    element_t tau;
    element_init_Zr(tau, pairing);

    string cipher;

    // 读取密文数据
    string cipherFilePath = "../Store/CS_store.bin";
    if (loadDataFromBinFile(R, tau, cipher, cipherFilePath.c_str()))
    {
        cerr << "Succeed to read data from " << cipherFilePath << endl;
    }
    else
    {
        cerr << "Failed to read data from " << cipherFilePath << endl;
        return;
    }

    // 步骤2：验证签名（复用原有逻辑）
    element_t beta;
    element_init_Zr(beta, pairing);
    element_random(beta);

    element_t beta_inverse;
    element_init_Zr(beta_inverse, pairing);
    element_invert(beta_inverse, beta);

    element_t h_2;
    element_init_G1(h_2, pairing);
    element_from_hash(h_2, pw, strlen(pw));

    element_t blind_pw;
    element_init_G1(blind_pw, pairing);
    element_pow_zn(blind_pw, h_2, beta);

    element_t shares[t + 1];
    for (int i = 1; i <= t; i++)
    {
        element_init_Zr(shares[i], pairing);
    }
    load_keys_from_file(shares, "../Store/shared_secret_key.bin");

    element_t sigma_eta[t + 1];
    for (int i = 1; i <= t; i++)
    {
        element_init_G1(sigma_eta[i], pairing);
        element_pow_zn(sigma_eta[i], blind_pw, shares[i]);
    }

    element_t shared_public_key[t + 1];
    for (int i = 1; i <= t; i++)
    {
        element_init_G1(shared_public_key[i], pairing);
    }
    load_keys_from_file(shared_public_key, "../Store/shared_public_key.bin");

    for (int i = 1; i <= t; i++)
    {
        element_t tmp1, tmp2;
        element_init_GT(tmp1, pairing);
        element_init_GT(tmp2, pairing);

        pairing_apply(tmp1, sigma_eta[i], P, pairing);
        pairing_apply(tmp2, blind_pw, shared_public_key[i], pairing);

        if (element_cmp(tmp1, tmp2))
        {
            cout << "Signature from each key server " << i << " fails!" << endl;
        }
    }

    element_t sum;
    element_init_G1(sum, pairing);
    secretRecover(sum, sigma_eta);

    element_t sigma;
    element_init_G1(sigma, pairing);
    element_pow_zn(sigma, sum, beta_inverse);

    element_t user_public_key;
    element_init_G1(user_public_key, pairing);
    load_keyi_from_file(user_public_key, "../Store/user_public_key.bin");

    element_t tmp1, tmp2;
    element_init_GT(tmp1, pairing);
    element_init_GT(tmp2, pairing);

    pairing_apply(tmp1, sigma, P, pairing);
    pairing_apply(tmp2, h_2, user_public_key, pairing);

    if (!element_cmp(tmp1, tmp2))
    {
        cout << "Combined signature verifies!" << endl;
    }    

    // 步骤3：使用STEAD方案的密钥生成方式（与加密时一致）
    // 计算文件哈希（与加密时相同）
    element_t fileHash;
    element_init_G1(fileHash, pairing);
    computeFileHash("../testfile.txt", fileHash);

    // 加载去重私钥
    element_t dedup_secret;
    element_init_Zr(dedup_secret, pairing);
    load_keyi_from_file(dedup_secret, "../Store/dedup_secret.bin");

    // 生成密钥材料（与加密时相同）
    element_t keyMaterial;
    element_init_G1(keyMaterial, pairing);
    element_pow_zn(keyMaterial, fileHash, dedup_secret);

    // 转换为AES密钥（与加密时相同）
    char keyStr[1024];
    element_snprint(keyStr, sizeof(keyStr), keyMaterial);
    CryptoPP::byte ek_aes[16];
    CryptoPP::StringSource(keyStr, true, new CryptoPP::HexDecoder(new CryptoPP::ArraySink(ek_aes, 16)));

    // 步骤4：解密
    CryptoPP::byte iv[16];
    CryptoPP::FileSource fileSource("../Store/iv.bin", true, new CryptoPP::ArraySink(iv, sizeof(iv)));

    string plain;
    aes_CBC_Dec(cipher, ek_aes, iv, plain);
    cout << "The recovered plain is: " << plain << endl;

    // 步骤5：验证tau标签（抗颠覆验证）
    element_t computed_tau;
    element_init_Zr(computed_tau, pairing);
    element_from_hash(computed_tau, (void*)cipher.c_str(), cipher.size());
    
    if (!element_cmp(tau, computed_tau)) {
        cout << "✓ Anti-subversion check passed. Data integrity verified." << endl;
    } else {
        cout << "❌ Anti-subversion check failed. Data may be tampered!" << endl;
    }

    // 清理资源
    element_clear(fileHash);
    element_clear(dedup_secret);
    element_clear(keyMaterial);
    element_clear(R);
    element_clear(tau);
    element_clear(beta);
    element_clear(beta_inverse);
    element_clear(h_2);
    element_clear(blind_pw);
    element_clear(sum);
    element_clear(sigma);
    element_clear(user_public_key);
    element_clear(tmp1);
    element_clear(tmp2);
    element_clear(computed_tau);
    for (int i = 1; i <= t; i++) {
        element_clear(shares[i]);
        element_clear(sigma_eta[i]);
        element_clear(shared_public_key[i]);
    }
}