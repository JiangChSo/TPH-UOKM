#include "DataAccess.h"
#include "PublicParam.h"
#include <iostream>
#include <cstring>
#include <cryptopp/files.h>
#include <cryptopp/hex.h>

extern pairing_t pairing;
extern element_t P;
extern int t, n;

void DataAccess(char* user_id, char* user_pw, const char* cipher_file_path) {
    cout << "***********************************Data Access Phase*********************************" << endl;
    cout << "原始用户数据访问模式 - 用户: " << user_id << endl;

    // 步骤1：用户U恢复其密码衍生的公私钥对
    cout << "恢复用户密码衍生的公私钥对..." << endl;
    
    // 计算用户密码哈希
    element_t h_2;
    element_init_G1(h_2, pairing);
    element_from_hash(h_2, user_pw, strlen(user_pw));

    // 加载用户私钥分片
    element_t shares[t + 1];
    for (int i = 1; i <= t; i++) {
        element_init_Zr(shares[i], pairing);
    }
    load_keys_from_file(shares, "../Store/shared_secret_key.bin");

    // 加载用户公钥
    element_t user_public_key;
    element_init_G1(user_public_key, pairing);
    load_keyi_from_file(user_public_key, "../Store/user_public_key.bin");

    cout << "✓ 密码衍生的公私钥对恢复完成" << endl;

    // 步骤2：用户U向CS进行身份认证
    cout << "向云服务器进行身份认证..." << endl;
    
    // 使用盲化密码进行身份验证（复用Decryption中的验证逻辑）
    element_t beta;
    element_init_Zr(beta, pairing);
    element_random(beta);

    element_t beta_inverse;
    element_init_Zr(beta_inverse, pairing);
    element_invert(beta_inverse, beta);

    element_t blind_pw;
    element_init_G1(blind_pw, pairing);
    element_pow_zn(blind_pw, h_2, beta);

    element_t sigma_eta[t + 1];
    for (int i = 1; i <= t; i++) {
        element_init_G1(sigma_eta[i], pairing);
        element_pow_zn(sigma_eta[i], blind_pw, shares[i]);
    }

    element_t shared_public_key[t + 1];
    for (int i = 1; i <= t; i++) {
        element_init_G1(shared_public_key[i], pairing);
    }
    load_keys_from_file(shared_public_key, "../Store/shared_public_key.bin");

    // 验证每个密钥服务器的签名
    for (int i = 1; i <= t; i++) {
        element_t tmp1, tmp2;
        element_init_GT(tmp1, pairing);
        element_init_GT(tmp2, pairing);
        pairing_apply(tmp1, sigma_eta[i], P, pairing);
        pairing_apply(tmp2, blind_pw, shared_public_key[i], pairing);
        if (element_cmp(tmp1, tmp2)) {
            cout << "❌ 密钥服务器 " << i << " 身份认证失败" << endl;
            return;
        }
    }

    // 恢复用户签名
    element_t sum;
    element_init_G1(sum, pairing);
    secretRecover(sum, sigma_eta);

    element_t sigma;
    element_init_G1(sigma, pairing);
    element_pow_zn(sigma, sum, beta_inverse);

    // 验证用户身份
    element_t tmp1, tmp2;
    element_init_GT(tmp1, pairing);
    element_init_GT(tmp2, pairing);
    pairing_apply(tmp1, sigma, P, pairing);
    pairing_apply(tmp2, h_2, user_public_key, pairing);

    if (!element_cmp(tmp1, tmp2)) {
        cout << "✓ 用户身份认证成功" << endl;
    } else {
        cout << "❌ 用户身份认证失败" << endl;
        return;
    }

    // 步骤3：如果认证通过，U可以下载密文三元组
    cout << "身份认证通过，从云服务器下载密文三元组..." << endl;
    element_t R, tau;
    element_init_G1(R, pairing);
    element_init_Zr(tau, pairing);
    string cipher;

    if (!loadDataFromBinFile(R, tau, cipher, cipher_file_path)) {
        cerr << "❌ 无法从云服务器下载密文数据" << endl;
        return;
    }
    cout << "✓ 成功下载密文三元组" << endl;

    // 步骤4：解密数据
    cout << "开始解密数据..." << endl;
    
    // 计算文件哈希和密钥（与Encryption一致）
    element_t fileHash;
    element_init_G1(fileHash, pairing);
    computeFileHash("../testfile.txt", fileHash);

    element_t dedup_secret;
    element_init_Zr(dedup_secret, pairing);
    load_keyi_from_file(dedup_secret, "../Store/dedup_secret.bin");

    element_t keyMaterial;
    element_init_G1(keyMaterial, pairing);
    element_pow_zn(keyMaterial, fileHash, dedup_secret);

    char keyStr[1024];
    element_snprint(keyStr, sizeof(keyStr), keyMaterial);
    CryptoPP::byte ek_aes[16];
    CryptoPP::StringSource(keyStr, true, new CryptoPP::HexDecoder(new CryptoPP::ArraySink(ek_aes, 16)));

    CryptoPP::byte iv[16];
    CryptoPP::FileSource("../Store/iv.bin", true, new CryptoPP::ArraySink(iv, sizeof(iv)));

    string plain;
    aes_CBC_Dec(cipher, ek_aes, iv, plain);

    // 验证tau标签（抗颠覆验证）
    element_t computed_tau;
    element_init_Zr(computed_tau, pairing);
    element_from_hash(computed_tau, (void*)cipher.c_str(), cipher.size());
    
    if (!element_cmp(tau, computed_tau)) {
        cout << "✓ 数据完整性验证通过" << endl;
    } else {
        cout << "❌ 数据完整性验证失败，数据可能被篡改" << endl;
        return;
    }

    // 输出访问结果
    cout << "🎉 用户 " << user_id << " 成功访问自己的数据！" << endl;
    cout << "解密内容: " << plain << endl;

    // 清理内存
    element_clear(fileHash);
    element_clear(dedup_secret);
    element_clear(keyMaterial);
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

    // 清理内存
    element_clear(R);
    element_clear(tau);
}