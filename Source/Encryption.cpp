#include "Encryption.h"
#include "PublicParam.h"

#include <iostream>
#include <fstream>
#include <cryptopp/files.h>
#include <cryptopp/hex.h>
#include <cryptopp/osrng.h>

using namespace std;

extern pairing_t pairing;
extern element_t P;
extern int t;

void load_key_from_file(element_t& key, const char *filename)
{
    std::ifstream infile(filename, std::ios::binary);
    infile.seekg(0, infile.end);
    size_t key_size = infile.tellg();
    infile.seekg(0, infile.beg);
    unsigned char key_bytes[key_size];
    infile.read((char *)key_bytes, key_size);
    element_from_bytes(key, key_bytes);
    infile.close();
}


// 扩展：数据外包（阶段2）核心逻辑
void Encryption(char* pw, const string& filePath)  // 新增filePath参数，指定待外包文件
{
    cout << "***********************************Data Outsourcing (STEAD Phase 2)*********************************" << endl;

    // 步骤1：计算文件哈希（去重标识）
    element_t fileHash;
    element_init_G1(fileHash, pairing);
    computeFileHash(filePath, fileHash); // 复用阶段1实现的哈希计算函数
    cout << "File hash computed for deduplication." << endl;

    // 步骤2：检查去重索引，若已存在则直接返回（实现去重）
    if (checkDedupIndex(fileHash)) {
        cout << "File already exists in server (dedup success). Skip encryption." << endl;
        element_clear(fileHash);
        return;
    }

    // 步骤3：读取文件内容（待加密明文）
    ifstream file(filePath, ios::binary);
    if (!file.is_open()) {
        cerr << "Failed to open file: " << filePath << endl;
        element_clear(fileHash);
        return;
    }
    string plain((istreambuf_iterator<char>(file)), istreambuf_iterator<char>());
    file.close();

    // 步骤4：生成MLE密钥kF（基于文件哈希的加密密钥）
    // 复用阶段1生成的去重私钥dedup_secret
    element_t dedup_secret;
    element_init_Zr(dedup_secret, pairing);
    load_keyi_from_file(dedup_secret, "../Store/dedup_secret.bin");

    // 生成MLE密钥kF：结合文件哈希和去重私钥
    element_t kF; // MLE密钥
    element_init_G1(kF, pairing);
    element_pow_zn(kF, fileHash, dedup_secret); // kF = fileHash^dedup_secret

    // 步骤5：将kF在基于口令派生的公钥PKU下加密
    cout << "将MLE密钥kF在用户公钥PKU下加密..." << endl;
    
    // 加载用户公钥PKU
    element_t PKU;
    element_init_G1(PKU, pairing);
    load_keyi_from_file(PKU, "../Store/user_public_key.bin");
    
    // 计算kF在PKU下的密文：C_kF = kF * PKU^r，其中r是随机数
    element_t r;
    element_init_Zr(r, pairing);
    element_random(r); // 随机数r
    
    element_t PKU_r;
    element_init_G1(PKU_r, pairing);
    element_pow_zn(PKU_r, PKU, r); // PKU^r
    
    element_t C_kF; // kF的密文
    element_init_G1(C_kF, pairing);
    element_mul(C_kF, kF, PKU_r); // C_kF = kF * PKU^r
    
    // 存储kF的密文和随机数r
    save_key_to_file(C_kF, "../Store/C_kF.bin");
    save_key_to_file(r, "../Store/r_kF.bin");
    cout << "✓ MLE密钥kF已加密并存储" << endl;

    // 转换为AES密钥用于文件加密
    char keyStr[1024];
    element_snprint(keyStr, sizeof(keyStr), kF);
    CryptoPP::byte ek_aes[16];
    CryptoPP::StringSource(keyStr, true, new CryptoPP::HexDecoder(new CryptoPP::ArraySink(ek_aes, 16)));

    // 步骤6：使用kF加密文件（复用现有AES-CBC加密函数）
    AutoSeededRandomPool prng;
    CryptoPP::byte iv[16];
    prng.GenerateBlock(iv, 16); // 生成IV
    string cipher;
    aes_CBC_Enc(plain, ek_aes, iv, cipher); // 复用现有加密函数
    cout << "File encrypted with AES-CBC." << endl;

    // 步骤7：生成抗颠覆验证标签（多服务器阈值验证，复用密钥分享函数）
    element_t tagSecret;
    element_init_Zr(tagSecret, pairing);
    element_random(tagSecret); // 随机生成标签密钥

    element_t tagShares[t + 1]; // 标签密钥的阈值份额（抵抗单点颠覆）
    element_t tagCoeff[t];
    secretShare(tagSecret, tagShares, tagCoeff); // 复用现有秘密分享函数

    // 步骤8：存储密文、IV、标签份额到服务器
    // 生成唯一密文ID（使用哈希值的前16个字符，避免文件名过长）
    char hashStr[1024];
    element_snprint(hashStr, sizeof(hashStr), fileHash);
    string hashPrefix = string(hashStr).substr(0, 16); // 只取前16个字符
    string cipherId = string("cipher_") + hashPrefix;

    // 存储密文数据（R为文件哈希的幂，tau为标签验证值）
    element_t R, tau;
    element_init_G1(R, pairing);
    element_pow_zn(R, fileHash, tagSecret); // R = fileHash^tagSecret
    element_init_Zr(tau, pairing);
    element_from_hash(tau, (void*)cipher.c_str(), cipher.size()); // tau = H(cipher)
    saveDataToBinFile(R, tau, cipher, ("../Store/" + cipherId).c_str()); // 复用现有存储函数
    
    // 同时保存到CS_store.bin以兼容解密函数
    saveDataToBinFile(R, tau, cipher, "../Store/CS_store.bin");

    // 存储IV和标签份额
    ofstream ivFile("../Store/" + cipherId + "_iv.bin", ios::binary);
    ivFile.write((char*)iv, 16);
    ivFile.close();
    
    // 同时保存IV到iv.bin以兼容解密函数
    ofstream ivFileCompat("../Store/iv.bin", ios::binary);
    ivFileCompat.write((char*)iv, 16);
    ivFileCompat.close();
    save_keys_to_file(tagShares, ("../Store/" + cipherId + "_tagShares.bin").c_str()); // 复用现有密钥存储函数

    // 步骤9：更新去重索引
    updateDedupIndex(fileHash, cipherId);

    // 清理资源
    element_clear(fileHash);
    element_clear(dedup_secret);
    element_clear(kF);
    element_clear(PKU);
    element_clear(r);
    element_clear(PKU_r);
    element_clear(C_kF);
    element_clear(tagSecret);
    for (int i = 1; i <= t; i++) element_clear(tagShares[i]);
    for (int i = 1; i <= t-1; i++) element_clear(tagCoeff[i]);
    element_clear(R);
    element_clear(tau);

    cout << "Data outsourcing finished (including dedup and anti-subversion tags)." << endl;
}