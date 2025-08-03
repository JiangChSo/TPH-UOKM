#pragma once

#include <cryptopp/integer.h>
#include <pbc/pbc.h>
#include <string>  // 新增：支持文件路径参数

using namespace std;
using namespace CryptoPP;

void paramSetup();

void save_key_to_file(element_t key, const char *filename);
void save_keys_to_file(element_t *keys, const char *filename);

void load_keys_from_file(element_t *keys, const char *filename);
void load_keyi_from_file(element_t& key, const char *filename);

void secretRecover(element_t& recover_secret, element_t share[]);
void genLagrange(element_t lagrange[]);
void secretShare(element_t &secret, element_t shares[], element_t coeff[]);

void saveDataToBinFile(element_t R, element_t tau, const string &cipher, const char *fileName);
bool loadDataFromBinFile(element_t &R, element_t &tau, string &cipher, const char *fileName);

// AES_CBC encryption operation
void aes_CBC_Enc(const string &plain, const CryptoPP::byte *key, const CryptoPP::byte *iv, string &cipher);

// AES_CBC decryption operation
void aes_CBC_Dec(const string &cipher, const CryptoPP::byte *key, const CryptoPP::byte *iv, string &plain);

// 新增：去重相关函数声明
// 初始化去重索引表（创建空文件存储文件哈希与密文映射）
void initDedupIndex();
// 计算文件内容的哈希值（转换为椭圆曲线群元素，用于去重标识）
void computeFileHash(const string& filePath, element_t& hashOut);

// 新增：阶段2需用到的去重索引操作函数
// 检查文件哈希是否已在去重索引中（返回true表示已存在，实现去重）
bool checkDedupIndex(element_t& fileHash);
// 更新去重索引，添加文件哈希与密文标识的映射
void updateDedupIndex(element_t& fileHash, const string& cipherId);

// 新增：授权用户公钥列表读写函数声明
// 保存授权用户公钥列表（count为用户数量）
void save_authorized_pubs(element_t* pubs, int count, const char* filename);
// 加载授权用户公钥列表（count为用户数量）
void load_authorized_pubs(element_t* pubs, int count, const char* filename);

// 存储多个用户的共享密钥分片（用于数据共享）
void save_authorized_shares(element_t* shares, int count, const char* filename);
// 加载指定用户的共享密钥分片
void load_authorized_shares(element_t* shares, int count, const char* filename);