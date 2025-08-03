#include "PublicParam.h"

#include <iostream>
#include <cstdlib>
#include <iomanip>
#include <sstream>
#include <fstream>
#include <sys/timeb.h>
#include <cryptopp/integer.h>
#include <cryptopp/sha.h>
#include <cryptopp/filters.h>
#include <cryptopp/hex.h>
#include <cryptopp/osrng.h>
#include <cryptopp/aes.h>
#include <cryptopp/ccm.h>
#include <cryptopp/cryptlib.h>
#include <cryptopp/modes.h>
#include <cryptopp/base64.h>
#include <cryptopp/files.h>
#include <pbc/pbc.h>

using namespace std;
using namespace CryptoPP;

pairing_t pairing;
element_t P;

int n = 10; // Number of key servers
int t = 6; // Threshold

// STEAD方案系统参数pp的完整定义
struct STEAD_Params {
    int n;           // 密钥服务器数量
    int t;           // 门限值
    int p;           // 素数阶
    element_t P;     // G群生成元
    // G, GT, e 通过pairing实现
    // PE: 可重随机化的公钥加密方案 (通过element_mul实现)
    // SE: 一次性对称加密方案 (通过AES-CBC实现)
    // H1: {0,1}* × G → {0,1}^ℓ (通过SHA-256实现)
    // H2: {0,1}* → G (通过element_from_hash实现)
    // H3: {0,1}* → {0,1}^ℓ (通过SHA-256实现)
    int rho;         // 用户在一个时间周期内可请求的最大MLE密钥次数
    int phi;         // 用户认证失败的最大尝试次数
    int ell;         // 安全参数ℓ
};

// 全局系统参数
STEAD_Params stead_params;

// System Initialization
// 系统参数初始化（扩展：添加去重索引初始化）

void paramSetup()
{
    cout << "*********************************Parameter Setup************************************" << endl;
    cout << "STEAD方案Setup阶段：生成系统参数pp" << endl;
    
    // 步骤1：设置安全参数ℓ
    stead_params.ell = 256; // 安全参数ℓ = 256位
    stead_params.rho = 1000; // 用户在一个时间周期内可请求的最大MLE密钥次数
    stead_params.phi = 5;    // 用户认证失败的最大尝试次数
    stead_params.n = n;      // 密钥服务器数量
    stead_params.t = t;      // 门限值
    
    cout << "安全参数设置：" << endl;
    cout << "  ℓ = " << stead_params.ell << " (安全参数)" << endl;
    cout << "  n = " << stead_params.n << " (密钥服务器数量)" << endl;
    cout << "  t = " << stead_params.t << " (门限值)" << endl;
    cout << "  ρ = " << stead_params.rho << " (最大MLE密钥请求次数)" << endl;
    cout << "  φ = " << stead_params.phi << " (最大认证失败次数)" << endl;
    
    // 步骤2：初始化双线性对（G, GT, e）
    char param[1024];
    size_t count = fread(param, 1, 1024, stdin);
    if (!count)
        pbc_die("input error");

    // Initialize pairing: e : G × G → GT
    pairing_init_set_buf(pairing, param, count);
    cout << "✓ 双线性对e : G × G → GT 初始化完成" << endl;

    // 步骤3：初始化G群生成元P
    element_init_G1(P, pairing);
    element_random(P);
    element_init_G1(stead_params.P, pairing);
    element_set(stead_params.P, P);
    cout << "✓ G群生成元P初始化完成" << endl;
    
    // 步骤4：初始化密码学原语
    cout << "密码学原语初始化：" << endl;
    cout << "  ✓ PE: 可重随机化的公钥加密方案 (element_mul)" << endl;
    cout << "  ✓ SE: 一次性对称加密方案 (AES-CBC)" << endl;
    cout << "  ✓ H1: {0,1}* × G → {0,1}^ℓ (SHA-256)" << endl;
    cout << "  ✓ H2: {0,1}* → G (element_from_hash)" << endl;
    cout << "  ✓ H3: {0,1}* → {0,1}^ℓ (SHA-256)" << endl;
    
    // 步骤5：初始化去重索引表
    initDedupIndex();
    
    cout << "✓ STEAD方案系统参数pp生成完成！" << endl;
}

// 新增：初始化去重索引表（创建空文件，路径与现有存储一致）
void initDedupIndex() {
    cout << "Initializing dedup index..." << endl;
    // 复用现有存储路径"../Store/"，创建空索引文件（若已存在则清空）
    ofstream indexFile("../Store/dedup_index.bin", ios::binary | ios::trunc);
    if (!indexFile.is_open()) {
        cerr << "Failed to initialize dedup index file!" << endl;
        exit(1);
    }
    indexFile.close();
    cout << "Dedup index initialized at ../Store/dedup_index.bin" << endl;
}

// 新增：计算文件哈希（复用CryptoPP的SHA-256和element_from_hash）
void computeFileHash(const string& filePath, element_t& hashOut) {
    ifstream file(filePath, ios::binary);
    if (!file.is_open()) {
        cerr << "Failed to open file for hashing: " << filePath << endl;
        exit(1);
    }

    // 复用现有CryptoPP库计算SHA-256哈希
    SHA256 sha256;
    CryptoPP::byte hashBytes[SHA256::DIGESTSIZE];
    CryptoPP::byte buffer[1024];
    while (file.read((char*)buffer, sizeof(buffer))) {
        sha256.Update(buffer, file.gcount());
    }
    sha256.Final(hashBytes);
    file.close();

    // 复用pbc库的element_from_hash将哈希值转换为G1群元素（用于去重标识）
    element_from_hash(hashOut, hashBytes, SHA256::DIGESTSIZE);
}

// 新增：检查去重索引中是否存在文件哈希
bool checkDedupIndex(element_t& fileHash) {
    cout << "Checking dedup index for file hash..." << endl;
    ifstream indexFile("../Store/dedup_index.bin", ios::binary);
    if (!indexFile.is_open()) {
        cerr << "Dedup index file not found!" << endl;
        return false; // 索引不存在视为无重复
    }

    // 读取索引中的所有哈希-密文ID对，与输入哈希比对
    element_t tempHash;
    element_init_same_as(tempHash, fileHash);
    element_set(tempHash, fileHash);
    size_t hashSize = element_length_in_bytes(tempHash);
    unsigned char currentHash[hashSize];
    string cipherId;

    while (true) {
        // 读取哈希值
        indexFile.read((char*)currentHash, hashSize);
        if (indexFile.eof()) break;

        // 读取密文ID（以空字符结尾）
        char c;
        cipherId.clear();
        while (indexFile.get(c) && c != '\0') {
            cipherId += c;
        }

        // 比对当前哈希与输入哈希
        element_t storedHash;
        element_init_same_as(storedHash, fileHash);
        element_from_bytes(storedHash, currentHash);
        if (!element_cmp(storedHash, tempHash)) {
            element_clear(storedHash);
            element_clear(tempHash);
            indexFile.close();
            return true; // 哈希存在，已去重
        }
        element_clear(storedHash);
    }

    element_clear(tempHash);
    indexFile.close();
    return false; // 哈希不存在，需新存储
}

// 新增：更新去重索引，添加哈希-密文ID映射
void updateDedupIndex(element_t& fileHash, const string& cipherId) {
    cout << "Updating dedup index with new file hash..." << endl;
    ofstream indexFile("../Store/dedup_index.bin", ios::binary | ios::app);
    if (!indexFile.is_open()) {
        cerr << "Failed to open dedup index for update!" << endl;
        return;
    }

    // 写入哈希值
    element_t tempHash;
    element_init_same_as(tempHash, fileHash);
    element_set(tempHash, fileHash);
    size_t hashSize = element_length_in_bytes(tempHash);
    unsigned char hashBytes[hashSize];
    element_to_bytes(hashBytes, tempHash);
    indexFile.write((char*)hashBytes, hashSize);

    // 写入密文ID（以空字符结尾，便于读取）
    indexFile.write(cipherId.c_str(), cipherId.size() + 1); // +1包含'\0'
    element_clear(tempHash);
    indexFile.close();
}

void save_key_to_file(element_t key, const char *filename)
{
    std::ofstream outfile(filename, std::ios::binary);
    size_t key_size = element_length_in_bytes(key);
    unsigned char key_bytes[key_size];
    element_to_bytes(key_bytes, key);
    outfile.write((char *)key_bytes, key_size);
    outfile.close();
}

void load_keys_from_file(element_t *keys, const char *filename)
{
    std::ifstream infile(filename, std::ios::binary);
    if (!infile)
    {
        cerr << "Error opening file for reading: " << filename << endl;
    }

    for (int i = 1; i <= t; i++)
    {
        size_t key_size = element_length_in_bytes(keys[i]);
        unsigned char *key_bytes = new unsigned char[key_size];
        infile.read(reinterpret_cast<char *>(key_bytes), key_size);
        element_from_bytes(keys[i], key_bytes);
        delete[] key_bytes;
    }

    infile.close();
}

void load_keyi_from_file(element_t &key, const char *filename)
{
    std::ifstream infile(filename, std::ios::binary);
    if (!infile)
    {
        cerr << "Error opening file for reading: " << filename << endl;
    }

    size_t key_size = element_length_in_bytes(key);
    unsigned char *key_bytes = new unsigned char[key_size];
    infile.read(reinterpret_cast<char *>(key_bytes), key_size);
    element_from_bytes(key, key_bytes);
    delete[] key_bytes;
}

void saveDataToBinFile(element_t R, element_t tau, const string &cipher, const char *fileName)
{
    ofstream file(fileName, ios::binary);
    if (!file.is_open())
    {
        cerr << "Error opening file for writing: " << fileName << endl;
        return;
    }

    // Write R to the file
    size_t R_size = element_length_in_bytes(R);
    unsigned char *R_bytes = new unsigned char[R_size];
    element_to_bytes(R_bytes, R);
    file.write(reinterpret_cast<const char *>(R_bytes), R_size);
    delete[] R_bytes;

    // Write tau to the file
    size_t tau_size = element_length_in_bytes(tau);
    unsigned char *tau_bytes = new unsigned char[tau_size];
    element_to_bytes(tau_bytes, tau);
    file.write(reinterpret_cast<const char *>(tau_bytes), tau_size);
    delete[] tau_bytes;

    // Write cipher to the file
    file.write(cipher.c_str(), cipher.size());

    file.close();
}

bool loadDataFromBinFile(element_t &R, element_t &tau, string &cipher, const char *fileName)
{
    ifstream file(fileName, ios::binary);
    if (!file.is_open())
    {
        cerr << "Error opening file for reading: " << fileName << endl;
        return false;
    }

    // Determine the size of R
    size_t R_size = element_length_in_bytes(R);
    unsigned char *R_bytes = new unsigned char[R_size];
    file.read(reinterpret_cast<char *>(R_bytes), R_size);

    // Determine the size of tau
    size_t tau_size = element_length_in_bytes(tau);
    unsigned char *tau_bytes = new unsigned char[tau_size];
    file.read(reinterpret_cast<char *>(tau_bytes), tau_size);

    // Read the cipher
    stringstream cipherStream;
    cipherStream << file.rdbuf();
    cipher = cipherStream.str();

    // Convert the read bytes back to elements
    element_from_bytes(R, R_bytes);
    element_from_bytes(tau, tau_bytes);

    delete[] R_bytes;
    delete[] tau_bytes;

    return true;
}

void secretShare(element_t &secret, element_t shares[], element_t coeff[])
{

    for (int i = 1; i <= n; i++)
    {
        element_init_Zr(shares[i], pairing);
        element_set(shares[i], secret);
    }

    for (int i = 1; i <= t - 1; i++)
    {
        element_init_Zr(coeff[i], pairing);
        element_random(coeff[i]);
    }

    for (int i = 1; i <= n; i++)
    {
        element_t x;
        element_init_Zr(x, pairing);
        element_set_si(x, i);

        for (int j = 1; j <= t - 1; j++)
        {
            element_t item;
            element_init_Zr(item, pairing);

            element_t power;
            element_init_Zr(power, pairing);
            element_set_si(power, j);

            element_pow_zn(item, x, power);
            element_mul(item, coeff[j], item);
            element_add(shares[i], shares[i], item);
        }

        // element_printf("share in the process is %B\n", shares[i]);
    }
}

void genLagrange(element_t lagrange[])
{
    for (int i = 1; i <= t; i++)
    {
        element_init_Zr(lagrange[i], pairing);
        element_set1(lagrange[i]);

        for (int j = 1; j <= t; j++)
        {
            if (i == j)
            {
                continue;
            }

            element_t numerator;
            element_init_Zr(numerator, pairing);
            element_set_si(numerator, j);

            element_t denominator;
            element_init_Zr(denominator, pairing);
            element_set_si(denominator, j - i);

            element_t denominator_invert;
            element_init_Zr(denominator_invert, pairing);
            element_invert(denominator_invert, denominator);

            element_t item;
            element_init_Zr(item, pairing);
            element_mul(item, numerator, denominator_invert);

            element_mul(lagrange[i], lagrange[i], item);
        }
    }
}

void secretRecover(element_t &recover_secret, element_t shares[])
{
    element_t lagrange[t + 1];

    genLagrange(lagrange);

    for (int i = 1; i <= t; i++)
    {
        element_t item;
        element_init_G1(item, pairing);
        element_pow_zn(item, shares[i], lagrange[i]);

        element_mul(recover_secret, recover_secret, item);
    }
}

void aes_CBC_Enc(const string &plain, const CryptoPP::byte *key, const CryptoPP::byte *iv, string &cipher)
{

    CBC_Mode<AES>::Encryption e;
    e.SetKeyWithIV(key, 16, iv);
    StringSource(plain, true,
                 new StreamTransformationFilter(e,
                                                new Base64Encoder(
                                                    new StringSink(cipher),
                                                    false // do not append a newline
                                                    )));

    // Pretty print cipher
    std::string encoded;
    HexEncoder encoder(new StringSink(encoded));
    encoder.Put((const CryptoPP::byte *)cipher.data(), cipher.size());
    encoder.MessageEnd();

    // cout << "plaintext: " << plain << endl;
    // cout << "cipher text: " << encoded << endl;

    // // Pretty print iv
    // encoded.clear();
    // StringSource(iv, 16, true,
    //              new HexEncoder(
    //                  new StringSink(encoded)) // HexEncoder
    // );                                        // StringSource
    // cout << "iv: " << encoded << endl;

    // // Pretty print key
    // encoded.clear();
    // StringSource(key, 16, true,
    //              new HexEncoder(
    //                  new StringSink(encoded)) // HexEncoder
    // );                                        // StringSource
    // cout << "key: " << encoded << endl;
}

void aes_CBC_Dec(const string &cipher, const CryptoPP::byte *key, const CryptoPP::byte *iv, string &plain)
{
    // // Pretty print cipher
    // std::string encoded;
    // HexEncoder encoder(new StringSink(encoded));
    // encoder.Put((const CryptoPP::byte *)cipher.data(), cipher.size());
    // encoder.MessageEnd();
    // std::cout << "cipher text: " << encoded << std::endl;

    // // Pretty print iv
    // encoded.clear();
    // StringSource(iv, 16, true,
    //              new HexEncoder(
    //                  new StringSink(encoded)) // HexEncoder
    // );                                        // StringSource
    // cout << "iv: " << encoded << endl;

    // // Pretty print key
    // encoded.clear();
    // StringSource(key, 16, true,
    //              new HexEncoder(
    //                  new StringSink(encoded)) // HexEncoder
    // );                                        // StringSource
    // cout << "key: " << encoded << endl;

    CBC_Mode<AES>::Decryption decryption;
    decryption.SetKeyWithIV(key, AES::DEFAULT_KEYLENGTH, iv);
    StringSource(cipher, true,
                 new Base64Decoder(
                     new StreamTransformationFilter(decryption,
                                                    new StringSink(plain))));
}

// PublicParam.cpp 新增函数：保存授权用户公钥列表
void save_authorized_pubs(element_t* pubs, int count, const char* filename) {
    ofstream file(filename, ios::binary);
    for (int i = 0; i < count; i++) {
        size_t pub_size = element_length_in_bytes(pubs[i]);
        unsigned char* pub_bytes = new unsigned char[pub_size];
        element_to_bytes(pub_bytes, pubs[i]);
        file.write((char*)pub_bytes, pub_size);
        delete[] pub_bytes;
    }
}

// 加载授权用户公钥列表
void load_authorized_pubs(element_t* pubs, int count, const char* filename) {
    ifstream file(filename, ios::binary);
    for (int i = 0; i < count; i++) {
        size_t pub_size = element_length_in_bytes(pubs[i]);
        unsigned char* pub_bytes = new unsigned char[pub_size];
        file.read((char*)pub_bytes, pub_size);
        element_from_bytes(pubs[i], pub_bytes);
        delete[] pub_bytes;
    }
}

// 存储被授权用户的密钥分片
void save_authorized_shares(element_t* shares, int count, const char* filename) {
    ofstream file(filename, ios::binary);
    if (!file) {
        cerr << "Failed to save authorized shares to " << filename << endl;
        return;
    }
    for (int i = 1; i <= count; i++) {
        size_t share_size = element_length_in_bytes(shares[i]);
        unsigned char* share_bytes = new unsigned char[share_size];
        element_to_bytes(share_bytes, shares[i]);
        file.write((char*)share_bytes, share_size);
        delete[] share_bytes;
    }
    file.close();
}

// 加载被授权用户的密钥分片
void load_authorized_shares(element_t* shares, int count, const char* filename) {
    ifstream file(filename, ios::binary);
    if (!file) {
        cerr << "Failed to load authorized shares from " << filename << endl;
        return;
    }
    for (int i = 1; i <= count; i++) {
        size_t share_size = element_length_in_bytes(shares[i]);
        unsigned char* share_bytes = new unsigned char[share_size];
        file.read((char*)share_bytes, share_size);
        element_from_bytes(shares[i], share_bytes);
        delete[] share_bytes;
    }
    file.close();
}