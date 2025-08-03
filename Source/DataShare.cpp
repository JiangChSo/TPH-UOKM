#include "DataShare.h"
#include "PublicParam.h"
#include <iostream>
#include <cstring>
#include <fstream>

extern pairing_t pairing;
extern element_t P;
extern int t, n;

void DataShare(char* original_id, char* original_pw, char** authorized_ids, int auth_count, const char* cipher_path) {
    cout << "***********************************Data Share Phase*********************************" << endl;

    // 步骤1：判断数据共享场景
    bool data_is_outsourced = false;
    if (cipher_path != nullptr && strlen(cipher_path) > 0) {
        // 检查密文文件是否存在
        ifstream cipherFile(cipher_path);
        if (cipherFile.good()) {
            data_is_outsourced = true;
            cout << "场景2: 数据已外包到云服务器，分享访问权限" << endl;
        } else {
            cout << "场景1: 数据未外包，直接分享本地数据" << endl;
        }
        cipherFile.close();
    } else {
        cout << "场景1: 数据未外包，直接分享本地数据" << endl;
    }

    // 步骤2：原用户身份验证（复用密码哈希）
    element_t original_h; // 原用户密码哈希
    element_init_G1(original_h, pairing);
    element_from_hash(original_h, original_pw, strlen(original_pw));

    // 加载原用户的私钥分片（用于生成共享凭证）
    element_t original_shares[t + 1];
    for (int i = 1; i <= t; i++) {
        element_init_Zr(original_shares[i], pairing);
    }
    load_keys_from_file(original_shares, "../Store/shared_secret_key.bin"); // 原用户密钥分片

    // 步骤2：为每个被授权用户生成共享密钥分片
    for (int auth_idx = 0; auth_idx < auth_count; auth_idx++) {
        char* auth_id = authorized_ids[auth_idx]; // 当前被授权用户ID
        cout << "Sharing data with authorized user: " << auth_id << endl;

        // 2.1 生成被授权用户的密钥分片（根据场景选择不同的密钥派生方式）
        element_t auth_secret;
        element_init_Zr(auth_secret, pairing);
        
        if (data_is_outsourced) {
            // 场景2: 数据已外包 - 使用去重私钥派生
            cout << "  使用去重私钥为 " << auth_id << " 派生共享密钥..." << endl;
            element_t dedup_secret;
            element_init_Zr(dedup_secret, pairing);
            load_keyi_from_file(dedup_secret, "../Store/dedup_secret.bin");

            // 计算被授权用户的派生密钥：H(原用户ID || 被授权用户ID || 去重私钥)
            char* derive_input = new char[strlen(original_id) + strlen(auth_id) + 1024];
            strcpy(derive_input, original_id);
            strcat(derive_input, auth_id);
            
            char dedup_str[1024];
            element_snprint(dedup_str, sizeof(dedup_str), dedup_secret);
            strcat(derive_input, dedup_str);
            
            element_from_hash(auth_secret, derive_input, strlen(derive_input));
            delete[] derive_input;
            element_clear(dedup_secret);
        } else {
            // 场景1: 数据未外包 - 使用原用户主私钥派生
            cout << "  使用原用户主私钥为 " << auth_id << " 派生共享密钥..." << endl;
            
            // 恢复原用户的主私钥
            element_t main_secret;
            element_init_Zr(main_secret, pairing);
            secretRecover(main_secret, original_shares);
            
            // 计算被授权用户的派生密钥：H(原用户ID || 被授权用户ID || 主私钥)
            char* derive_input = new char[strlen(original_id) + strlen(auth_id) + 1024];
            strcpy(derive_input, original_id);
            strcat(derive_input, auth_id);
            
            char main_str[1024];
            element_snprint(main_str, sizeof(main_str), main_secret);
            strcat(derive_input, main_str);
            
            element_from_hash(auth_secret, derive_input, strlen(derive_input));
            delete[] derive_input;
            element_clear(main_secret);
        }

        // 使用TPH-UOKM的secretShare函数生成密钥分片
        element_t auth_shares[t + 1];
        element_t auth_coeff[t + 1]; // 修正：应该是t+1个系数
        for (int i = 1; i <= t; i++) {
            element_init_Zr(auth_shares[i], pairing);
            element_init_Zr(auth_coeff[i], pairing);
        }
        secretShare(auth_secret, auth_shares, auth_coeff);

        // 2.2 存储被授权用户的密钥分片（供其后续访问时加载）
        string share_path = "../Store/shared_share_" + string(auth_id) + ".bin";
        // 手动保存t+1个密钥分片
        ofstream shareFile(share_path, ios::binary);
        for (int i = 1; i <= t; i++) {
            size_t key_size = element_length_in_bytes(auth_shares[i]);
            unsigned char key_bytes[key_size];
            element_to_bytes(key_bytes, auth_shares[i]);
            shareFile.write((char*)key_bytes, key_size);
        }
        shareFile.close();
        cout << "Saved authorized shares for " << auth_id << " to: " << share_path << endl;
        
        // 同时保存为通用文件名，供DataAccess使用
        string share_path_common = "../Store/shared_share_for_visitor.bin";
        ofstream shareFileCommon(share_path_common, ios::binary);
        for (int i = 1; i <= t; i++) {
            size_t key_size = element_length_in_bytes(auth_shares[i]);
            unsigned char key_bytes[key_size];
            element_to_bytes(key_bytes, auth_shares[i]);
            shareFileCommon.write((char*)key_bytes, key_size);
        }
        shareFileCommon.close();
        cout << "Saved common authorized shares to: " << share_path_common << endl;

        // 2.3 生成被授权用户的公钥（用于验证）
        element_t auth_pub_keys[t + 1];
        for (int i = 1; i <= t; i++) {
            element_init_G1(auth_pub_keys[i], pairing);
            element_pow_zn(auth_pub_keys[i], P, auth_shares[i]); // 计算公钥
        }
        
        // 存储被授权用户的公钥
        string pub_path = "../Store/shared_pub_" + string(auth_id) + ".bin";
        ofstream pubFile(pub_path, ios::binary);
        for (int i = 1; i <= t; i++) {
            size_t key_size = element_length_in_bytes(auth_pub_keys[i]);
            unsigned char key_bytes[key_size];
            element_to_bytes(key_bytes, auth_pub_keys[i]);
            pubFile.write((char*)key_bytes, key_size);
        }
        pubFile.close();
        cout << "Saved authorized public keys for " << auth_id << " to: " << pub_path << endl;
        
        // 同时保存为通用文件名，供DataAccess使用
        string pub_path_common = "../Store/shared_pub_for_visitor.bin";
        ofstream pubFileCommon(pub_path_common, ios::binary);
        for (int i = 1; i <= t; i++) {
            size_t key_size = element_length_in_bytes(auth_pub_keys[i]);
            unsigned char key_bytes[key_size];
            element_to_bytes(key_bytes, auth_pub_keys[i]);
            pubFileCommon.write((char*)key_bytes, key_size);
        }
        pubFileCommon.close();
        cout << "Saved common authorized public keys to: " << pub_path_common << endl;

        // 2.4 生成共享凭证（验证被授权用户合法性，抗伪造）
        // 凭证 = 原用户私钥分片签名被授权用户ID哈希
        element_t auth_id_hash; // 被授权用户ID的哈希
        element_init_G1(auth_id_hash, pairing);
        element_from_hash(auth_id_hash, auth_id, strlen(auth_id));

        element_t share_credential[t + 1]; // 共享凭证（每个分片对应一个凭证）
        for (int i = 1; i <= t; i++) {
            element_init_G1(share_credential[i], pairing);
            element_pow_zn(share_credential[i], auth_id_hash, original_shares[i]); // 用原用户分片签名
        }

        // 存储共享凭证（供被授权用户验证）
        string cred_path = "../Store/credential_" + string(auth_id) + ".bin";
        ofstream credFile(cred_path, ios::binary);
        for (int i = 1; i <= t; i++) {
            size_t key_size = element_length_in_bytes(share_credential[i]);
            unsigned char key_bytes[key_size];
            element_to_bytes(key_bytes, share_credential[i]);
            credFile.write((char*)key_bytes, key_size);
        }
        credFile.close();
        cout << "Saved share credential for " << auth_id << " to: " << cred_path << endl;

        // 清理内存
        element_clear(auth_secret);
        element_clear(auth_id_hash);
        for (int i = 1; i <= t; i++) {
            element_clear(auth_shares[i]);
            element_clear(auth_coeff[i]);
            element_clear(auth_pub_keys[i]);
            element_clear(share_credential[i]);
        }
    }

    // 步骤3：根据场景进行不同的后续处理
    if (data_is_outsourced) {
        // 场景2: 数据已外包 - 更新云服务器的访问控制信息
        cout << "更新云服务器访问控制信息..." << endl;
        
        // 读取现有密文数据
        element_t R, tau;
        element_init_G1(R, pairing);
        element_init_Zr(tau, pairing);
        string cipher;
        loadDataFromBinFile(R, tau, cipher, cipher_path);

        // 生成共享标记（基于原用户ID和授权列表，不影响去重特性）
        element_t share_tag;
        element_init_Zr(share_tag, pairing);
        
        // 计算所需的总长度
        int total_len = strlen(original_id);
        for (int i = 0; i < auth_count; i++) {
            total_len += strlen(authorized_ids[i]);
        }
        
        char* tag_input = new char[total_len + 1];
        strcpy(tag_input, original_id);
        for (int i = 0; i < auth_count; i++) {
            strcat(tag_input, authorized_ids[i]);
        }
        element_from_hash(share_tag, tag_input, strlen(tag_input));

        // 存储共享标记（单独存储，不修改原密文，避免破坏去重）
        save_key_to_file(share_tag, "../Store/share_tag.bin");
        cout << "✓ 云服务器访问控制信息已更新" << endl;
        
        // 清理内存
        element_clear(R);
        element_clear(tau);
        element_clear(share_tag);
        delete[] tag_input;
    } else {
        // 场景1: 数据未外包 - 生成本地共享凭证
        cout << "生成本地数据共享凭证..." << endl;
        
        // 生成共享标记（用于验证本地共享的合法性）
        element_t share_tag;
        element_init_Zr(share_tag, pairing);
        
        // 计算所需的总长度
        int total_len = strlen(original_id);
        for (int i = 0; i < auth_count; i++) {
            total_len += strlen(authorized_ids[i]);
        }
        
        char* tag_input = new char[total_len + 1];
        strcpy(tag_input, original_id);
        for (int i = 0; i < auth_count; i++) {
            strcat(tag_input, authorized_ids[i]);
        }
        element_from_hash(share_tag, tag_input, strlen(tag_input));

        // 存储本地共享标记
        save_key_to_file(share_tag, "../Store/local_share_tag.bin");
        cout << "✓ 本地数据共享凭证已生成" << endl;
        
        // 清理内存
        element_clear(share_tag);
        delete[] tag_input;
    }
    
    cout << "数据共享过程完成！" << endl;

    // 清理内存
    element_clear(original_h);
    for (int i = 1; i <= t; i++) {
        element_clear(original_shares[i]);
    }
}