#include "PublicParam.h"
#include "Encryption.h"
#include "Decryption.h"
#include "KeyServerUpdate.h"
#include "KeyShareUpdate.h"
#include "PasswordUpdate.h"
#include "KeyGen.h"
#include "DataAccess.h" // 引入新增头文件
#include "DataShare.h" // 引入数据共享头文件
#include <iostream>
#include <chrono>

using namespace std;

int main()
{
    char id[] = "Jean Valjean";
    char pw[] = "f4520tommy";
    char pw_new[] = "newpassword";
    string filePath = "../testfile.txt"; // 待外包的文件路径
    // Set the system parameter
    paramSetup();

    // Key generation
    KeyGen(pw);

    // Data encryption
    Encryption(pw, filePath);

    // Data decryption
    Decryption(pw);

    //Key Share Update
    KeyShareUpdate(pw, id);

    // Key Server update    
    KeyServerUpdate(pw);

    // Password update
    PasswordUpdate(pw, pw_new);

    // Phase 3: 数据访问测试（原始用户访问自己的数据）
    cout << "\n=== Phase 3: 数据访问 ===" << endl;
    char user_id[] = "Jean Valjean";
    char user_pw[] = "f4520tommy";
    DataAccess(user_id, user_pw, "../Store/CS_store.bin"); // 原始用户访问自己的数据

    // Phase 4: 数据共享测试
    cout << "\n=== Phase 4: 数据共享 ===" << endl;
    const char* authorized_users[] = {"Cosette", "Marius"}; // 被授权用户ID列表
    int auth_count = 2; // 授权用户数量
    
    // 场景2测试：数据已外包情况下的数据共享
    cout << "\n--- 场景2: 数据已外包情况下的数据共享 ---" << endl;
    DataShare(id, pw, (char**)authorized_users, auth_count, "../Store/CS_store.bin");
    
    // 场景1测试：数据未外包情况下的数据共享
    cout << "\n--- 场景1: 数据未外包情况下的数据共享 ---" << endl;
    DataShare(id, pw, (char**)authorized_users, auth_count, nullptr); // 传入nullptr表示数据未外包

    return 0;
}