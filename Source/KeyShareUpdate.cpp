#include "PublicParam.h"
#include "KeyShareUpdate.h"

#include <iostream>
#include <fstream>
using namespace std;

extern pairing_t pairing;
extern element_t P;
extern int t, n;

void KeyShareUpdate(char *pw, char *id)
{
    cout << "***********************************KeyShareUpdate Phase*********************************" << endl;

    int m = 1; // Number of the user.

    element_t b[t][n + 1];
    element_t c[m + 1][t][n + 1];

    for (int i = 1; i <= t - 1; i++)
    {
        for (int j = 1; j <= n; j++)
        {
            element_init_Zr(b[i][j], pairing);
            element_random(b[i][j]);
        }
    }

    for (int i = 1; i <= m; i++)
    {
        for (int j = 1; j <= t - 1; j++)
        {
            for (int k = 1; k <= n; k++)
            {
                element_init_Zr(c[i][j][k], pairing);
                element_random(c[i][j][k]);
            }
        }
    }

    // Compute r
    element_t r[n + 1][n + 1];
    for (int j = 1; j <= n; ++j)
    {
        for (int i = 1; i <= n; i++)
        {
            element_init_Zr(r[j][i], pairing);

            for (int k = 1; k <= t - 1; k++)
            {
                element_t jj, tt;
                element_init_Zr(jj, pairing);
                element_init_Zr(tt, pairing);
                element_set_si(jj, j);
                element_set_si(tt, k);

                element_t power;
                element_init_Zr(power, pairing);
                element_pow_zn(power, jj, tt);

                element_t item;
                element_init_Zr(item, pairing);
                element_mul(item, b[k][i], power);
                element_add(r[j][i], r[j][i], item);
            }
        }
    }

    // Compute z
    element_t z[m + 1][n + 1][n + 1];
    for (int eta = 1; eta <= m; eta++)
    {
        for (int j = 1; j <= n; j++)
        {
            for (int i = 1; i <= n; i++)
            {
                element_init_Zr(z[eta][j][i], pairing);

                for (int k = 1; k <= t - 1; k++)
                {
                    element_t jj, tt;
                    element_init_Zr(jj, pairing);
                    element_init_Zr(tt, pairing);
                    element_set_si(jj, j);
                    element_set_si(tt, k);

                    element_t power;
                    element_init_Zr(power, pairing);
                    element_pow_zn(power, jj, tt);

                    element_t item;
                    element_init_Zr(item, pairing);
                    element_mul(item, c[eta][k][i], power);

                    element_add(z[eta][j][i], z[eta][j][i], item);
                }
            }
        }
    }

    element_t id_hash;
    element_init_G1(id_hash, pairing);
    element_from_hash(id_hash, id, strlen(id));

    element_t C[n + 1][n + 1];
    for (int j = 1; j <= n; j++)
    {
        for (int i = 1; i <= n; i++)
        {
            element_init_G1(C[j][i], pairing);

            element_t r_mul_P;
            element_init_G1(r_mul_P, pairing);
            element_pow_zn(r_mul_P, P, r[j][i]);

            element_set(C[j][i], r_mul_P);

            for (int eta = 1; eta <= m; eta++)
            {
                element_t item;
                element_init_G1(item, pairing);
                element_pow_zn(item, id_hash, z[eta][j][i]);

                element_mul(C[j][i], C[j][i], item);
            }
        }
    }

    // 恢复：主用户密钥分片更新逻辑
    element_t shares[n + 1];
    for (int i = 1; i <= n; i++)
    {
        element_init_Zr(shares[i], pairing);
    }
    load_keys_from_file(shares, "../Store/shared_secret_key.bin"); // 加载现有主分片

    element_t new_share[m + 1][n + 1];
    element_t new_share_public_key[m + 1][n + 1];
    for (int eta = 1; eta <= m; eta++)
    {
        for (int i = 1; i <= n; i++)
        {
            element_init_Zr(new_share[eta][i], pairing);
            element_set(new_share[eta][i], shares[i]); // 基于原分片初始化新分片
            element_init_G1(new_share_public_key[eta][i], pairing);

            // 用z数组更新主分片（与授权分片更新逻辑一致）
            for (int j = 1; j <= n; j++)
            {
                element_add(new_share[eta][i], new_share[eta][i], z[eta][i][j]);
            }

            // 计算新分片的公钥（用于验证）
            element_pow_zn(new_share_public_key[eta][i], P, new_share[eta][i]);
        }
    }

    // 新增：更新被授权用户的共享分片
    string auth_share_path = "../Store/shared_share_" + string(id) + ".bin";
    element_t auth_shares[t + 1];
    for (int i = 1; i <= t; i++)
    {
        element_init_Zr(auth_shares[i], pairing);
    }

    // 检查授权分片文件是否存在
    ifstream file(auth_share_path.c_str());
    if (file.good())
    {
        file.close();
        load_authorized_shares(auth_shares, t, auth_share_path.c_str()); // 加载原授权分片

        // 用z值更新授权分片（m=1与函数开头一致）
        for (int i = 1; i <= t; i++)
        {
            for (int j = 1; j <= n; j++)
            {
                element_add(auth_shares[i], auth_shares[i], z[1][i][j]);
            }
        }
        save_authorized_shares(auth_shares, t, auth_share_path.c_str()); // 保存更新后授权分片
        cout << "Updated authorized shares for " << id << endl;
    }
    else
    {
        file.close();
        cout << "No authorized shares found for " << id << ", skip update." << endl;
    }

    // 内存清理
    for (int i = 1; i <= n; i++)
    {
        element_clear(shares[i]);
        for (int eta = 1; eta <= m; eta++)
        {
            element_clear(new_share[eta][i]);
            element_clear(new_share_public_key[eta][i]);
        }
    }
    for (int i = 1; i <= t - 1; i++)
    {
        for (int j = 1; j <= n; j++)
        {
            element_clear(b[i][j]);
        }
    }
    for (int i = 1; i <= m; i++)
    {
        for (int j = 1; j <= t - 1; j++)
        {
            for (int k = 1; k <= n; k++)
            {
                element_clear(c[i][j][k]);
            }
        }
    }
    for (int j = 1; j <= n; j++)
    {
        for (int i = 1; i <= n; i++)
        {
            element_clear(r[j][i]);
            element_clear(C[j][i]);
        }
    }
    for (int eta = 1; eta <= m; eta++)
    {
        for (int j = 1; j <= n; j++)
        {
            for (int i = 1; i <= n; i++)
            {
                element_clear(z[eta][j][i]);
            }
        }
    }
    element_clear(id_hash);
    for (int i = 1; i <= t; i++)
    {
        element_clear(auth_shares[i]);
    }
}