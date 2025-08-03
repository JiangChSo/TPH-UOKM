#pragma once
#include "PublicParam.h"

// 数据共享函数：原用户ID、原用户密码、被授权用户ID列表、密文路径
// 参数：original_id（原用户ID）、original_pw（原用户密码）、authorized_ids（被授权用户ID数组）、auth_count（授权用户数量）、cipher_path（密文存储路径）
void DataShare(char* original_id, char* original_pw, char** authorized_ids, int auth_count, const char* cipher_path);