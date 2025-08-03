
#pragma once
#include <string>
#include <iostream>

using namespace std;
// 原声明：void Encryption(char* pw);
// 新声明：支持传入待外包文件路径
void Encryption(char* pw, const std::string& filePath);