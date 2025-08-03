#!/bin/bash

echo "=========================================="
echo "STEAD方案验证脚本"
echo "支持文件分享的抗颠覆攻击的密文数据去重方案"
echo "=========================================="

# 检查依赖
echo "检查依赖库..."
if ! pkg-config --exists libcrypto++ && ! pkg-config --exists pbc; then
    echo "警告: 可能缺少必要的依赖库 (Crypto++ 或 PBC)"
fi

# 编译项目
echo "编译STEAD方案实现..."
cd Build
make clean
make

if [ $? -ne 0 ]; then
    echo "❌ 编译失败"
    exit 1
fi
echo "✓ 编译成功"

# 运行基本测试
echo "运行STEAD方案测试..."
./build < ../Param/a.param > ../test_output.log 2>&1

# 分析结果
echo "分析测试结果..."
if grep -q "Data outsourcing finished" ../test_output.log; then
    echo "✓ Phase 2 (数据外包): 成功"
else
    echo "❌ Phase 2 (数据外包): 失败"
fi

if grep -q "Key generation finished" ../test_output.log; then
    echo "✓ Phase 1 (初始化): 成功"
else
    echo "❌ Phase 1 (初始化): 失败"
fi

if grep -q "KeyShareUpdate Phase" ../test_output.log; then
    echo "✓ Phase 4 (数据共享): 成功"
else
    echo "❌ Phase 4 (数据共享): 失败"
fi

# 检查生成的文件
echo "检查生成的文件..."
if [ -f "../Store/dedup_index.bin" ]; then
    echo "✓ 去重索引文件已生成"
else
    echo "❌ 去重索引文件未生成"
fi

if [ -f "../Store/CS_store.bin" ]; then
    echo "✓ 密文存储文件已生成"
else
    echo "❌ 密文存储文件未生成"
fi

if [ -f "../Store/shared_secret_key.bin" ]; then
    echo "✓ 共享密钥文件已生成"
else
    echo "❌ 共享密钥文件未生成"
fi

echo "=========================================="
echo "验证完成！详细日志请查看 test_output.log"
echo "==========================================" 