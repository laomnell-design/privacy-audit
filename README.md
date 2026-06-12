# 🔍 本地隐私审计工具 (Local Privacy Audit Tool)

## 概述
一个完全离线的秘密扫描工具，用于检测本地代码中意外泄露的敏感信息，包括：
- AWS 密钥
- GitHub Token
- API 密钥
- 数据库连接字符串
- JWT/Bearer Token
- 密码
- 以及 20+ 种其他敏感模式

## 🛡️ 安全性（为什么它是安全的）
- **100% 离线**: 不连接任何外部服务或 API
- **不上传数据**: 所有扫描在本地内存中完成
- **不存储数据**: 扫描结果仅输出到终端或本地 JSON 文件
- **无网络请求**: 代码中没有任何网络相关调用
- **无云端依赖**: 不需要任何账号或注册

## 📦 安装
无需安装！仅需 Python 3.6+（标准库）：
```bash
# 直接运行，无需 pip install
python audit.py
```

## 🚀 使用方法
```bash
# 扫描当前目录
python audit.py

# 扫描特定目录
python audit.py /path/to/project

# 扫描单个文件
python audit.py /path/to/file.py

# 输出为 JSON 格式
python audit.py --format json
```

## 📊 输出示例
```
============================================================
🔍 PRIVACY AUDIT REPORT
============================================================
📅 Scan Date:   2026-06-12 10:30:00
⏱️  Duration:    0.23s
📁 Target:       /Users/me/project
📄 Files Scanned: 42
📝 Lines Scanned: 3150
------------------------------------------------------------
⚠️  Found 3 potential issue(s):

  1. 🔴 [CRITICAL ] Private Key Block
     📍 ./config/key.pem:1
     🔎 -----BEGIN PRIVATE KEY-----

  2. 🟠 [HIGH     ] AWS Access Key ID
     📍 ./src/aws_config.py:15
     🔎 AKIAIOSFODNN7EXAMPLE

  3. 🟡 [INFO     ] Known Secret File
     📍 .env:1
     🔎 .env

------------------------------------------------------------
💡 RECOMMENDATIONS:
   • Use environment variables (.env files) instead of hardcoded values
   • Add .env to your .gitignore file
   • Use a secrets manager (e.g., AWS Secrets Manager)
   • Rotate any exposed credentials immediately
============================================================
```

## ⚠️ 退出码
- `0`: 未发现问题
- `2`: 发现问题（适合 CI/CD 集成，失败时阻止合并）
