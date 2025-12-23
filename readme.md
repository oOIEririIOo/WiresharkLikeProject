## 🛠️ 环境依赖

- **编译器**: [Visual Studio 2022](https://visualstudio.microsoft.com/zh-hans/vs/) (需安装 "C++ 桌面开发")。
- **驱动程序**: [Npcap](https://nmap.org/npcap/) (Windows 抓包必备驱动)。
- **开发 SDK**: [Npcap SDK](https://www.google.com/search?q=https://nmap.org/npcap/%23download)。
  - **重要**: 请确保 `npcapSdk` 文件夹位于项目根目录，与源码文件夹平级。

------

## 🚀 快速编译与运行

本项目配置了自动化脚本 `run.bat`，可实现一键编译环境加载、资源同步及管理员权限启动。

1. **准备工作**: 确保目录结构如下：

   Plaintext

   ```
   WiresharkLike/
   ├── npcapSdk/            # Npcap SDK 目录
   ├── run.bat              # 自动化脚本
   └── WiresharkLike/       # 源码目录
       ├── main.cpp
       ├── main.exe         # 运行后生成
       ├── index.html       # 运行后自动同步
       └── frontend/        # 前端资源
           └── index.html
   ```

2. **启动程序**: 双击根目录下的 **`run.bat`**。

   - 脚本会自动从 `frontend/` 目录同步最新的 `index.html` 到执行目录。
   - 脚本会自动调用 MSVC 编译器生成 `main.exe`。
   - 脚本会自动以 **管理员身份** 启动程序（抓包驱动必需权限）。

3. **访问界面**: 打开浏览器访问：[http://localhost:8080](https://www.google.com/search?q=http://localhost:8080)

------

## 📖 操作说明

1. **网卡选择**: 在页面顶部下拉框选择正确的网络接口。
2. **过滤器**: 输入 BPF 过滤表达式（如 `icmp` 或 `tcp port 443`），点击 **开始**。
3. **查看详情**: 点击报文列表中的任意行，下方将展示该报文的详细分层解析。
4. **保存捕获**: 点击 **保存** 按钮，后端会将当前缓冲区内的报文导出为 `captured_时间戳.pcap` 文件。