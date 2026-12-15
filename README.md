# csv-rs

csv-rs crate库提供了对HYGON CSV API接口的rust实现。

CSV API根据其被调用的方式分为：
1. 在主机侧调用的Management API
2. 在虚拟机侧调用的Guest API。
3. DCU 相关的调用DCU API

其中Management API根据其功能又分为：
1. 管理CSV Platform的API
2. 启动CSV KVM虚拟机的API

该crate中会陆续实现上述API的high level接口，提供给
上层软件调用。

## 构建与 OpenSSL

默认静态链接 OpenSSL。

如需要动态链接系统 Openssl，请运行 `cargo build --no-default-features`， 需要构建时需要安装 OpenSSL 开发包和 `pkg-config`（例如 Ubuntu/Debian 上的 `libssl-dev` 和 `pkg-config`）。

动态链接系统 OpenSSL 必须提供 **SM2**（签名与验签）、**SM3**（摘要）和 **SM4-CTR**（对称加密）。这三种算法从 OpenSSL 1.1.1 起原生提供；在 OpenSSL 3.x 中，无需启用 `legacy` provider，但运行时配置必须允许使用 `default` provider 中的这些算法。

已通过构建和非硬件测试的版本：Ubuntu 24.04 的系统 OpenSSL **3.0.13**，以及通过 `vendored-openssl` 构建的 OpenSSL **3.6.2**（实际版本由 `openssl-src` 的依赖解析结果决定）。项目保留了 OpenSSL 1.1.1 的兼容分支，但尚未验证该版本；当前构建脚本不支持 OpenSSL 4.x。

## Management API
### Platform Management
请参考[Platform API 相关文档](docs/platform/README.md).
### Launch Management
请参考[Launch API 相关文档](docs/launch/README.md).
## Guest API
请参考[Guest API 相关文档](docs/guest/README.md).

## DCU API
请参考[DCU API 相关文档](docs/dcu/README.md).

License: Apache-2.0