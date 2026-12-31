# mosdns

本仓库同时提供独立的 [Linux Rust DNS 核心和兼容指南](rust/README.md)。原有 Go 构建和部署入口保持可用。

功能概述、配置方式、教程等，详见: [wiki](https://irine-sistiana.gitbook.io/mosdns-wiki/)

预编译文件和更新日志见[本仓库发布页](https://github.com/jinxiao/mosdns-orig/releases)或[上游发布页](https://github.com/IrineSistiana/mosdns/releases)。

docker 镜像: [docker hub](https://hub.docker.com/r/irinesistiana/mosdns)

本仓库支持[上游竞速、轮询与故障自动恢复](docs/forward.md)、[解析路径与单次查询追踪](docs/status.md)、[原生加载 GeoSite 和 GeoIP](docs/geodata.md)、[规则热重载](docs/rule-reload.md)、[部署前检查配置](docs/config-check.md)和[日志格式、输出示例、轮转与采样](docs/logging.md)。

## 版本号

从 [v2026.12.1](https://github.com/jinxiao/mosdns-orig/releases/tag/v2026.12.1) 起，本仓库采用 `v年.月.当月序号`。月份不补零，序号每月从 1 开始。例如同月第二次发布为 `v2026.12.2`，次月首次发布为 `v2027.1.1`。可执行文件仍为 `mosdns`，可用 `mosdns version` 查看版本。

## 本地验证发布包

使用最新稳定版 Go 和工作流指定的 GoReleaser v2，在仓库根目录运行以下命令。快照会清空 `dist/`，重新生成 `release/config.yaml`，不会上传产物。

```sh
goreleaser check
goreleaser release --snapshot --clean
cd dist
sha256sum -c checksums.txt
```

每个 ZIP 都包含对应平台的可执行文件、示例配置、README 和许可证。发布 PR 合并后，在已验证的 `main` 提交上推送版本标签，GitHub Actions 会发布对应的 ZIP 和 SHA-256 校验文件。带有 `-rc.1` 等预发布后缀的标签会标记为预发布。

## OpenWrt

请在[发布页](https://github.com/jinxiao/mosdns-orig/releases)选择包含 OpenWrt 安装包的版本。IPK（opkg）和 APK（apk）均内含 procd 服务脚本。请先按[安装指南](docs/openwrt.md)核对设备架构和 SHA-256。默认仅监听本机的 TCP/UDP 5335 端口，安装后需手动启用。
