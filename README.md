# mosdns

功能概述、配置方式、教程等，详见: [wiki](https://irine-sistiana.gitbook.io/mosdns-wiki/)

预编译文件和更新日志见[本仓库发布页](https://github.com/jinxiao/mosdns-orig/releases)或[上游发布页](https://github.com/IrineSistiana/mosdns/releases)。

docker 镜像: [docker hub](https://hub.docker.com/r/irinesistiana/mosdns)

本仓库支持[原生加载 GeoSite 和 GeoIP](docs/geodata.md)、[规则热重载](docs/rule-reload.md)和[部署前检查配置](docs/config-check.md)。

## 本地验证发布包

使用最新稳定版 Go 和工作流指定的 GoReleaser v2，在仓库根目录运行以下命令。快照会清空 `dist/`，重新生成 `release/config.yaml`，不会上传产物。

```sh
goreleaser check
goreleaser release --snapshot --clean
cd dist
sha256sum -c checksums.txt
```

每个 ZIP 都包含对应平台的可执行文件、示例配置、README 和许可证。发布 PR 合并后，在已验证的 `main` 提交上推送 `v` 开头的版本标签，GitHub Actions 会发布预发布版本及 SHA-256 校验文件。
