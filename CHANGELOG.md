# Changelog

<!-- markdownlint-disable MD024 -->

本项目所有值得记录的变更都将记录在此文件中。

格式遵循[Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循[Semantic Versioning](https://semver.org/lang/zh-CN/)。

## [Unreleased]

## [0.1.0] - 2026-12-25

### Added

- 提供Zygisk模块，对其他应用隐藏选定的应用数据目录，同时保留所有者访问
- 提供原生加载器和载荷、内容哈希暂存、stat系列钩子，以及启动后加载库的监控
- 提供启动脚本，维持预期的USB配置属性并在软重启后保留ADB
- 提供路径规则、指针安全和看门狗PID单实例处理测试
- 提供中文用户文档，说明安装、设备设置、行为、限制、开发与测试方式
- 提供MIT许可证
