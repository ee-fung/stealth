# Stealth

修复vivo V2352A（Android 14，内核`6.1.57-android14-11-maybe-dirty`）上由KernelSU-Next、HMA-OSS和Zygisk Next引起的Duck Detector检测项。

## 当前结果

Duck Detector修复后的扫描结果：

- 危险：**0**
- 警告：**2**（`ADB Runtime`、`Mount`）
- 就绪：**22**

此前失败的所有root相关卡片现在都是清除或提示状态：`SELinux`清除，`LSPosed`清除，`Root Managers`清除，`TEE`清除，`Dangerous Apps`命中0次且隐藏0项，`System Properties`干净，`Zygisk`和`Memory`干净。

剩余警告：

- `ADB Runtime`：USB调试实际连接时出现属预期现象。如果在不隐藏内核套接字的情况下隐藏`init.svc.adbd`、`adbd`和`@jdwp-control`，会造成运行时状态矛盾并把警告变成危险，因此保留真实显示
- `Mount`：在该OEM内核上，普通应用进程、zygote与webview/media进程看到的`/proc/<pid>/mountinfo`视图不同。该现象在本次隐身改动前就存在，不修改全部挂载命名空间就无法安全改变

## 设备上的改动

1. **KernelSU-Next CI管理器**`v3.4.2-412-g637c18ba`（versionCode 33767）已替换release 33355版本
   - 包含`inode_setxattr`的SELinux隐藏修复（KernelSU PR #3996），可阻止app_zygote的Netlink套接字重标记探测识别`u:r:ksu:s0`与`u:object_r:ksu_file:s0`
2. **已启用`selinux_hide`**并写入`/data/adb/ksu/.feature_config`持久化，`avc_spoof`保持启用
   - 完整扫描后`SELinux`卡片显示清除
3. **HMA-OSS配置保持不变**：不把Duck Detector从HMA-OSS作用域中移除，隐藏的软件包仍对PackageManager隐藏
4. **`stealth` Zygisk模块**（本仓库）对所有其他应用进程隐藏被隐藏软件包的数据目录
   - 隐藏目录包括`/data/user/0/com.rifsxd.ksunext`、`/data/user/0/org.frknkrc44.hma_oss`、`/data/user/0/moe.shizuku.privileged.api`及其`/data/data/...`别名
   - 该hook作用于每个应用进程，而不只是Duck Detector。目录始终对拥有它的UID可见，因此被隐藏的应用仍可正常工作
   - 机制：loader模块把小型payload `.so`按内容哈希文件名复制到应用的`files/`目录一次，让Zygisk卸载loader，再用GOT补丁修改`/data/app`原生库（`syscall`、`fstatat`、`stat`、`lstat`、`stat64`、`lstat64`、`statx`），使非所有者的应用调用原始`newfstatat`和`statx`时返回`ENOENT`。轻量监控线程扫描`dl_iterate_phdr`，为启动后加载的`/data/app`库打补丁，而不hook `dlopen`，因为hook它会破坏Android库命名空间。payload路径位于应用私有`files/`目录下，不放在`/data/adb`或`/data/local/tmp`，以避免Zygisk与Memory映射警告以及缓存裁剪删除
   - 范围限制：只给`/data/app`原生库打补丁。平台Java与ART库以及没有应用数据目录的进程（隔离进程）不在覆盖范围；给平台库打hook会导致该ROM上的zygote与应用启动失败，因此已回退
5. 在[module/service.sh](module/service.sh)里加入属性看门狗，开机完成后通过`resetprop -n`保持`persist.sys.usb.config=mtp`，在不触碰真实ADB会话的情况下清除`System Properties`警告。[module/post-fs-data.sh](module/post-fs-data.sh)在下一次软重启启动USB前恢复`persist.sys.usb.config=adb`，使USB gadget保留ADB接口

## 注意事项

- 不要在本机加载KernelSU-Next的SUSFS guard LKM。加载它（`ksud susfs load`）会在扫描或软重启时导致无预警整机重启（可能与vivo内核不兼容）。它已经卸载，不属于本次修复内容
- 冷启动后运行rootleap可获得临时root，但HMA-OSS和Zygisk模块只有在软重启后才会生效，执行`su -c "/data/adb/ksud soft-reboot"`触发软重启
- 从手机拉取Duck Detector报告到`/sdcard/Download`后，请从手机删除报告以免堆积
- 软重启后`System Properties`最多需要约30秒才会清除，因为看门狗会周期性检查
- 在`persist.sys.usb.config`仍为`mtp`时不要在没有[module/post-fs-data.sh](module/post-fs-data.sh)的情况下执行软重启，否则USB gadget只会以MTP模式启动，ADB会消失
- 测试：[tests/run_tests.sh](tests/run_tests.sh)覆盖路径规则、跨页路径、前缀边界、非法指针和看门狗单实例PID处理

## 索引

| 路径 | 说明 |
| --- | --- |
| [src/payload.cpp](src/payload.cpp) | hook实现与`stealth_install()` |
| [src/path_rules.h](src/path_rules.h) | 路径复制、匹配与所有者规则 |
| [src/loader.cpp](src/loader.cpp) | 在应用`files/`中暂存payload并自我卸载的Zygisk loader |
| [src/zygisk.hpp](src/zygisk.hpp) | Zygisk API v5头文件 |
| [module](module) | 可安装的KernelSU模块，含`module.prop`、服务脚本与Zygisk库 |
| [tests](tests) | 主机路径规则测试与看门狗PID测试 |
| [build.sh](build.sh) | 用Android NDK构建payload与loader并内嵌payload数据 |

## 开发

```sh
./build.sh
```

需要Android NDK位于`/opt/android-sdk/ndk-bundle`，可通过`ANDROID_NDK_HOME`覆盖。

## 安装

从[Releases](https://github.com/ee-fung/stealth/releases)下载最新模块压缩包，在KernelSU管理器中安装并刷入，然后重启手机。

## 许可

MIT，见[LICENSE](LICENSE)。
