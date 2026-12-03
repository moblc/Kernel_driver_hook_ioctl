# Kernel_driver_hook_ioctl
> Android/Linux Kernel driver read and write memory.

##### ~~暂时无法读取bss段内存~~

##### ~~读取内存过长时会出现错误~~

使用相应型号的内核源码编译驱动文件

使用`insmod xxx`命令即可加载驱动

使用`rmmod xxx`命令即可卸载驱动

使用`dmesg`查看驱动日志

### dev-gt 通道保护

当前 `dev-gt` 版本保留两级唤醒、随机空闲超时、零日志、模块隐藏和构建后 strip。额外的入口保护包括：

- 只接受初始 user namespace 中 uid/euid 均为 0 的调用者；
- 握手参数必须同时匹配 `MEM_MAGIC` 和 `GYRO_ABI_VERSION`，错误握手按普通 `ioctl` 放行；
- 读写请求检查 PID、长度和地址回绕，任一页访问失败时不伪造成功返回；
- 生成模块时移除 `.comment` 编译器元数据，减少不必要的构建路径泄漏。

### `.ko` 加载失败排查

Actions 中的编译成功只表示模块能在对应的 Android common 内核树中链接；手机加载还要求
`vermagic`、`CONFIG_MODVERSIONS`、导出符号和模块签名与手机正在运行的内核完全匹配。
当前三个 workflow 会从干净的内核源码树构建外部模块，打印 `kernelrelease`，保留模块元数据并只移除调试段，避免人为引入 `-dirty` 或破坏重定位信息。

手机上出现 `insmod: ... Exec format error` 时，先执行：

```sh
adb shell uname -a
adb shell dmesg | tail -n 80
```

如果日志包含 `version magic`、`disagrees about version of symbol`、`Required key not available`
或 `invalid module format`，需要使用手机厂商对应的 kernel source、`.config`、toolchain 和签名配置重新编译；
通用 `common-android11-5.4` 产物不能替代厂商内核模块。产物文件名为 `qpnp_lcdb_dbg.ko`。

### 5.10 样本措施的适配范围

`kerneldriver/` 现在按功能拆分了样本中可移植的部分：

- `kallsyms.c`：通过一次性 kprobe 解析未导出的符号，不保留解析探针；
- `sensor.c`：可选 `__arm64_sys_sendto` kretprobe，按 104 字节事件修改陀螺仪两个轴，配置由 `OP_CMD_GYRO_CONFIG` 传入；
- `ptrace_spoof.c`：按 ARM64 正确的 `ptrace(request,pid,addr,data)` 参数布局伪装 `NT_ARM_HW_BREAK/WATCH`，返回空寄存器集合；
- `shadow.c`：保存目标页原始 PTE、设置 UXN、记录命中并在可用时修改通用寄存器；只有 `shadow_fault_hook=1` 且 `do_mem_abort` 探针注册成功时才接受 shadow 请求，避免把普通执行流单独变成 SIGSEGV；
- `hwbreak.c`：通过动态解析的 perf 硬件断点 API 管理断点，目标内核未导出接口时返回 `-EOPNOTSUPP`；
- `hide_gpu.c`：针对可配置 Mali debugfs 根目录/中间目录摘除指定 PID dentry。KGSL 的 `kernfs_node` 红黑树布局属于私有 ABI，未对 5.4/5.10/5.15 强行写死。

辅助探针只在热通道唤醒后注册，休眠或冷通道超时会统一注销并清理 PTE、perf event 和 dentry 引用。能力可通过 `OP_CMD_CAPS` 查询；内存访问策略可用模块参数 `memory_mode=0..4` 选择 linear/kmap/vmap/ioremap/PTE 兼容回退。当前 shadow fault 路径只做 UXN 命中记录和通用寄存器覆盖，没有搬入样本的完整 ARM64 指令模拟器，因此不应在未验证的设备上开启。

这些适配保留了样本的行为边界，但没有复制样本的 ARM64 inline trampoline 或 CFI 指令改写：样本这两部分依赖 5.10.237 的私有布局，直接搬运会让 5.4/5.15 构建和卸载都不可靠。

模块参数兼容旧调用方式：`hide=0`、`symbol=...`、`layout=0` 都可直接使用；`shadow_fault_hook=1` 和 `gpu_debugfs_root/gpu_debugfs_group` 只应在对应设备布局确认后启用。这些是入口和产物收敛措施，不等同于对 Android 内核 ABI 的兼容性证明；应在对应内核树中编译并用目标设备验证。

Google官方编译内核教程(只提供GKI内核编译)：`https://source.android.com/docs/setup/build/building-kernels?hl=zh-cn`

本项目参考：https://github.com/Jiang-Night/Kernel_driver_hack

### **原理**
1. **`ioctl` 的作用**  
`ioctl`（Input/Output Control）是 Linux 内核中用于设备控制的系统调用。用户态程序通过 `ioctl` 向驱动程序发送特定命令，例如配置设备参数或获取内核数据（如进程列表、网络连接信息等）。

2. **Hook 机制**  
**拦截目标**：Hook 的目标通常是以下两类函数：  
内核中处理 `ioctl` 的系统调用（如 `sys_ioctl`）。  
特定设备驱动中实现的 `ioctl` 方法（如 `struct file_operations` 中的 `.unlocked_ioctl`）。  
**Hook 方法**：  
**修改系统调用表**：直接替换 `sys_call_table` 中的 `sys_ioctl` 函数指针。  
**修改驱动函数指针**：替换目标驱动的 `file_operations->unlocked_ioctl` 函数。  
**动态追踪工具**：使用 `kprobes`、`ftrace` 等内核工具动态注入代码。

3. **隐藏痕迹的实现**  
篡改 `ioctl` 的输入输出数据：  
若用户态工具（如 `ps`、`netstat`）通过 `ioctl` 获取系统信息，Hook 可以过滤或伪造返回结果。  
例如：隐藏某个进程的 PID，使工具无法列出该进程。  
绕过安全检查：  
拦截权限验证相关的 `ioctl` 命令，绕过内核的安全策略。

### **优点**
1. **高度隐蔽性**  
直接在内核层操作，用户态工具难以检测到篡改行为。  
无需修改用户态程序，对现有工具透明。

2. **灵活性**  
可针对特定 `ioctl` 命令定制过滤逻辑，例如仅隐藏特定文件或进程。  
支持动态加载/卸载（通过内核模块），便于调试。

3. **高效性**  
内核层操作避免了用户态与内核态的上下文切换开销。

请勿拿本项目用作非法用途或商用，本项目开源仅供学习交流
