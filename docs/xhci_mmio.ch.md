# XHCI-MMIO

XHCI-MMIO 将现有 XHCI 控制器接入系统总线，使用一段 MMIO 寄存器窗口和一个高电平触发中断，无需 PCI 总线。当前命令行接入支持 aarch64 的 `virt` 和 `microvm`，与 `nec-usb-xhci` 共用寄存器、命令环、传输环及 USB 设备模型。

## 使用

构建时启用 `usb_base`，或使用包含它的 `usb_storage` 等功能：

```sh
cargo build --release --features usb_storage
```

在现有虚拟机启动参数中添加：

```sh
-device xhci-mmio,id=xhci,p2=4,p3=4
-device usb-kbd,id=keyboard
-device usb-tablet,id=tablet
```

`id` 必填；`p2`、`p3`、`streams`、`iothread` 的语义与 PCI 版本一致。MMIO 地址和 IRQ 由系统总线分配，不接受 PCI 的 `bus`、`addr` 参数。指定 IOThread 时，需要先配置该线程：

```sh
-object iothread,id=usbio
-device xhci-mmio,id=xhci,iothread=usbio
```

Linux Guest 需要启用 XHCI 核心和 platform 驱动（`CONFIG_USB_XHCI_HCD`、`CONFIG_USB_XHCI_PLATFORM`）。设备树使用 `generic-xhci`，ACPI 使用 `PNP0D10`，均描述同一组 MMIO 和中断资源。Linux 驱动参考：

- https://github.com/torvalds/linux/blob/master/Documentation/devicetree/bindings/usb/generic-xhci.yaml
- https://github.com/torvalds/linux/blob/master/drivers/usb/host/xhci-plat.c

控制器必须在启动时创建。`virt` 下 USB 外设可沿用现有 QMP 热插拔流程；`microvm` 的 QMP 设备热插拔仍受其现有接口限制。当前 USB 外设配置没有控制器选择参数，整机仅支持一个 XHCI 控制器（与 PCI 版本共享该限制），重复创建会在启动时报错。

## 实现边界

- `xhci_base_device.rs`：`XhciBaseDevice`，由 PCI 和 MMIO 两种接入方式共用，包含配置、寄存器区域构建、命令 Doorbell ioeventfd、IOThread 生命周期和端点恢复。
- `xhci_controller.rs`：控制器核心及 USB 外设挂载/卸载；DMA 使能由 `XhciBaseDevice` 提供。PCI 跟随 BME，MMIO 在设备生命周期内使能。
- `xhci/mod.rs`：上述文件共用的内存访问辅助函数。
- `xhci_pci.rs`：PCI 配置、BAR、MSI-X/INTx，保留既有 PCI 快照格式。
- `xhci_mmio.rs`：系统总线资源、线中断、ACPI 描述和独立 MMIO 快照格式。
- `machine/src/aarch64/fdt.rs`：设备树描述。

寄存器窗口为 16 KiB。Capability、Operational、Port、Runtime、Doorbell 分别从 `0x0`、`0x40`、`0x440`、`0x1000`、`0x2000` 开始；MMIO 版本不添加 PCI MSI-X Table/PBA。

中断回调返回 `false`，让 `IMAN.IP` 保留到 Guest 确认；中断屏蔽、确认和控制器复位均更新 IRQ 电平。异步 USB 工作线程由所有控制器共享，初始化只执行一次。

## 验证

```sh
cargo fmt --all -- --check
cargo check --features usb_storage,usb_host,usb_uas,usb_consumer
cargo clippy --features usb_storage,usb_host,usb_uas,usb_consumer
cargo test -p devices --features usb_storage,usb_host,usb_uas,usb_consumer xhci -- --test-threads=1
cargo build --workspace --bins --release --features usb_storage,usb_host,usb_uas,usb_consumer
STRATOVIRT_BINARY=$PWD/target/release/stratovirt cargo test -p mod_test --test xhci_mmio_test -- --test-threads=1
```

单元测试覆盖 MMIO 命令 DMA、事件环、电平中断屏蔽/确认、复位、快照恢复、多个控制器与资源边界，并回归 PCI 快照。模块测试使用 test accelerator，覆盖机器层创建、USB 热插拔、独立 IOThread 命令处理及设备树。现有模块测试框架禁止 microvm，相关启动接入尚未运行验证。实际 Guest 启动、USB 存储压力测试和跨进程快照恢复需在目标运行环境继续验证。
