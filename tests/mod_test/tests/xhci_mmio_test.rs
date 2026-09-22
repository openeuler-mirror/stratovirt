// Copyright (c) 2026 Huawei Technologies Co.,Ltd. All rights reserved.
//
// StratoVirt is licensed under Mulan PSL v2.
// You can use this software according to the terms and conditions of the Mulan
// PSL v2.
// You may obtain a copy of Mulan PSL v2 at:
//         http://license.coscl.org.cn/MulanPSL2
// THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY
// KIND, EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO
// NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
// See the Mulan PSL v2 for more details.

#![cfg(target_arch = "aarch64")]

use std::thread::sleep;
use std::time::{Duration, Instant};

use mod_test::libtest::test_init;

#[test]
fn test_xhci_mmio_machine_and_usb_hotplug() {
    let mut state = test_init(vec![
        "-machine",
        "virt",
        "-m",
        "128M",
        "-disable-seccomp",
        "-device",
        "xhci-mmio,id=xhci,p2=2,p3=2",
        "-device",
        "usb-kbd,id=keyboard",
    ]);
    let base = 0x0a00_0000;
    assert_eq!(state.readl(base) & 0xff, 0x40);
    assert_eq!(state.readl(base + 4) >> 24, 4);
    assert_eq!(state.readl(base + 0x440) & 1, 1);
    assert_eq!(state.readl(base + 0x450) & 1, 0);

    let response =
        state.qmp(r#"{"execute":"device_add","arguments":{"driver":"usb-kbd","id":"keyboard2"}}"#);
    assert!(response.get("return").is_some(), "{}", response);
    assert_eq!(state.readl(base + 0x450) & 1, 1);
    let response = state.qmp(r#"{"execute":"device_del","arguments":{"id":"keyboard2"}}"#);
    assert!(response.get("return").is_some(), "{}", response);
    let deadline = Instant::now() + Duration::from_secs(2);
    while state.readl(base + 0x450) & 1 != 0 {
        assert!(Instant::now() < deadline, "USB detach did not complete");
        sleep(Duration::from_millis(10));
    }
    state.stop();
}

#[test]
fn test_xhci_mmio_command_on_iothread() {
    let mut state = test_init(vec![
        "-machine",
        "virt",
        "-m",
        "128M",
        "-disable-seccomp",
        "-object",
        "iothread,id=usbio",
        "-device",
        "xhci-mmio,id=xhci,iothread=usbio",
    ]);
    let base = 0x0a00_0000;
    let ram = 0x4000_0000;
    state.writel(ram + 0x100c, (23 << 10) | 1);
    state.writel(ram + 0x2000, (ram + 0x3000) as u32);
    state.writel(ram + 0x2008, 16);
    state.writel(base + 0x58, (ram + 0x1000) as u32 | 1);
    state.writel(base + 0x5c, 0);
    state.writel(base + 0x1028, 1);
    state.writel(base + 0x1038, (ram + 0x3000) as u32);
    state.writel(base + 0x103c, 0);
    state.writel(base + 0x1030, (ram + 0x2000) as u32);
    state.writel(base + 0x1034, 0);
    state.writel(base + 0x1020, 2);
    state.writel(base + 0x40, 5);
    state.writel(base + 0x2000, 0);
    let deadline = Instant::now() + Duration::from_secs(2);
    while state.readl(ram + 0x300c) & 1 == 0 {
        assert!(
            Instant::now() < deadline,
            "Command doorbell did not complete"
        );
        sleep(Duration::from_millis(10));
    }
    assert_eq!(state.readl(ram + 0x3000), (ram + 0x1000) as u32);
    assert_eq!(state.readl(ram + 0x3008) >> 24, 1);
    assert_eq!((state.readl(ram + 0x300c) >> 10) & 0x3f, 33);
    assert_eq!(state.readl(base + 0x1020) & 3, 3);
    state.writel(base + 0x1020, 3);
    assert_eq!(state.readl(base + 0x1020) & 3, 2);
    state.stop();
}

#[test]
fn test_xhci_mmio_device_tree() {
    let mut state = test_init(vec![
        "-machine",
        "virt",
        "-m",
        "128M",
        "-disable-seccomp",
        "-device",
        "xhci-mmio,id=xhci0",
    ]);
    assert_eq!(state.readl(0x0a00_0000) & 0xff, 0x40);
    let header = state.memread(0x4000_0000, 8);
    assert_eq!(&header[..4], &[0xd0, 0x0d, 0xfe, 0xed]);
    let size = u32::from_be_bytes(header[4..8].try_into().unwrap());
    assert!(size < 0x10000);
    let fdt = state.memread(0x4000_0000, u64::from(size));
    for property in [b"generic-xhci".as_slice(), b"xhci@a000000".as_slice()] {
        assert!(fdt.windows(property.len()).any(|value| value == property));
    }
    state.stop();
}
