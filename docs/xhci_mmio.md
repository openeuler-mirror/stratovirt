# XHCI-MMIO

XHCI-MMIO attaches the existing XHCI controller to the system bus, using an MMIO register window and a level-triggered interrupt, without a PCI bus. It is currently available from the command line on the aarch64 `virt` and `microvm` machine types, and shares the registers, command ring, transfer rings and USB device models with `nec-usb-xhci`.

## Usage

Build with `usb_base` enabled, or with a feature that includes it, such as `usb_storage`:

```sh
cargo build --release --features usb_storage
```

Add the following to the boot parameters of an existing VM:

```sh
-device xhci-mmio,id=xhci,p2=4,p3=4
-device usb-kbd,id=keyboard
-device usb-tablet,id=tablet
```

`id` is required. `p2`, `p3`, `streams` and `iothread` have the same meaning as in the PCI version. The MMIO address and the IRQ are allocated by the system bus, and the PCI parameters `bus` and `addr` are not accepted. To use an IOThread, configure the thread first:

```sh
-object iothread,id=usbio
-device xhci-mmio,id=xhci,iothread=usbio
```

A Linux guest needs the XHCI core and the platform driver (`CONFIG_USB_XHCI_HCD` and `CONFIG_USB_XHCI_PLATFORM`). The device tree uses `generic-xhci`, and ACPI uses `PNP0D10`. Both describe the same MMIO and interrupt resources. References for the Linux driver:

- https://github.com/torvalds/linux/blob/master/Documentation/devicetree/bindings/usb/generic-xhci.yaml
- https://github.com/torvalds/linux/blob/master/drivers/usb/host/xhci-plat.c

The controller must be created at boot. On `virt`, USB peripherals follow the existing QMP hot-plug flow. QMP device hot-plug on `microvm` is still limited by its existing interface. The USB peripheral configuration has no parameter for selecting a controller, so a VM supports only one XHCI controller. This limit is shared with the PCI version, and creating a second controller fails at boot.

## Implementation Boundaries

- `xhci_base_device.rs`: `XhciBaseDevice`, shared by the PCI and MMIO transports. It holds the configuration, register region setup, command doorbell ioeventfd, IOThread lifecycle and endpoint recovery.
- `xhci_controller.rs`: the controller core and attaching or detaching USB peripherals. The DMA enable is provided by `XhciBaseDevice`. PCI follows BME, and MMIO stays enabled for the lifetime of the device.
- `xhci/mod.rs`: the memory access helpers used by the files above.
- `xhci_pci.rs`: the PCI configuration, BAR and MSI-X/INTx. It keeps the existing PCI snapshot format.
- `xhci_mmio.rs`: the system bus resources, line interrupt, ACPI description and a separate MMIO snapshot format.
- `machine/src/aarch64/fdt.rs`: the device tree description.

The register window is 16 KiB. The Capability, Operational, Port, Runtime and Doorbell registers start at `0x0`, `0x40`, `0x440`, `0x1000` and `0x2000` respectively. The MMIO version does not add the PCI MSI-X Table and PBA.

The interrupt callback returns `false`, so that `IMAN.IP` stays set until the guest acknowledges the interrupt. Interrupt masking, acknowledgement and controller reset all update the IRQ level. The asynchronous USB worker thread is shared by all controllers and is initialized only once.

## Validation

```sh
cargo fmt --all -- --check
cargo check --features usb_storage,usb_host,usb_uas,usb_consumer
cargo clippy --features usb_storage,usb_host,usb_uas,usb_consumer
cargo test -p devices --features usb_storage,usb_host,usb_uas,usb_consumer xhci -- --test-threads=1
cargo build --workspace --bins --release --features usb_storage,usb_host,usb_uas,usb_consumer
STRATOVIRT_BINARY=$PWD/target/release/stratovirt cargo test -p mod_test --test xhci_mmio_test -- --test-threads=1
```

The unit tests cover MMIO command DMA, the event ring, level interrupt masking and acknowledgement, reset, snapshot restore, multiple controllers and resource limits. They also cover the PCI snapshot. The mod tests use the test accelerator and cover machine-level creation, USB hot-plug, command handling on a dedicated IOThread, and the device tree. The mod test framework does not support microvm, so the boot path of microvm has not been run yet. Booting a real guest, USB storage stress tests and cross-process snapshot restore still need to be verified on the target environment.
