// Copyright (c) 2023 Huawei Technologies Co.,Ltd. All rights reserved.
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

pub mod cache;
pub mod check;
pub mod header;
pub mod refcount;
pub mod snapshot;
pub mod table;

use std::{
    cell::RefCell,
    collections::HashMap,
    fs::File,
    io::{Seek, SeekFrom, Write},
    mem::size_of,
    os::unix::io::AsRawFd,
    rc::Rc,
    sync::{
        atomic::{AtomicBool, AtomicU64},
        Arc, Mutex, Weak,
    },
    time::Duration,
};

use anyhow::{bail, Context, Result};
use byteorder::{BigEndian, ByteOrder};
use log::{debug, error, info};
use once_cell::sync::Lazy;

use self::{
    cache::ENTRY_SIZE_U64, check::Qcow2Check, header::QCOW_MAGIC, refcount::Qcow2DiscardType,
};
use crate::{
    file::{CombineRequest, FileDriver},
    qcow2::{
        cache::CacheTable,
        header::QcowHeader,
        refcount::RefCount,
        snapshot::{InternalSnapshot, QcowSnapshot, QcowSnapshotExtraData, QCOW2_MAX_SNAPSHOTS},
        table::{Qcow2ClusterType, Qcow2Table},
    },
    BlockAllocStatus, BlockDriverOps, BlockIoErrorCallback, BlockProperty, BlockStatus,
    CheckResult, CreateOptions, ImageInfo, SECTOR_SIZE,
};
use machine_manager::event_loop::EventLoop;
use machine_manager::qmp::qmp_schema::SnapshotInfo;
use util::{
    aio::{
        get_iov_size, iovec_write_zero, iovecs_split, raw_discard, raw_write_zeroes, Aio, AioCb,
        AioEngine, Iovec, OpCode,
    },
    num_ops::{div_round_up, ranges_overlap, round_down, round_up},
    offset_of,
    time::{get_format_time, gettime},
};

// The L1/L2/Refcount table entry size.
pub const ENTRY_SIZE: u64 = 1 << ENTRY_BITS;
pub const ENTRY_BITS: u64 = 3;
pub const L1_TABLE_OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;
pub const L1_RESERVED_MASK: u64 = 0x7f00_0000_0000_01ff;
pub const L2_TABLE_OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;
pub const L2_STD_RESERVED_MASK: u64 = 0x3f00_0000_0000_01fe;
pub const REFCOUNT_TABLE_OFFSET_MASK: u64 = 0xffff_ffff_ffff_fe00;
pub const REFCOUNT_TABLE_RESERVED_MASK: u64 = 0x0000_0000_0000_01ff;
pub const QCOW2_OFLAG_ZERO: u64 = 1 << 0;
const QCOW2_OFFSET_COMPRESSED: u64 = 1 << 62;
pub const QCOW2_OFFSET_COPIED: u64 = 1 << 63;
const MAX_L1_SIZE: u64 = 32 * (1 << 20);
pub(crate) const DEFAULT_SECTOR_SIZE: u64 = 512;
pub const QCOW2_MAX_L1_SIZE: u64 = 1 << 25;

/// Tail preallocation window for `SyncAioInfo::preallocate_file_size`:
/// each over-extension covers the next 256 MiB of tail allocations.
const QCOW2_TAIL_PREALLOC_SIZE: u64 = 256 * 1024 * 1024;

// The default flush interval is 30s.
const DEFAULT_METADATA_FLUSH_INTERVAL: u64 = 30;

const METADATA_OVERLAP_CHECK_MAINHEADER: u64 = 1 << 0;
const METADATA_OVERLAP_CHECK_ACTIVEL1: u64 = 1 << 1;
pub(crate) const METADATA_OVERLAP_CHECK_ACTIVEL2: u64 = 1 << 2;
const METADATA_OVERLAP_CHECK_REFCOUNTTABLE: u64 = 1 << 3;
const METADATA_OVERLAP_CHECK_REFCOUNTBLOCK: u64 = 1 << 4;
const METADATA_OVERLAP_CHECK_SNAPSHOTTABLE: u64 = 1 << 5;
const METADATA_OVERLAP_CHECK_INACTIVEL1: u64 = 1 << 6;
pub(crate) const METADATA_OVERLAP_CHECK_INACTIVEL2: u64 = 1 << 7;
#[allow(unused)]
const METADATA_OVERLAP_CHECK_BITMAPDIRECTORY: u64 = 1 << 8;

const DEFAULT_QCOW2_METADATA_OVERLAP_CHECK: u64 = METADATA_OVERLAP_CHECK_MAINHEADER
    | METADATA_OVERLAP_CHECK_ACTIVEL1
    | METADATA_OVERLAP_CHECK_ACTIVEL2
    | METADATA_OVERLAP_CHECK_REFCOUNTTABLE
    | METADATA_OVERLAP_CHECK_REFCOUNTBLOCK
    | METADATA_OVERLAP_CHECK_SNAPSHOTTABLE
    | METADATA_OVERLAP_CHECK_INACTIVEL1;

type Qcow2ListType = Lazy<Arc<Mutex<HashMap<String, Arc<Mutex<dyn InternalSnapshotOps>>>>>>;
/// Record the correspondence between disk drive ID and the qcow2 struct.
pub static QCOW2_LIST: Qcow2ListType = Lazy::new(|| Arc::new(Mutex::new(HashMap::new())));

/// Host continuous range.
pub enum HostRange {
    /// Not init data size.
    DataNotInit(u64),
    /// Start address and size.
    DataAddress(u64, u64),
}

pub struct SyncAioInfo {
    /// Aio for sync read/write metadata.
    aio: Aio<()>,
    pub(crate) file: Arc<File>,
    pub prop: BlockProperty,
}

impl SyncAioInfo {
    pub fn complete_func(aio: &AioCb<()>, ret: i64) -> Result<()> {
        if ret < 0 {
            bail!(
                "Failed to complete {:?} offset {} nbytes {}",
                aio.opcode,
                aio.offset,
                aio.nbytes
            );
        }
        Ok(())
    }

    pub fn new(file: Arc<File>, prop: BlockProperty) -> Result<Self> {
        Ok(Self {
            aio: Aio::new(Arc::new(SyncAioInfo::complete_func), AioEngine::Off, None)?,
            file,
            prop,
        })
    }

    fn package_sync_aiocb(
        &self,
        opcode: OpCode,
        iovec: Vec<Iovec>,
        offset: usize,
        nbytes: u64,
    ) -> AioCb<()> {
        AioCb {
            direct: self.prop.direct,
            req_align: self.prop.req_align,
            buf_align: self.prop.buf_align,
            file: self.file.clone(),
            opcode,
            iovec,
            offset,
            nbytes,
            user_data: 0,
            iocompletecb: (),
            discard: self.prop.discard,
            write_zeroes: self.prop.write_zeroes,
            combine_req: None,
        }
    }

    fn read_buffer(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let ptr = buf.as_mut_ptr() as u64;
        let cnt = buf.len() as u64;
        let aiocb = self.package_sync_aiocb(
            OpCode::Preadv,
            vec![Iovec::new(ptr, cnt)],
            offset as usize,
            cnt,
        );
        self.aio.submit_request(aiocb)
    }

    pub(crate) fn write_buffer(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        let ptr = buf.as_ptr() as u64;
        let cnt = buf.len() as u64;
        let aiocb = self.package_sync_aiocb(
            OpCode::Pwritev,
            vec![Iovec::new(ptr, cnt)],
            offset as usize,
            cnt,
        );
        self.aio.submit_request(aiocb)
    }

    pub(crate) fn write_ctrl_cluster(&mut self, addr: u64, buf: &[u64]) -> Result<()> {
        let output: Vec<u8> = buf.iter().flat_map(|val| val.to_be_bytes()).collect();
        self.write_buffer(addr, &output)
    }

    pub fn read_ctrl_cluster(&mut self, addr: u64, sz: u64) -> Result<Vec<u64>> {
        let mut buf = vec![0; sz as usize];
        let vec_len = size_of::<u64>() * sz as usize;
        let mut vec = vec![0_u8; vec_len];
        self.read_buffer(addr, vec.as_mut_slice())?;
        for i in 0..buf.len() {
            buf[i] = BigEndian::read_u64(&vec[(size_of::<u64>() * i)..]);
        }
        Ok(buf)
    }

    pub(crate) fn write_dirty_info(
        &mut self,
        addr: u64,
        buf: &[u8],
        start: u64,
        end: u64,
    ) -> Result<()> {
        let start = round_down(start, DEFAULT_SECTOR_SIZE)
            .with_context(|| format!("Round down failed, value is {}", start))?;
        let end = round_up(end, DEFAULT_SECTOR_SIZE)
            .with_context(|| format!("Round up failed, value is {}", end))?;
        self.write_buffer(addr + start, &buf[start as usize..end as usize])
    }

    /// When `required_end` is past the current `i_size`, over-extend the backing
    /// file to `required_end + QCOW2_TAIL_PREALLOC_SIZE` and `fsync`. This commits
    /// `i_size` before the caller's pwrite lands, so a power-loss `i_size`
    /// reversion cannot make a just-written tail cluster unreachable. The next
    /// 256M of tail allocations then land inside the committed window and need
    /// neither `set_len` nor a sync. The over-extension is a sparse hole.
    /// `fsync` (not `fdatasync`) is used to also commit the extent-map change.
    pub(crate) fn preallocate_file_size(&self, required_end: u64) -> Result<()> {
        let file_end = self.file.as_ref().seek(SeekFrom::End(0))?;
        if required_end > file_end {
            let target = required_end
                .checked_add(QCOW2_TAIL_PREALLOC_SIZE)
                .with_context(|| {
                    format!(
                        "preallocate_file_size overflow: required_end={}",
                        required_end
                    )
                })?;
            // ftruncate grows i_size (sparse hole, no blocks). Do NOT set_len
            // when required_end <= file_end: ftruncate to a smaller size would truncate.
            self.file.set_len(target)?;
            self.file.sync_all()?;
        }
        Ok(())
    }

    /// Fsync barrier for qcow2 metadata: flushes written metadata content and
    /// fallocate extent-map changes to durable storage. Used before persisting
    /// a metadata pointer and after in-place metadata updates. Uses fsync, not
    /// fdatasync, since fdatasync does not flush fallocate extent-map changes.
    /// Also required under O_DIRECT to flush device write caches.
    pub(crate) fn metadata_barrier(&self) -> Result<()> {
        self.file.sync_all()?;
        Ok(())
    }
}

/// Clear a newly allocated host range to zero, preferring to punch a hole so
/// the blocks are released without allocating full host clusters. Fall back to
/// ZERO_RANGE, then to explicit zero writes.
pub(crate) fn clear_host_range(
    sync_aio: &Rc<RefCell<SyncAioInfo>>,
    cluster_size: u64,
    addr: u64,
    size: u64,
) -> Result<()> {
    let ret = raw_discard(sync_aio.borrow_mut().file.as_raw_fd(), addr as usize, size);
    if ret < 0 {
        let ret = raw_write_zeroes(sync_aio.borrow_mut().file.as_raw_fd(), addr as usize, size);
        if ret < 0 {
            let zero_buf = vec![0_u8; cluster_size as usize];
            let mut offset = addr;
            let end = addr + size;
            while offset < end {
                let len = std::cmp::min(cluster_size, end - offset);
                sync_aio
                    .borrow_mut()
                    .write_buffer(offset, &zero_buf[..len as usize])?;
                offset += len;
            }
        }
    }
    Ok(())
}

pub struct Qcow2Driver<T: Clone + 'static> {
    pub driver: FileDriver<T>,
    pub sync_aio: Rc<RefCell<SyncAioInfo>>,
    pub header: QcowHeader,
    pub table: Qcow2Table,
    pub refcount: RefCount,
    pub snapshot: InternalSnapshot,
    pub status: Arc<Mutex<BlockStatus>>,
}

impl<T: Clone + 'static> Drop for Qcow2Driver<T> {
    fn drop(&mut self) {
        self.flush()
            .unwrap_or_else(|e| error!("Flush failed: {:?}", e));
    }
}

/// Add timer for flushing qcow2 metadata.
pub fn qcow2_flush_metadata<T: Clone + 'static>(
    qcow2_driver: Weak<Mutex<Qcow2Driver<T>>>,
    drive_id: String,
) {
    let qcow2_d = qcow2_driver.upgrade();
    if qcow2_d.is_none() {
        info!("Qcow2 for drive \"{}\" flush metadata timer exit", drive_id);
        return;
    }

    let driver = qcow2_d.unwrap();
    let mut locked_driver = driver.lock().unwrap();
    locked_driver.flush().unwrap_or_else(|e| {
        error!(
            "Flush qcow2 metadata failed for drive {}, {:?}",
            drive_id, e
        )
    });

    let flush_func = Box::new(move || {
        qcow2_flush_metadata(qcow2_driver.clone(), drive_id.clone());
    });
    let iothread = locked_driver.sync_aio.borrow().prop.iothread.clone();
    EventLoop::get_ctx(iothread.as_ref()).unwrap().timer_add(
        flush_func,
        Duration::from_secs(DEFAULT_METADATA_FLUSH_INTERVAL),
    );
}

impl<T: Clone + 'static> Qcow2Driver<T> {
    pub fn new(file: Arc<File>, aio: Aio<T>, conf: BlockProperty) -> Result<Self> {
        let sync_aio = Rc::new(RefCell::new(SyncAioInfo::new(file.clone(), conf.clone())?));
        Ok(Self {
            driver: FileDriver::new(file, aio, conf),
            sync_aio: sync_aio.clone(),
            header: QcowHeader::default(),
            table: Qcow2Table::new(sync_aio.clone()),
            refcount: RefCount::new(sync_aio.clone()),
            snapshot: InternalSnapshot::new(sync_aio),
            status: Arc::new(Mutex::new(BlockStatus::Init)),
        })
    }

    pub fn load_metadata(&mut self, conf: BlockProperty) -> Result<()> {
        self.load_header()
            .with_context(|| "Failed to load header")?;
        self.header.check().with_context(|| "Invalid header")?;
        self.table
            .init_table_info(&self.header, &conf)
            .with_context(|| "Failed to create qcow2 table")?;
        self.table
            .load_l1_table()
            .with_context(|| "Failed to load l1 table")?;
        self.refcount.init_refcount_info(&self.header, &conf);
        self.load_refcount_table()
            .with_context(|| "Failed to load refcount table")?;
        self.snapshot.set_cluster_size(self.header.cluster_size());
        self.snapshot
            .load_snapshot_table(
                self.header.snapshots_offset,
                self.header.nb_snapshots,
                false,
            )
            .with_context(|| "Failed to load snapshot table")?;
        Ok(())
    }

    /// Load the snapshot table (public wrapper for the dump-qcow2 command).
    pub fn dump_load_snapshot_table(&mut self) -> Result<()> {
        if self.header.nb_snapshots as usize > QCOW2_MAX_SNAPSHOTS {
            bail!(
                "Snapshot count {} exceeds the limit {}",
                self.header.nb_snapshots,
                QCOW2_MAX_SNAPSHOTS
            );
        }
        self.snapshot.set_cluster_size(self.header.cluster_size());

        // The full snapshot table size can't be known until every entry has been
        // read (entries are variable-length), so the whole table can't be
        // range-checked up front. Check the first cluster instead. Snapshots
        // rarely exceed one cluster in practice.
        //
        // TODO: use a more complete check.
        if self.header.nb_snapshots > 0 {
            self.dump_check_range(self.header.snapshots_offset, self.header.cluster_size())?;
        }
        self.snapshot.load_snapshot_table(
            self.header.snapshots_offset,
            self.header.nb_snapshots,
            false,
        )?;
        Ok(())
    }

    /// Load the refcount table (dump-qcow2 wrapper).
    pub fn dump_load_refcount_table(&mut self) -> Result<()> {
        let bytes = u64::from(self.header.refcount_table_clusters)
            .checked_mul(self.header.cluster_size())
            .with_context(|| {
                format!(
                    "Refcount table clusters {} * cluster size {} overflow",
                    self.header.refcount_table_clusters,
                    self.header.cluster_size()
                )
            })?;
        self.dump_check_range(self.header.refcount_table_offset, bytes)?;
        self.load_refcount_table()
    }

    /// Validate that a range [offset, offset+size) is cluster-aligned and
    /// within the file.
    fn dump_check_range(&mut self, offset: u64, size: u64) -> Result<()> {
        let cluster_size = self.header.cluster_size();
        if offset == 0 && size != 0 {
            bail!("Offset is 0 for a non-empty metadata region");
        }
        if !is_aligned(cluster_size, offset) {
            bail!(
                "Offset 0x{:x} is not aligned to cluster size {}",
                offset,
                cluster_size
            );
        }
        let file_size = self.driver.disk_size()?;
        let end = offset
            .checked_add(size)
            .with_context(|| format!("Offset 0x{:x} + size {} overflow", offset, size))?;
        if end > file_size {
            bail!(
                "Range [0x{:x}, 0x{:x}) is out of file (size 0x{:x})",
                offset,
                end,
                file_size
            );
        }
        Ok(())
    }

    /// Read `count` 8-byte table entries from disk at the given offset,
    /// bypassing cache (dump-qcow2 primitive for L1 tables and L2 tables).
    pub fn dump_read_table_entries(&mut self, offset: u64, count: u64) -> Result<Vec<u64>> {
        let bytes = count
            .checked_mul(ENTRY_SIZE)
            .with_context(|| format!("Entry count {} * {} overflow", count, ENTRY_SIZE))?;
        self.dump_check_range(offset, bytes)?;
        self.sync_aio.borrow_mut().read_ctrl_cluster(offset, count)
    }

    /// Read a raw refcount block from disk at the given offset, bypassing cache.
    pub fn dump_read_refcount_block(&mut self, block_offset: u64) -> Result<Vec<u16>> {
        let cluster_size = self.header.cluster_size() as usize;
        self.dump_check_range(block_offset, cluster_size as u64)?;
        let mut buf = vec![0u8; cluster_size];
        self.sync_aio
            .borrow_mut()
            .read_buffer(block_offset, &mut buf)?;
        let mut entries = Vec::with_capacity(cluster_size / 2);
        for i in (0..cluster_size).step_by(2) {
            entries.push(BigEndian::read_u16(&buf[i..i + 2]));
        }
        Ok(entries)
    }

    pub fn flush(&mut self) -> Result<()> {
        trace::qcow2_flush(&self.driver.block_prop.id);
        self.table.flush()?;
        self.refcount.flush()
    }

    pub fn drop_dirty_caches(&mut self) {
        self.table.drop_dirty_caches();
        self.refcount.drop_dirty_caches();
        self.table.load_l1_table().unwrap_or_else(|e| {
            error!(
                "Failed to reload l1 table for dropping unused changes, {:?}",
                e
            )
        });
    }

    pub fn load_header(&mut self) -> Result<()> {
        let mut buf = vec![0; QcowHeader::len()];
        self.sync_aio.borrow_mut().read_buffer(0, &mut buf)?;
        self.header = QcowHeader::from_vec(&buf)?;
        if self.header.backing_file_size != 0 {
            bail!("Backing file is not supported now");
        }
        Ok(())
    }

    pub fn load_refcount_table(&mut self) -> Result<()> {
        let sz = u64::from(self.header.refcount_table_clusters)
            * (self.header.cluster_size() / ENTRY_SIZE);
        self.refcount.refcount_table = self
            .sync_aio
            .borrow_mut()
            .read_ctrl_cluster(self.header.refcount_table_offset, sz)?;
        for block_offset in &self.refcount.refcount_table {
            if *block_offset == 0 {
                continue;
            }
            let rfb_offset = block_offset & REFCOUNT_TABLE_OFFSET_MASK;
            self.refcount.refcount_table_map.insert(rfb_offset, 1);
        }
        Ok(())
    }

    // NOTE: L2 table must be allocated.
    fn get_l2_entry(&mut self, guest_offset: u64) -> Result<u64> {
        let l2_index = self.table.get_l2_table_index(guest_offset);
        if let Some(entry) = self.table.get_l2_table_cache_entry(guest_offset) {
            entry.borrow_mut().get_entry_map(l2_index as usize)
        } else {
            let l2_address = self.table.get_l1_table_entry(guest_offset)? & L1_TABLE_OFFSET_MASK;
            if l2_address == 0 {
                bail!("L2 table is unallocated when get l2 cache");
            }
            let l2_cluster = self.load_cluster(l2_address)?;
            let l2_table = Rc::new(RefCell::new(CacheTable::new(
                l2_address,
                l2_cluster,
                ENTRY_SIZE_U64,
            )?));
            let res = l2_table.borrow_mut().get_entry_map(l2_index as usize)?;
            self.table.cache_l2_table(l2_table)?;
            Ok(res)
        }
    }

    fn get_continuous_address(
        &mut self,
        guest_offset: u64,
        expect_len: u64,
    ) -> Result<(Qcow2ClusterType, u64, u64)> {
        let begin = round_down(guest_offset, self.header.cluster_size())
            .with_context(|| format!("invalid offset {}", guest_offset))?;
        let end = round_up(guest_offset + expect_len, self.header.cluster_size())
            .with_context(|| format!("invalid offset {} len {}", guest_offset, expect_len))?;
        let clusters = (end - begin) / self.header.cluster_size();
        if clusters == 0 {
            bail!(
                "Failed to get continuous address offset {} len {}",
                guest_offset,
                expect_len
            );
        }
        let mut host_start: u64 = 0;
        let mut first_cluster_type = Qcow2ClusterType::Unallocated;
        let mut cnt: u64 = 0;
        while cnt < clusters {
            let offset = cnt * self.header.cluster_size();
            let l2_entry = self.get_l2_entry(begin + offset)?;
            let cluster_type = Qcow2ClusterType::get_cluster_type(l2_entry);
            let cluster_addr = l2_entry & L2_TABLE_OFFSET_MASK;
            if cnt == 0 {
                host_start = cluster_addr;
                first_cluster_type = cluster_type;
            } else if cluster_addr != host_start + offset || cluster_type != first_cluster_type {
                break;
            }
            cnt += 1;
        }
        let sz = cnt * self.header.cluster_size() - self.offset_into_cluster(guest_offset);
        let actual_len = std::cmp::min(expect_len, sz);
        Ok((
            first_cluster_type,
            host_start + self.offset_into_cluster(guest_offset),
            actual_len,
        ))
    }

    pub fn host_offset_for_read(&mut self, guest_offset: u64, req_len: u64) -> Result<HostRange> {
        // Request not support cross l2 table.
        let l2_max_len = self
            .table
            .get_l2_table_max_remain_size(guest_offset, self.offset_into_cluster(guest_offset));
        let size = std::cmp::min(req_len, l2_max_len);
        let l2_address = self.table.get_l1_table_entry(guest_offset)? & L1_TABLE_OFFSET_MASK;
        if l2_address == 0 {
            return Ok(HostRange::DataNotInit(size));
        }
        let (cluster_type, host_start, bytes) = self.get_continuous_address(guest_offset, size)?;
        match cluster_type {
            Qcow2ClusterType::Compressed => bail!("Reading compressed clusters is not supported"),
            t if t.is_read_zero() => Ok(HostRange::DataNotInit(bytes)),
            _ => Ok(HostRange::DataAddress(host_start, bytes)),
        }
    }

    fn zero_host_cluster(&mut self, addr: u64) -> Result<()> {
        let cluster_size = self.header.cluster_size();
        let ret = raw_write_zeroes(
            self.sync_aio.borrow_mut().file.as_raw_fd(),
            addr as usize,
            cluster_size,
        );
        if ret < 0 {
            let zero_buf = vec![0_u8; cluster_size as usize];
            self.sync_aio.borrow_mut().write_buffer(addr, &zero_buf)?;
        }
        self.sync_aio.borrow().metadata_barrier()?;
        Ok(())
    }

    fn host_offset_for_write(&mut self, guest_offset: u64, nbytes: u64) -> Result<u64> {
        let mut need_check = false;
        let l2_index = self.table.get_l2_table_index(guest_offset);
        let l2_table = self.get_table_cluster(guest_offset)?;
        let mut l2_entry = l2_table.borrow_mut().get_entry_map(l2_index as usize)?;
        let old_l2_entry = l2_entry;
        // StratoVirt does not support compressed clusters. Their descriptor is not a host
        // cluster offset, so the cluster can be neither written in place nor copied.
        if Qcow2ClusterType::get_cluster_type(l2_entry) == Qcow2ClusterType::Compressed {
            bail!("Writing compressed clusters is not supported");
        }
        let cluster_size = self.header.cluster_size();
        let zero_alloc = l2_entry & QCOW2_OFLAG_ZERO != 0 && l2_entry & L2_TABLE_OFFSET_MASK != 0;
        // A write covering the whole aligned cluster overwrites every byte, so a
        // ZeroAlloc cluster does not need to be zeroed before the flag is cleared.
        let whole_cluster = self.offset_into_cluster(guest_offset) == 0 && nbytes == cluster_size;
        l2_entry &= !QCOW2_OFLAG_ZERO;
        let mut cluster_addr = l2_entry & L2_TABLE_OFFSET_MASK;
        if cluster_addr != 0 && !is_aligned(cluster_size, cluster_addr) {
            bail!(
                "Host offset {} is unaligned to cluster size {}",
                cluster_addr,
                cluster_size
            );
        }
        // A full-cluster write overwrites every byte of the newly allocated host
        // cluster, so zeroing it on allocation is unnecessary. A partial write
        // must zero the new cluster so its unwritten tail keeps reading as zero:
        // the cluster was unallocated or ZeroPlain before, and a recycled host
        // cluster may still contain stale data.
        //
        // Zeroing does not help crash consistency for the data being written:
        // 1. If the process exits abnormally (process killed, host power loss,
        //    etc.) before the L2 entry is updated, the on-disk L2 entry still
        //    points to the old cluster, so the new data cluster is never read;
        //    whether it is zeroed makes no difference.
        // 2. If the process exits abnormally after the L2 entry is updated but
        //    before the real data is written into the data cluster, the next
        //    StratoVirt run will read dirty data instead of the real data here.
        //    Zeroing does not help: the zeros themselves would be that dirty
        //    data, so it is pointless.
        // 3. With buffered IO, even if the L2 entry is updated and the real data
        //    IO has already returned, a host power loss may still prevent the data
        //    from being flushed to the physical disk. This has no solution unless
        //    every IO is synchronized (equivalent to direct IO).
        let mut zero_existing_cluster = false;
        if cluster_addr == 0 {
            let new_addr = self.alloc_cluster(1, !whole_cluster)?;
            l2_entry = new_addr | QCOW2_OFFSET_COPIED;
            cluster_addr = new_addr & L2_TABLE_OFFSET_MASK;
        } else if l2_entry & QCOW2_OFFSET_COPIED == 0 {
            // Copy on write for data cluster.
            let new_data_addr = self.alloc_cluster(1, false)?;
            if zero_alloc {
                if !whole_cluster {
                    self.zero_host_cluster(new_data_addr)?;
                }
            } else if nbytes < cluster_size {
                let data = self.load_cluster(cluster_addr)?;
                self.sync_aio
                    .borrow_mut()
                    .write_buffer(new_data_addr, &data)?;
            }
            self.refcount
                .update_refcount(cluster_addr, 1, -1, false, &Qcow2DiscardType::Other)?;
            l2_entry = new_data_addr | QCOW2_OFFSET_COPIED;
            cluster_addr = new_data_addr & L2_TABLE_OFFSET_MASK;
        } else {
            // An allocated entry with ZERO set may hold stale on-disk data; the
            // whole cluster must be zeroed before the flag is cleared unless the
            // write overwrites the whole cluster.
            if zero_alloc && !whole_cluster {
                zero_existing_cluster = true;
            }
            need_check = true;
        }

        if need_check && self.check_overlap(0, cluster_addr, nbytes) != 0 {
            bail!(
                "Failed to check overlap when getting host offset, addr: 0x{:x}, size: {}",
                cluster_addr,
                nbytes
            );
        }
        // Delay zeroing until after check_overlap: cluster_addr comes from an on-disk
        // L2 entry and may alias metadata if the image is corrupt.
        if zero_existing_cluster {
            self.zero_host_cluster(cluster_addr)?;
        }
        if l2_entry != old_l2_entry {
            self.table
                .update_l2_table(l2_table, l2_index as usize, l2_entry)?;
        }

        Ok(cluster_addr + self.offset_into_cluster(guest_offset))
    }

    /// Extend the l1 table.
    pub fn grow_l1_table(&mut self, new_l1_size: u64) -> Result<()> {
        let old_l1_size = u64::from(self.header.l1_size);
        if new_l1_size <= old_l1_size {
            return Ok(());
        }
        if new_l1_size > MAX_L1_SIZE / ENTRY_SIZE {
            bail!("L1 size {} is too large", new_l1_size);
        }

        info!(
            "Resize the l1 table size from {} to {}",
            old_l1_size, new_l1_size
        );

        // Copy data from old l1 table.
        let cluster_size = self.header.cluster_size();
        let old_l1_table_size = old_l1_size * ENTRY_SIZE;
        let old_l1_table_clusters = div_round_up(old_l1_table_size, cluster_size).unwrap();
        let old_l1_table_offset = self.header.l1_table_offset;
        let new_l1_table_size = new_l1_size * ENTRY_SIZE;
        let new_l1_table_clusters = div_round_up(new_l1_table_size, cluster_size).unwrap();
        let new_l1_table_offset = self.alloc_cluster(new_l1_table_clusters, true)?;
        let mut new_l1_table = vec![0_u64; new_l1_size as usize];
        new_l1_table[..(old_l1_size as usize)]
            .copy_from_slice(&self.table.l1_table[..(old_l1_size as usize)]);

        let ret = self.check_overlap(0, new_l1_table_offset, new_l1_table_size);
        if ret != 0 {
            bail!("Write on metadata(overlap with {:?})", ret);
        }
        self.refcount.flush()?;
        self.sync_aio
            .borrow_mut()
            .write_ctrl_cluster(new_l1_table_offset, &new_l1_table)?;
        self.sync_aio.borrow().metadata_barrier()?;

        // Update the message information, includes:
        // entry size of l1 table and active l1 table offset.
        // 4 bytes for l1 size and 8 bytes for l1 table offset.
        let mut buf = vec![0; 12];
        BigEndian::write_u32(&mut buf[0..4], new_l1_size as u32);
        BigEndian::write_u64(&mut buf[4..12], new_l1_table_offset);
        self.sync_aio
            .borrow_mut()
            .write_buffer(offset_of!(QcowHeader, l1_size) as u64, &buf)?;
        self.sync_aio.borrow().metadata_barrier()?;
        self.header.l1_size = new_l1_size as u32;
        self.header.l1_table_offset = new_l1_table_offset;
        self.table.l1_size = new_l1_size as u32;
        self.table.l1_table_offset = new_l1_table_offset;
        self.table.l1_table = new_l1_table;

        self.free_cluster(
            old_l1_table_offset,
            old_l1_table_clusters,
            true,
            &Qcow2DiscardType::Other,
        )
    }

    /// Obtaining the target entry for guest offset.
    /// If the corresponding entry didn't cache, it will be read from the disk synchronously.
    /// Input: guest offset.
    /// Output: target entry.
    pub fn get_table_cluster(&mut self, guest_offset: u64) -> Result<Rc<RefCell<CacheTable>>> {
        let l1_index = self.table.get_l1_table_index(guest_offset);
        if l1_index >= u64::from(self.header.l1_size) {
            bail!("Need to grow l1 table size.");
        }

        let l1_entry = self.table.get_l1_table_entry(guest_offset)?;
        let mut l2_address = l1_entry & L1_TABLE_OFFSET_MASK;
        // Align to cluster size.
        if (l2_address & (self.header.cluster_size() - 1)) != 0 {
            bail!(
                "L2 table offset {} unaligned(L1 index: {})",
                l2_address,
                l1_index
            );
        }

        if l1_entry & QCOW2_OFFSET_COPIED == 0 {
            // Alloc a new l2_table.
            let old_l2_offset = l1_entry & L1_TABLE_OFFSET_MASK;
            let new_l2_offset = self.alloc_cluster(1, false)?;
            let l2_cluster: Vec<u8> =
                if let Some(entry) = self.table.get_l2_table_cache_entry(guest_offset) {
                    entry.borrow().get_value().to_vec()
                } else if old_l2_offset != 0 {
                    self.load_cluster(l2_address)?
                } else {
                    vec![0_u8; self.header.cluster_size() as usize]
                };
            self.sync_aio
                .borrow_mut()
                .write_buffer(new_l2_offset, &l2_cluster)?;
            self.sync_aio.borrow().metadata_barrier()?;
            let l2_cache_entry = Rc::new(RefCell::new(CacheTable::new(
                new_l2_offset,
                l2_cluster,
                ENTRY_SIZE_U64,
            )?));
            self.table.cache_l2_table(l2_cache_entry)?;

            // Update l1_table.
            self.table
                .update_l1_table(l1_index as usize, new_l2_offset | QCOW2_OFFSET_COPIED);
            self.table.save_l1_table()?;

            // Decrease the refcount of the old table.
            if old_l2_offset != 0 {
                self.refcount.update_refcount(
                    old_l2_offset,
                    1,
                    -1,
                    true,
                    &Qcow2DiscardType::Other,
                )?;
            }
            // Get the offset of the newly-allocated l2 table.
            l2_address = new_l2_offset;
        }

        // Cache hit.
        if let Some(entry) = self.table.l2_table_cache.get(l2_address) {
            return Ok(entry.clone());
        }
        // Cache miss.
        let l2_cluster = self.load_cluster(l2_address)?;
        let l2_table_entry = Rc::new(RefCell::new(CacheTable::new(
            l2_address,
            l2_cluster,
            ENTRY_SIZE_U64,
        )?));
        self.table.cache_l2_table(l2_table_entry.clone())?;
        Ok(l2_table_entry)
    }

    /// Write back to disk synchronously, with a range no greater than cluster size.
    fn sync_write_bytes(&mut self, guest_offset: u64, buf: &[u8]) -> Result<()> {
        if buf.len() > self.header.cluster_size() as usize
            || guest_offset as usize + buf.len() > self.virtual_disk_size() as usize
        {
            bail!("Buffer size: is out of range",);
        }
        // Return if the address is not allocated.
        let host_offset = self.host_offset_for_write(guest_offset, buf.len() as u64)?;
        self.sync_aio.borrow_mut().write_buffer(host_offset, buf)?;
        Ok(())
    }

    /// Write zero data to cluster data as many as possible, and return the total number of
    /// cluster.
    /// Note: the guest offset should align to cluster size.
    fn zero_in_l2_slice(&mut self, guest_offset: u64, nb_cluster: u64, unmap: bool) -> Result<u64> {
        // Zero flag is only support by version 3.
        // If this flag is not supported, then  transfer write_zero to discard.
        // Qcow2 v2 has no zero flag; without a backing file, discarding the
        // cluster is the only way to make it read as zero, regardless of unmap.
        if self.header.version < 3 {
            return self.discard_in_l2_slice(guest_offset, nb_cluster, &Qcow2DiscardType::Request);
        }

        let l2_index = self.table.get_l2_table_index(guest_offset);
        let l2_slice_size = self.header.cluster_size() >> ENTRY_BITS;
        let nb_cluster = std::cmp::min(nb_cluster, l2_slice_size - l2_index);
        let table_entry = self.get_table_cluster(guest_offset)?;
        for i in 0..nb_cluster {
            let new_l2_index = l2_index + i;
            let old_l2_entry = table_entry
                .borrow_mut()
                .get_entry_map(new_l2_index as usize)?;
            let entry_type = Qcow2ClusterType::get_cluster_type(old_l2_entry);
            // Compressed clusters are not supported. Reject the cluster before its entry is
            // changed: the change is written back right away, even if freeing the cluster
            // fails afterwards, and the cluster would silently turn into zeros.
            if entry_type == Qcow2ClusterType::Compressed {
                bail!("Compressed is not supported");
            }
            let mut new_l2_entry = old_l2_entry;
            let should_unmap = unmap && entry_type.is_allocated();
            if should_unmap {
                new_l2_entry = 0;
            }
            new_l2_entry |= QCOW2_OFLAG_ZERO;

            if new_l2_entry == old_l2_entry {
                continue;
            }

            self.table
                .update_l2_table(table_entry.clone(), new_l2_index as usize, new_l2_entry)?;
            if should_unmap {
                self.qcow2_free_cluster(old_l2_entry, &Qcow2DiscardType::Request)?;
            }
        }
        Ok(nb_cluster)
    }

    /// Discard the data as many as possibale, and return the total number of cluster.
    /// Note: the guest_offset should align to cluster size.
    fn discard_in_l2_slice(
        &mut self,
        guest_offset: u64,
        nb_cluster: u64,
        discard_type: &Qcow2DiscardType,
    ) -> Result<u64> {
        let l2_index = self.table.get_l2_table_index(guest_offset);
        let l2_slice_size = self.header.cluster_size() >> ENTRY_BITS;
        let nb_cluster = std::cmp::min(nb_cluster, l2_slice_size - l2_index);
        let table_entry = self.get_table_cluster(guest_offset)?;
        for i in 0..nb_cluster {
            let new_l2_index = l2_index + i;
            let old_l2_entry = table_entry
                .borrow_mut()
                .get_entry_map(new_l2_index as usize)?;
            let entry_type = Qcow2ClusterType::get_cluster_type(old_l2_entry);
            // Same as in zero_in_l2_slice: never change the entry of a compressed cluster.
            if entry_type == Qcow2ClusterType::Compressed {
                bail!("Compressed is not supported");
            }
            let mut new_l2_entry = old_l2_entry;

            if entry_type.is_allocated() {
                new_l2_entry = if self.header.version >= 3 {
                    QCOW2_OFLAG_ZERO
                } else {
                    0
                };
            }
            if new_l2_entry == old_l2_entry {
                continue;
            }

            // Update l2 entry.
            self.table
                .update_l2_table(table_entry.clone(), new_l2_index as usize, new_l2_entry)?;

            // Decrease the refcount.
            self.qcow2_free_cluster(old_l2_entry, discard_type)?;
        }
        Ok(nb_cluster)
    }

    /// Update refount of cluster, if the value is equal to 0,
    /// then clear the cluster.
    pub fn qcow2_free_cluster(
        &mut self,
        l2_entry: u64,
        discard_type: &Qcow2DiscardType,
    ) -> Result<()> {
        let cluster_type = Qcow2ClusterType::get_cluster_type(l2_entry);
        match cluster_type {
            Qcow2ClusterType::ZeroAlloc | Qcow2ClusterType::Normal => {
                let offset = l2_entry & L2_TABLE_OFFSET_MASK;
                let nbytes = self.header.cluster_size();
                // Align to cluster size.
                if !is_aligned(nbytes, offset) {
                    bail!(
                        "Host offset {} is unaligned to cluster size {}",
                        offset,
                        nbytes
                    );
                }
                self.free_cluster(offset, 1, false, discard_type)?;
            }
            Qcow2ClusterType::Compressed => {
                bail!("Compressed is not supported");
            }
            _ => {}
        }
        Ok(())
    }

    fn offset_into_cluster(&self, guest_offset: u64) -> u64 {
        guest_offset & (self.header.cluster_size() - 1)
    }

    pub(crate) fn load_cluster(&mut self, addr: u64) -> Result<Vec<u8>> {
        if !is_aligned(self.header.cluster_size(), addr) {
            bail!("Cluster address not aligned {}", addr);
        }
        let mut buf = vec![0_u8; self.header.cluster_size() as usize];
        self.sync_aio.borrow_mut().read_buffer(addr, &mut buf)?;
        Ok(buf)
    }

    fn virtual_disk_size(&self) -> u64 {
        self.header.size
    }

    fn cluster_aligned_bytes(&self, addr: u64, cnt: u64) -> u64 {
        let offset = self.offset_into_cluster(addr);
        std::cmp::min(cnt, self.header.cluster_size() - offset)
    }

    pub fn alloc_cluster(&mut self, clusters: u64, write_zero: bool) -> Result<u64> {
        if !self.refcount.discard_list.is_empty() {
            self.refcount.sync_process_discards(OpCode::Discard);
        }

        let size = clusters * self.header.cluster_size();
        let addr = self
            .refcount
            .alloc_clusters_with_ref(&mut self.header, size)?;
        let ret = self.check_overlap(0, addr, size);
        if ret != 0 {
            bail!(
                "Failed to check overlap when allocing clusterk, ret is {}, addr: 0x{:x}, size: {}",
                ret,
                addr,
                size
            );
        }
        // Commit i_size before the clearing pwrite below: a pwrite past the
        // current i_size auto-extends it without fsync, so committing first
        // avoids leaving the tail cluster's i_size uncommitted.
        self.sync_aio.borrow().preallocate_file_size(addr + size)?;
        if write_zero {
            clear_host_range(&self.sync_aio, self.header.cluster_size(), addr, size)?;
            // Flush extent-map changes above. preallocate_file_size only syncs
            // i_size before the fallocate, so the barrier is still required.
            self.sync_aio.borrow().metadata_barrier()?;
        }
        Ok(addr)
    }

    fn check_request(&self, offset: usize, nbytes: u64) -> Result<()> {
        if offset as u64 > self.virtual_disk_size() {
            bail!("Invalid offset {}", offset);
        }
        let end = (offset as u64)
            .checked_add(nbytes)
            .with_context(|| format!("Invalid offset {} or size {}", offset, nbytes))?;
        if end > self.virtual_disk_size() {
            bail!("Request over limit {}", end);
        }
        Ok(())
    }

    fn free_cluster(
        &mut self,
        addr: u64,
        clusters: u64,
        flush: bool,
        discard_type: &Qcow2DiscardType,
    ) -> Result<()> {
        self.refcount
            .update_refcount(addr, clusters, -1, flush, discard_type)
    }

    fn get_snapshot_by_name(&mut self, name: &String) -> i32 {
        self.snapshot.find_snapshot(name)
    }

    fn qcow2_apply_snapshot(&mut self, name: String) -> Result<()> {
        // Get target snapshot by name.
        let snap_id = self.get_snapshot_by_name(&name);
        if snap_id < 0 {
            bail!("Failed to load snapshots {}", name);
        }
        let snap = self.snapshot.snapshots[snap_id as usize].clone();

        // Validate snapshot table
        if u64::from(snap.l1_size) > MAX_L1_SIZE / ENTRY_SIZE {
            bail!("Snapshot L1 table too large");
        }

        // Make sure the snapshot's L1 table can actually cover the snapshot's disk size;
        // otherwise after applying it, header.size would exceed what the L1 table can map
        // and guest I/O above that limit would index l1_table out of bounds.
        let cluster_size = self.header.cluster_size();
        let l2_entries = cluster_size / ENTRY_SIZE;
        let l1_entries_needed = snap.disk_size.div_ceil(cluster_size * l2_entries);
        if u64::from(snap.l1_size) < l1_entries_needed {
            bail!(
                "Snapshot L1 table size {} too small for disk size {}",
                snap.l1_size,
                snap.disk_size
            );
        }

        if i64::MAX as u64 - u64::from(snap.l1_size) * ENTRY_SIZE < snap.l1_table_offset
            || !is_aligned(cluster_size, snap.l1_table_offset)
        {
            bail!("Snapshot L1 table offset invalid");
        }

        // Apply the l1 table of snapshot to active l1 table.
        let mut snap_l1_table = self
            .sync_aio
            .borrow_mut()
            .read_ctrl_cluster(snap.l1_table_offset, u64::from(snap.l1_size))?;
        // SAFETY: Upper limit of l1_size is decided by disk virtual size.
        snap_l1_table.resize(snap.l1_size as usize, 0);

        let cluster_size = self.header.cluster_size();
        let snap_l1_table_bytes = u64::from(snap.l1_size) * ENTRY_SIZE;
        let snap_l1_table_clusters = bytes_to_clusters(snap_l1_table_bytes, cluster_size).unwrap();
        let new_l1_table_offset = self.alloc_cluster(snap_l1_table_clusters, true)?;

        // Increase the refcount of all clusters searched by L1 table.
        self.qcow2_update_snapshot_refcount(snap.l1_table_offset, snap.l1_size as usize, 1)?;
        self.sync_aio
            .borrow_mut()
            .write_ctrl_cluster(new_l1_table_offset, &snap_l1_table)?;
        self.sync_aio.borrow().metadata_barrier()?;

        // Sync active l1 table offset of header to disk.
        let mut new_header = self.header.clone();
        new_header.l1_table_offset = new_l1_table_offset;
        new_header.l1_size = snap.l1_size;
        new_header.size = snap.disk_size;
        self.sync_aio
            .borrow_mut()
            .write_buffer(0, &new_header.to_vec())?;
        self.sync_aio.borrow().metadata_barrier()?;

        let old_l1_table_offset = self.header.l1_table_offset;
        let old_l1_size = self.header.l1_size;
        self.header = new_header;
        self.table.l1_table_offset = new_l1_table_offset;
        self.table.l1_size = snap.l1_size;
        self.table.l1_table = snap_l1_table;
        self.table.l1_table_map.clear();
        for l1_entry in self.table.l1_table.iter() {
            let addr = l1_entry & L1_TABLE_OFFSET_MASK;
            self.table.l1_table_map.insert(addr, 1);
        }

        self.qcow2_update_snapshot_refcount(old_l1_table_offset, old_l1_size as usize, -1)?;

        // Free the snaphshot L1 table.
        let old_l1_table_clusters =
            bytes_to_clusters(u64::from(old_l1_size) * ENTRY_SIZE, cluster_size).unwrap();
        self.refcount.update_refcount(
            old_l1_table_offset,
            old_l1_table_clusters,
            -1,
            false,
            &Qcow2DiscardType::Snapshot,
        )?;

        // Update flag of QCOW2_OFFSET_COPIED in current active l1 table, as it has been changed.
        self.qcow2_update_snapshot_refcount(
            self.header.l1_table_offset,
            self.header.l1_size as usize,
            0,
        )?;

        self.flush()?;
        self.table.save_l1_table()?;

        // Discard unused clusters.
        self.refcount.sync_process_discards(OpCode::Discard);

        Ok(())
    }

    fn qcow2_delete_snapshot(&mut self, name: String) -> Result<SnapshotInfo> {
        let snapshot_idx = self.get_snapshot_by_name(&name);
        if snapshot_idx < 0 {
            bail!("Snapshot with name {} does not exist", name);
        }

        // Record the old snapshot table size which will be used to free these old snapshot table clusters.
        let cluster_size = self.header.cluster_size();
        let old_snapshot_table_clusters =
            bytes_to_clusters(self.snapshot.snapshot_size, cluster_size).unwrap();

        // Delete snapshot information in memory.
        let snap = self.snapshot.del_snapshot(snapshot_idx as usize);

        // Alloc new cluster to save snapshots(except the deleted one) to disk.
        let mut new_snapshots_offset = 0_u64;
        let new_snapshot_table_clusters =
            bytes_to_clusters(self.snapshot.snapshot_size, cluster_size).unwrap();
        if self.snapshot.snapshots_number() > 0 {
            new_snapshots_offset = self.alloc_cluster(new_snapshot_table_clusters, true)?;
            self.snapshot
                .save_snapshot_table(new_snapshots_offset, Some(&snap), false)?;
        }
        self.snapshot.snapshot_table_offset = new_snapshots_offset;

        // Decrease the refcounts of clusters referenced by the snapshot.
        self.qcow2_update_snapshot_refcount(snap.l1_table_offset, snap.l1_size as usize, -1)?;

        // Free the snaphshot L1 table.
        let l1_table_clusters =
            bytes_to_clusters(u64::from(snap.l1_size) * ENTRY_SIZE, cluster_size).unwrap();
        self.refcount.update_refcount(
            snap.l1_table_offset,
            l1_table_clusters,
            -1,
            false,
            &Qcow2DiscardType::Snapshot,
        )?;

        // Update the flag of the L1/L2 table entries.
        self.qcow2_update_snapshot_refcount(
            self.header.l1_table_offset,
            self.header.l1_size as usize,
            0,
        )?;

        // Free the cluster of the old snapshot table.
        self.refcount.update_refcount(
            self.header.snapshots_offset,
            old_snapshot_table_clusters,
            -1,
            false,
            &Qcow2DiscardType::Snapshot,
        )?;

        // Flush the cache of the refcount block and l2 table.
        self.flush()?;

        self.table.save_l1_table()?;

        // Update the snapshot information in qcow2 header.
        self.update_snapshot_info_in_header(new_snapshots_offset, -1)?;

        // Discard unused clusters.
        self.refcount.sync_process_discards(OpCode::Discard);

        Ok(SnapshotInfo {
            id: snap.id.to_string(),
            name: snap.name.clone(),
            vm_state_size: u64::from(snap.vm_state_size),
            date_sec: snap.date_sec,
            date_nsec: snap.date_nsec,
            vm_clock_nsec: snap.vm_clock_nsec,
            icount: snap.icount,
        })
    }

    fn qcow2_create_snapshot(&mut self, name: String, vm_clock_nsec: u64) -> Result<()> {
        // The on-disk name size is u16; longer names corrupt the entry.
        if name.len() > u16::MAX as usize {
            bail!("Snapshot name is too long: {} bytes", name.len());
        }
        if self.get_snapshot_by_name(&name) >= 0 {
            bail!("Snapshot {} exists!", name);
        }
        if self.snapshot.snapshots_number() >= QCOW2_MAX_SNAPSHOTS {
            bail!(
                "The number of snapshots exceed the maximum limit {}",
                QCOW2_MAX_SNAPSHOTS
            );
        }

        // Alloc cluster and copy L1 table for snapshot.
        let cluster_size = self.header.cluster_size();
        let l1_table_len = u64::from(self.header.l1_size) * ENTRY_SIZE;
        let l1_table_clusters = bytes_to_clusters(l1_table_len, cluster_size).unwrap();
        let new_l1_table_offset = self.alloc_cluster(l1_table_clusters, true)?;
        self.sync_aio
            .borrow_mut()
            .write_ctrl_cluster(new_l1_table_offset, &self.table.l1_table)?;

        // Increase the refcount of all clusters searched by L1 table.
        self.qcow2_update_snapshot_refcount(
            self.header.l1_table_offset,
            self.header.l1_size as usize,
            1,
        )?;

        // Alloc new snapshot table.
        let (date_sec, date_nsec) = gettime()?;
        // Note: The `Snapshots` chapter in Qcow2 spec states:
        // Snapshot table entry:
        // Byte 16 - 19: Time at which the snapshot was taken in seconds since the
        //               Epoch
        // Byte 20 - 23: Subsecond part of the time at which the snapshot was taken
        //               in nanoseconds
        //
        // 32 bits of seconds can represent a range of approximately 136 years since 1970.
        // It's enough for current use. If an incorrect host time is used to inject error,
        // there may be an issue of inaccurate creation time in the snapshot description.
        // Considering compatibility, this issue of inaccurate time is acceptable.
        let snap = QcowSnapshot {
            l1_table_offset: new_l1_table_offset,
            l1_size: self.header.l1_size,
            id: self.snapshot.find_new_snapshot_id(),
            name,
            disk_size: self.virtual_disk_size(),
            vm_state_size: 0,
            date_sec: date_sec as u32,
            date_nsec: date_nsec as u32,
            vm_clock_nsec,
            icount: u64::MAX,
            extra_data_size: size_of::<QcowSnapshotExtraData>() as u32,
        };
        let old_snapshot_table_len = self.snapshot.snapshot_size;
        let snapshot_table_clusters =
            bytes_to_clusters(old_snapshot_table_len + snap.get_size(), cluster_size).unwrap();
        let new_snapshots_offset = self.alloc_cluster(snapshot_table_clusters, true)?;
        info!(
            "Snapshot table offset: old(0x{:x}) -> new(0x{:x})",
            self.header.snapshots_offset, new_snapshots_offset,
        );

        // Append the new snapshot to the snapshot table and write new snapshot table to file.
        self.snapshot
            .save_snapshot_table(new_snapshots_offset, Some(&snap), true)?;

        // Free the old snapshot table cluster if snapshot exists.
        if self.header.snapshots_offset != 0 {
            let clusters = bytes_to_clusters(old_snapshot_table_len, cluster_size).unwrap();
            self.refcount.update_refcount(
                self.header.snapshots_offset,
                clusters,
                -1,
                false,
                &Qcow2DiscardType::Snapshot,
            )?;
        }

        // Flush the cache of the refcount block and l1/l2 table.
        self.flush()?;

        self.table.save_l1_table()?;

        // Update snapshot offset and num in qcow2 header.
        self.update_snapshot_info_in_header(new_snapshots_offset, 1)?;

        // Add and update snapshot information in memory.
        self.snapshot.add_snapshot(snap);
        self.snapshot.snapshot_table_offset = new_snapshots_offset;

        // Discard unused clusters.
        self.refcount.sync_process_discards(OpCode::Discard);

        Ok(())
    }

    fn update_snapshot_info_in_header(&mut self, snapshot_offset: u64, add: i32) -> Result<()> {
        let mut new_header = self.header.clone();
        new_header.snapshots_offset = snapshot_offset;
        new_header.nb_snapshots = (new_header.nb_snapshots as i32 + add) as u32;
        self.sync_aio.borrow().metadata_barrier()?;
        self.sync_aio
            .borrow_mut()
            .write_buffer(0, &new_header.to_vec())?;
        self.header.snapshots_offset = new_header.snapshots_offset;
        self.header.nb_snapshots = new_header.nb_snapshots;
        self.sync_aio.borrow().metadata_barrier()?;

        Ok(())
    }

    /// Write the modified snapshots back to disk
    /// 1. Alloc a new space for new snapshot table.
    /// 2. Write the snapshots to the new space.
    /// 3. Free the old snapshot table.
    /// 4. Modify qcow2 header.
    pub(crate) fn write_snapshots_to_disk(&mut self) -> Result<()> {
        let cluster_size = self.header.cluster_size();
        let snapshot_size = self.snapshot.snapshot_size;
        let snapshot_clusters = bytes_to_clusters(snapshot_size, cluster_size).unwrap();
        let new_nb_snapshots = self.snapshot.snapshots.len() as u32;
        let mut new_snapshot_offset = 0_u64;
        if snapshot_clusters != 0 {
            new_snapshot_offset = self.alloc_cluster(snapshot_clusters, true)?;
            info!(
                "Snapshot table offset: old(0x{:x}) -> new(0x{:x})",
                self.header.snapshots_offset, new_snapshot_offset,
            );

            // Write new snapshots to disk.
            let mut snap_buf = Vec::new();
            for snap in &self.snapshot.snapshots {
                snap_buf.append(&mut snap.gen_snapshot_table_entry());
            }
            self.sync_aio
                .borrow_mut()
                .write_buffer(new_snapshot_offset, &snap_buf)?;
        }

        let old_snapshot_offset = self.header.snapshots_offset;
        // Free the old snapshot table cluster if snapshot exists.
        if self.header.snapshots_offset != 0 {
            self.refcount.update_refcount(
                old_snapshot_offset,
                snapshot_clusters,
                -1,
                false,
                &Qcow2DiscardType::Snapshot,
            )?;
        }

        // Flush the cache of the refcount block and l1/l2 table.
        self.flush()?;
        self.sync_aio.borrow().metadata_barrier()?;

        // Update snapshot offset and num in qcow2 header.
        let mut new_header = self.header.clone();
        new_header.snapshots_offset = new_snapshot_offset;
        new_header.nb_snapshots = new_nb_snapshots;
        self.sync_aio
            .borrow_mut()
            .write_buffer(0, &new_header.to_vec())?;
        self.sync_aio.borrow().metadata_barrier()?;

        self.snapshot.snapshot_table_offset = new_snapshot_offset;
        self.header.snapshots_offset = new_header.snapshots_offset;
        self.header.nb_snapshots = new_header.nb_snapshots;
        Ok(())
    }

    /// Update the refcounts of all clusters searched by l1_table_offset.
    fn qcow2_update_snapshot_refcount(
        &mut self,
        l1_table_offset: u64,
        l1_table_size: usize,
        added: i32,
    ) -> Result<()> {
        debug!(
            "Update snapshot refcount: l1 table offset {:x}, active header l1 table addr {:x}, add {}",
            l1_table_offset,
            self.header.l1_table_offset,
            added
        );

        let mut l1_table = if l1_table_offset != self.header.l1_table_offset {
            // Read snapshot l1 table from qcow2 file.
            self.sync_aio
                .borrow_mut()
                .read_ctrl_cluster(l1_table_offset, l1_table_size as u64)?
        } else {
            self.table.l1_table.clone()
        };

        let mut old_l2_table_offset: u64;
        for (i, l1_entry) in l1_table.iter_mut().enumerate().take(l1_table_size) {
            let mut l2_table_offset = *l1_entry;
            if l2_table_offset == 0 {
                // No l2 table.
                continue;
            }
            old_l2_table_offset = l2_table_offset;
            l2_table_offset &= L1_TABLE_OFFSET_MASK;

            if self.refcount.offset_into_cluster(l2_table_offset) != 0 {
                bail!(
                    "L2 table offset {:x} unaligned (L1 index {})!",
                    l2_table_offset,
                    i
                );
            }

            if !self.table.l2_table_cache.contains_keys(l2_table_offset) {
                let l2_cluster = self.load_cluster(l2_table_offset)?;
                let l2_table_entry = Rc::new(RefCell::new(CacheTable::new(
                    l2_table_offset,
                    l2_cluster,
                    ENTRY_SIZE_U64,
                )?));
                self.table.cache_l2_table(l2_table_entry)?;
            }

            let cached_l2_table = self.table.l2_table_cache.get(l2_table_offset).unwrap();
            let entry_num = cached_l2_table.borrow().get_entry_num();
            let cloned_table = cached_l2_table.clone();
            for idx in 0..entry_num {
                let l2_entry = cloned_table.borrow().get_entry_map(idx)?;
                let mut new_l2_entry = l2_entry & !QCOW2_OFFSET_COPIED;
                let data_cluster_offset = new_l2_entry & L2_TABLE_OFFSET_MASK;
                if data_cluster_offset == 0 {
                    // Unallocated data cluster.
                    continue;
                }
                if self.refcount.offset_into_cluster(data_cluster_offset) != 0 {
                    bail!(
                        "Cluster offset 0x{:x} unaligned, (L2 table offset 0x{:x}, L2 index {})!",
                        data_cluster_offset,
                        l2_table_offset,
                        idx
                    );
                }

                if added != 0 {
                    // Update Data Cluster refcount.
                    self.refcount.update_refcount(
                        data_cluster_offset,
                        1,
                        added,
                        false,
                        &Qcow2DiscardType::Snapshot,
                    )?;
                }

                let refcount = self.refcount.get_refcount(data_cluster_offset)?;
                if refcount == 1 {
                    new_l2_entry |= QCOW2_OFFSET_COPIED;
                }
                if l2_entry != new_l2_entry {
                    self.table
                        .update_l2_table(cloned_table.clone(), idx, new_l2_entry)?;
                }
            }

            if added != 0 {
                // Update L2 table cluster refcount.
                self.refcount.update_refcount(
                    l2_table_offset,
                    1,
                    added,
                    false,
                    &Qcow2DiscardType::Snapshot,
                )?;
            }

            let refcount = self.refcount.get_refcount(l2_table_offset)?;
            if refcount == 1 {
                l2_table_offset |= QCOW2_OFFSET_COPIED;
            }
            if l2_table_offset != old_l2_table_offset {
                *l1_entry = l2_table_offset;
                if l1_table_offset == self.header.l1_table_offset {
                    self.table.update_l1_table(i, l2_table_offset);
                }
            }
        }

        Ok(())
    }

    fn qcow2_list_snapshots(&self) -> String {
        let mut snap_strs = format!(
            "{:<10}{:<17}{:>8}{:>20}{:>13}{:>11}\r\n",
            "ID", "TAG", "VM SIZE", "DATE", "VM CLOCK", "ICOUNT"
        );
        for snap in &self.snapshot.snapshots {
            let id_str = snap.id.to_string();
            let name_str = snap.name.clone();
            // Note: vm state size is not needed in disk snapshot, so it's "0 B".
            let vm_size_str = snap.vm_state_size.to_string();
            let icount_str = match snap.icount {
                u64::MAX => "".to_string(),
                _ => snap.icount.to_string(),
            };

            let date = get_format_time(i64::from(snap.date_sec));
            let date_str = format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                date[0], date[1], date[2], date[3], date[4], date[5]
            );

            let vm_clock_secs = snap.vm_clock_nsec / 1_000_000_000;
            let vm_clock_str = format!(
                "{:02}:{:02}:{:02}.{:02}",
                vm_clock_secs / 3600,
                (vm_clock_secs / 3600) % 60,
                vm_clock_secs % 60,
                (vm_clock_secs / 1_000_000) % 1000
            );

            let snap_str = format!(
                "{:<9} {:<16} {:>6} B{:>20}{:>13}{:>11}\r\n",
                id_str, name_str, vm_size_str, date_str, vm_clock_str, icount_str
            );
            snap_strs += &snap_str;
        }
        snap_strs
    }

    // Check if there exist intersection between given address range and qcow2 metadata.
    // Returns 0 for no overlap, the flag of the overlapped metadata, or -1 for an invalid range.
    pub(crate) fn check_overlap(&self, ignore: u64, offset: u64, size: u64) -> i64 {
        let check = DEFAULT_QCOW2_METADATA_OVERLAP_CHECK & !ignore;
        if check == 0 {
            return 0;
        }

        let cluster_size = self.header.cluster_size();
        if check & METADATA_OVERLAP_CHECK_MAINHEADER != 0 && offset < cluster_size {
            return METADATA_OVERLAP_CHECK_MAINHEADER as i64;
        }

        let size = match round_up(
            self.refcount.offset_into_cluster(offset) + size,
            cluster_size,
        ) {
            Some(size) => size as usize,
            None => return -1,
        };
        let offset = self.refcount.start_of_cluster(offset) as usize;
        if usize::MAX - offset < size {
            // Ensure there exist no overflow.
            return -1;
        }

        // ranges_overlap() fails only when a metadata range overflows, which means
        // the metadata is invalid.
        if check & METADATA_OVERLAP_CHECK_ACTIVEL1 != 0 && self.header.l1_size != 0 {
            match ranges_overlap(
                offset,
                size,
                self.header.l1_table_offset as usize,
                self.header.l1_size as usize * ENTRY_SIZE as usize,
            ) {
                Ok(true) => return METADATA_OVERLAP_CHECK_ACTIVEL1 as i64,
                Ok(false) => {}
                Err(_) => return -1,
            }
        }

        if check & METADATA_OVERLAP_CHECK_ACTIVEL2 != 0 {
            let num = size as u64 / cluster_size;
            for i in 0..num {
                let addr = offset as u64 + i * cluster_size;
                if self.table.l1_table_map.contains_key(&addr) {
                    return METADATA_OVERLAP_CHECK_ACTIVEL2 as i64;
                }
            }
        }

        if check & METADATA_OVERLAP_CHECK_REFCOUNTTABLE != 0 {
            match ranges_overlap(
                offset,
                size,
                self.header.refcount_table_offset as usize,
                self.header.refcount_table_clusters as usize * cluster_size as usize,
            ) {
                Ok(true) => return METADATA_OVERLAP_CHECK_REFCOUNTTABLE as i64,
                Ok(false) => {}
                Err(_) => return -1,
            }
        }

        if check & METADATA_OVERLAP_CHECK_REFCOUNTBLOCK != 0 {
            let num = size as u64 / cluster_size;
            for i in 0..num {
                let addr = offset as u64 + i * cluster_size;
                if self.refcount.refcount_table_map.contains_key(&addr) {
                    return METADATA_OVERLAP_CHECK_REFCOUNTBLOCK as i64;
                }
            }
        }

        if check & METADATA_OVERLAP_CHECK_SNAPSHOTTABLE != 0 {
            match ranges_overlap(
                offset,
                size,
                self.snapshot.snapshot_table_offset as usize,
                self.snapshot.snapshot_size as usize,
            ) {
                Ok(true) => return METADATA_OVERLAP_CHECK_SNAPSHOTTABLE as i64,
                Ok(false) => {}
                Err(_) => return -1,
            }
        }

        if check & METADATA_OVERLAP_CHECK_INACTIVEL1 != 0 {
            for snap in &self.snapshot.snapshots {
                match ranges_overlap(
                    offset,
                    size,
                    snap.l1_table_offset as usize,
                    snap.l1_size as usize * ENTRY_SIZE as usize,
                ) {
                    Ok(true) => return METADATA_OVERLAP_CHECK_INACTIVEL1 as i64,
                    Ok(false) => {}
                    Err(_) => return -1,
                }
            }
        }

        0
    }
}

pub fn bytes_to_clusters(size: u64, cluster_sz: u64) -> Result<u64> {
    div_round_up(size, cluster_sz)
        .with_context(|| format!("Failed to div round up, size is {}", size))
}

pub trait InternalSnapshotOps: Send + Sync {
    fn create_snapshot(&mut self, name: String, vm_clock_nsec: u64) -> Result<()>;
    fn delete_snapshot(&mut self, name: String) -> Result<SnapshotInfo>;
    fn apply_snapshot(&mut self, name: String) -> Result<()>;
    fn list_snapshots(&self) -> String;
    fn get_status(&self) -> Arc<Mutex<BlockStatus>>;
    fn rename_snapshot(
        &mut self,
        old_snapshot_name: String,
        new_snapshot_name: String,
    ) -> Result<()>;
}

impl<T: Clone + 'static> InternalSnapshotOps for Qcow2Driver<T> {
    fn create_snapshot(&mut self, name: String, vm_clock_nsec: u64) -> Result<()> {
        // Flush the dirty metadata first, so it can drop dirty caches for reverting
        // when creating snapshot failed.
        self.flush()?;
        self.qcow2_create_snapshot(name, vm_clock_nsec)
            .inspect_err(|_e| {
                self.drop_dirty_caches();
            })
    }

    fn delete_snapshot(&mut self, name: String) -> Result<SnapshotInfo> {
        // Flush the dirty metadata first, so it can drop dirty caches for reverting
        // when deleting snapshot failed.
        self.flush()?;
        self.qcow2_delete_snapshot(name).inspect_err(|_e| {
            self.drop_dirty_caches();
        })
    }

    fn apply_snapshot(&mut self, name: String) -> Result<()> {
        self.flush()?;
        self.qcow2_apply_snapshot(name).inspect_err(|_e| {
            self.drop_dirty_caches();
        })
    }

    fn list_snapshots(&self) -> String {
        self.qcow2_list_snapshots()
    }

    fn get_status(&self) -> Arc<Mutex<BlockStatus>> {
        self.status.clone()
    }

    fn rename_snapshot(
        &mut self,
        old_snapshot_name: String,
        new_snapshot_name: String,
    ) -> Result<()> {
        // The on-disk name size is u16; longer names corrupt the entry.
        if new_snapshot_name.len() > u16::MAX as usize {
            bail!(
                "Snapshot name is too long: {} bytes",
                new_snapshot_name.len()
            );
        }
        if self.get_snapshot_by_name(&new_snapshot_name) != -1 {
            bail!("New snapshot name {} exits!", new_snapshot_name);
        }

        let snap_id = self.get_snapshot_by_name(&old_snapshot_name);
        if snap_id < 0 {
            bail!("Snapshot name {} doesn't exit!", old_snapshot_name);
        }

        // Update snapshot info in memory. Note: Stratovirt-img will exit if next actions fail.
        // And these modified snapshot information in memory will not affect.
        self.snapshot.snapshots[snap_id as usize].name = new_snapshot_name;

        // Write new snapshot info to new snapshot table.
        let old_snapshots_offset = self.header.snapshots_offset;
        let cluster_size = self.header.cluster_size();
        let snapshot_table_len = self.snapshot.snapshot_size;
        let snapshot_table_clusters = bytes_to_clusters(snapshot_table_len, cluster_size).unwrap();
        let new_snapshots_offset = self.alloc_cluster(snapshot_table_clusters, true)?;
        self.snapshot
            .save_snapshot_table(new_snapshots_offset, None, true)?;

        // Update the snapshot information in qcow2 header.
        self.update_snapshot_info_in_header(new_snapshots_offset, 0)?;

        // Delete old snapshot: Free the cluster of the old snapshot table.
        self.refcount.update_refcount(
            old_snapshots_offset,
            snapshot_table_clusters,
            -1,
            false,
            &Qcow2DiscardType::Snapshot,
        )?;
        self.flush()?;

        // Discard unused clusters.
        self.refcount.sync_process_discards(OpCode::Discard);

        Ok(())
    }
}

// SAFETY: Send and Sync is not auto-implemented for raw pointer type in Aio.
// We use Arc<Mutex<Qcow2Driver<T>>> to allow used in multi-threading.
unsafe impl<T: Clone + 'static> Send for Qcow2Driver<T> {}
// SAFETY: The reason is same as above.
unsafe impl<T: Clone + 'static> Sync for Qcow2Driver<T> {}

impl<T: Clone + Send + Sync> Qcow2Driver<T> {
    fn qcow2_cluster_discard(&mut self, offset: u64, nbytes: u64, args: T) -> Result<()> {
        let cluster_bits = self.header.cluster_bits;
        let cluster_size = self.header.cluster_size();
        let mut nb_cluster = nbytes >> cluster_bits;
        let mut host_offset = offset;

        while nb_cluster > 0 {
            match self.discard_in_l2_slice(host_offset, nb_cluster, &Qcow2DiscardType::Request) {
                Ok(cleared) => {
                    nb_cluster -= cleared;
                    host_offset += cleared * cluster_size;
                }
                Err(e) => {
                    error!("Discard in l2 slice: {:?}", e);
                    break;
                }
            }
        }

        self.table.flush().unwrap_or_else(|e| {
            error!(
                "Flush l2 table cache failed while discarding clusters, {:?}",
                e
            )
        });
        self.refcount.flush().unwrap_or_else(|e| {
            error!(
                "Flush refcount block failed when discarding clusters, {:?}",
                e
            )
        });

        self.process_discards(args, OpCode::Discard, false)
    }

    /// Align to cluster size and write zeroes.
    fn qcow2_cluster_write_zeroes(&mut self, offset: u64, nbytes: u64, unmap: bool) -> Result<()> {
        // Offset and offset + nbytes should align to cluster size.
        if !is_aligned(self.header.cluster_size(), offset | nbytes) {
            return Ok(());
        }

        let mut nb_cluster = bytes_to_clusters(nbytes, self.header.cluster_size())?;
        let mut guest_offset = offset;
        while nb_cluster > 0 {
            match self.zero_in_l2_slice(guest_offset, nb_cluster, unmap) {
                Ok(cleared) => {
                    nb_cluster -= cleared;
                    guest_offset += cleared * self.header.cluster_size();
                }
                Err(e) => {
                    error!("Write zero: {:?}", e);
                    break;
                }
            }
        }

        self.table
            .flush()
            .unwrap_or_else(|e| error!("Flush l2 table cache failed when writing zeroes, {:?}", e));
        self.refcount
            .flush()
            .unwrap_or_else(|e| error!("Flush refcount block failed when writing zeroes, {:?}", e));
        Ok(())
    }

    fn process_discards(&mut self, completecb: T, opcode: OpCode, unmap: bool) -> Result<()> {
        trace::qcow2_process_discards(&self.driver.block_prop.id, &opcode, unmap);
        let mut req_list = Vec::new();
        for task in self.refcount.discard_list.iter() {
            req_list.push(CombineRequest {
                iov: Vec::new(),
                offset: task.offset,
                nbytes: task.nbytes,
            })
        }

        match opcode {
            OpCode::Discard => {
                self.driver
                    .discard(req_list, completecb)
                    .unwrap_or_else(|e| error!("Discard failed: {}", e));
            }
            OpCode::WriteZeroes => {
                self.driver
                    .write_zeroes(req_list, completecb, unmap)
                    .unwrap_or_else(|e| error!("Write zero failed: {}", e));
            }
            _ => {
                bail!("Unsuppoerted opcode: {:?}", opcode);
            }
        }
        self.refcount.discard_list.clear();
        Ok(())
    }
}

impl<T: Clone + Send + Sync> BlockDriverOps<T> for Qcow2Driver<T> {
    fn create_image(&mut self, options: &CreateOptions) -> Result<String> {
        let qcow2_options = options.qcow2()?;
        let cluster_size = qcow2_options.cluster_size;
        let refcount_bytes = qcow2_options.refcount_bits / 8;

        let rc_table_offset: u64 = cluster_size;
        let rc_block_offset: u64 = cluster_size * 2;
        let mut rc_table: Vec<u8> = Vec::new();
        let mut rc_block: Vec<u8> = Vec::new();
        let zero_buf: Vec<u8> = vec![0_u8; cluster_size as usize];
        rc_table.append(&mut rc_block_offset.to_be_bytes().to_vec());

        // Init image with 3 clusters(Header + refcount table + refcount block)
        let count = match refcount_bytes {
            1 => 1_u8.to_be_bytes().to_vec(),
            2 => 1_u16.to_be_bytes().to_vec(),
            4 => 1_u32.to_be_bytes().to_vec(),
            8 => 1_u64.to_be_bytes().to_vec(),
            _ => {
                bail!("Refcount bytes {:?} is invalid", refcount_bytes);
            }
        };
        for _ in 0..3 {
            rc_block.append(&mut count.clone());
        }

        let header = QcowHeader {
            magic: QCOW_MAGIC,
            version: qcow2_options.version,
            backing_file_offset: 0,
            backing_file_size: 0,
            cluster_bits: qcow2_options.cluster_size.trailing_zeros(),
            size: 0,
            crypt_method: 0,
            l1_size: 0,
            l1_table_offset: 0,
            refcount_table_offset: rc_table_offset,
            refcount_table_clusters: 1,
            nb_snapshots: 0,
            snapshots_offset: 0,
            incompatible_features: 0,
            compatible_features: 0,
            autoclear_features: 0,
            refcount_order: qcow2_options.refcount_bits.trailing_zeros(),
            header_length: std::mem::size_of::<QcowHeader>() as u32,
        };

        let conf = options.conf.clone();
        self.table
            .init_table_info(&header, &conf)
            .with_context(|| "Failed to create qcow2 table")?;
        self.refcount.init_refcount_info(&header, &conf);
        self.snapshot.set_cluster_size(header.cluster_size());
        self.header = header;

        // Header.
        self.driver.file.set_len(3 * cluster_size)?;

        // Write zero.
        for i in 0..3 {
            let offset = i * cluster_size;
            self.driver.file.as_ref().seek(SeekFrom::Start(offset))?;
            self.driver.file.as_ref().write_all(&zero_buf.to_vec())?
        }
        self.driver.file.as_ref().rewind()?;
        self.driver.file.as_ref().write_all(&self.header.to_vec())?;

        // Refcount table.
        self.driver
            .file
            .as_ref()
            .seek(SeekFrom::Start(cluster_size))?;
        self.driver.file.as_ref().write_all(&rc_table)?;

        // Refcount block table.
        self.driver
            .file
            .as_ref()
            .seek(SeekFrom::Start(cluster_size * 2))?;
        self.driver.file.as_ref().write_all(&rc_block)?;

        // Create qcow2 driver.
        self.load_refcount_table()?;

        // Expand image to the new size.
        self.resize(qcow2_options.img_size)?;

        let image_info = format!(
            "fmt=qcow2 cluster_size={} extended_l2=off compression_type=zlib size={} lazy_refcounts=off refcount_bits={}",
            qcow2_options.cluster_size,
            qcow2_options.img_size,
            qcow2_options.refcount_bits
        );
        Ok(image_info)
    }

    fn query_image(&mut self, info: &mut ImageInfo) -> Result<()> {
        info.format = "qcow2".to_string();
        info.virtual_size = self.disk_size()?;
        info.actual_size = self.driver.actual_size()?;
        info.cluster_size = Some(self.header.cluster_size());

        if !self.snapshot.snapshots.is_empty() {
            info.snap_lists = Some(self.qcow2_list_snapshots());
        }
        Ok(())
    }

    fn check_image(&mut self, res: &mut CheckResult, quite: bool, fix: u64) -> Result<()> {
        let cluster_size = self.header.cluster_size();
        let refcount_order = self.header.refcount_order;
        let entry_bytes = ((1 << refcount_order) / 8) as usize;
        let file_len = self.driver.disk_size().unwrap();
        let nb_clusters = div_round_up(file_len, cluster_size).unwrap();
        let mut qcow2_check = Qcow2Check::new(fix, quite, entry_bytes, nb_clusters as usize);

        self.check_read_snapshot_table(res, quite, fix)?;

        let mut ret = self.check_refcounts(&mut qcow2_check);
        if ret.is_err() {
            res.merge_result(&qcow2_check.res);
            return ret;
        }

        ret = self.check_fix_snapshot_table(res, quite, fix);
        res.merge_result(&qcow2_check.res);
        ret
    }

    fn read_vectored(&mut self, iovec: Vec<Iovec>, offset: usize, completecb: T) -> Result<()> {
        let nbytes = get_iov_size(&iovec);
        self.check_request(offset, nbytes)
            .with_context(|| " Invalid read request")?;
        trace::block_read_vectored(&self.driver.block_prop.id, offset, nbytes);

        let mut left = iovec;
        let mut req_list: Vec<CombineRequest> = Vec::new();
        let mut copied: u64 = 0;
        while copied < nbytes {
            let pos = offset as u64 + copied;
            match self.host_offset_for_read(pos, nbytes - copied) {
                Ok(HostRange::DataAddress(host_offset, cnt)) => {
                    let (begin, end) = iovecs_split(left, cnt);
                    left = end;
                    req_list.push(CombineRequest {
                        iov: begin,
                        offset: host_offset,
                        nbytes: cnt,
                    });
                    copied += cnt;
                }
                Ok(HostRange::DataNotInit(cnt)) => {
                    let (begin, end) = iovecs_split(left, cnt);
                    left = end;
                    // SAFETY: iovecs is generated by address_space.
                    unsafe { iovec_write_zero(&begin) };
                    copied += cnt;
                }
                Err(e) => {
                    error!("Failed to read vectored: {:?}", e);
                    return self.driver.complete_request(OpCode::Preadv, -1, completecb);
                }
            }
        }

        self.driver.read_vectored(req_list, completecb)
    }

    fn write_vectored(&mut self, iovec: Vec<Iovec>, offset: usize, completecb: T) -> Result<()> {
        let nbytes = get_iov_size(&iovec);
        self.check_request(offset, nbytes)
            .with_context(|| " Invalid write request")?;
        trace::block_write_vectored(&self.driver.block_prop.id, offset, nbytes);

        let mut req_list: Vec<CombineRequest> = Vec::new();
        let mut copied: u64 = 0;
        while copied < nbytes {
            let pos = offset as u64 + copied;
            let count = self.cluster_aligned_bytes(pos, nbytes - copied);
            let host_offset = match self.host_offset_for_write(pos, count) {
                Ok(host_offset) => host_offset,
                Err(e) => {
                    error!("Failed to write vectored: {:?}", e);
                    return self
                        .driver
                        .complete_request(OpCode::Pwritev, -1, completecb);
                }
            };
            if let Some(end) = req_list.last_mut() {
                if end.offset + end.nbytes == host_offset {
                    end.nbytes += count;
                    copied += count;
                    continue;
                }
            }
            req_list.push(CombineRequest {
                iov: Vec::new(),
                offset: host_offset,
                nbytes: count,
            });
            copied += count;
        }

        if req_list.is_empty() {
            bail!("Request list is empty!");
        }

        let mut left = iovec;
        for req in req_list.iter_mut() {
            let (begin, end) = iovecs_split(left, req.nbytes);
            req.iov = begin;
            left = end;
        }

        self.driver.write_vectored(req_list, completecb)
    }

    fn datasync(&mut self, completecb: T) -> Result<()> {
        trace::block_datasync(&self.driver.block_prop.id);
        self.flush()
            .unwrap_or_else(|e| error!("Flush failed when syncing data, {:?}", e));
        self.driver.datasync(completecb)
    }

    fn disk_size(&mut self) -> Result<u64> {
        Ok(self.virtual_disk_size())
    }

    fn discard(&mut self, offset: usize, nbytes: u64, completecb: T) -> Result<()> {
        trace::block_discard(&self.driver.block_prop.id, offset, nbytes);
        // Align to cluster_size.
        let file_size = self.header.size;
        let align_size = self.header.cluster_size();
        let mut offset_start = std::cmp::min(offset as u64, file_size);
        let offset_end = std::cmp::min(offset as u64 + nbytes, file_size);
        let mut bytes = offset_end
            .checked_sub(offset_start)
            .with_context(|| format!("Discard :{} out of range: {}", offset_end, file_size))?;
        let head_align = (align_size - offset_start % align_size) % align_size;
        let tail_align = offset_end % align_size;
        if head_align + tail_align >= bytes {
            bytes = 0;
        } else {
            bytes -= head_align;
            bytes -= tail_align;
        }
        offset_start += head_align;

        self.qcow2_cluster_discard(offset_start, bytes, completecb)
    }

    fn write_zeroes(
        &mut self,
        offset: usize,
        nbytes: u64,
        completecb: T,
        unmap: bool,
    ) -> Result<()> {
        trace::block_write_zeroes(&self.driver.block_prop.id, offset, nbytes, unmap);
        let file_size = self.header.size;
        let align_size = self.header.cluster_size();
        let mut offset_start = std::cmp::min(offset as u64, file_size);
        let offset_end = std::cmp::min(offset_start + nbytes, file_size);
        let mut total_bytes = offset_end.checked_sub(offset_start).with_context(|| {
            format!(
                "Write zeroes: offset: {} nbytes: {} out of range",
                offset, nbytes
            )
        })?;
        let mut head = offset_start % align_size;
        let tail = offset_end % align_size;

        while total_bytes > 0 {
            let mut num = total_bytes;
            if head != 0 {
                num = std::cmp::min(num, align_size - head);
                head = (head + num) % align_size;
            } else if tail != 0 && num > align_size {
                num -= tail;
            }

            // Writing buffer with zero to disk for the addr that
            // is not aligned with cluster size.
            // The write order is: head -> offset align to cluster size -> tail.
            if !is_aligned(self.header.cluster_size(), offset_start | num) {
                let buf: Vec<u8> = vec![0; num as usize];
                if let Err(e) = self.sync_write_bytes(offset_start, &buf) {
                    error!("Write zero failed: {:?}", e);
                    break;
                }
            } else if let Err(e) = self.qcow2_cluster_write_zeroes(offset_start, num, unmap) {
                error!("Write zero failed: {:?}", e);
                break;
            }

            total_bytes -= num;
            offset_start += num;
        }
        self.process_discards(completecb, OpCode::WriteZeroes, unmap)
    }

    fn flush_request(&mut self) -> Result<()> {
        trace::block_flush_request(&self.driver.block_prop.id);
        self.driver.flush_request()
    }

    fn resize(&mut self, new_size: u64) -> Result<()> {
        if !is_aligned(SECTOR_SIZE, new_size) {
            bail!(
                "The new size {} is not aligned to {}",
                new_size,
                SECTOR_SIZE
            );
        }

        if !self.snapshot.snapshots.is_empty() && self.header.version < 3 {
            bail!("Can't resize a version 2 image with snapshots");
        }

        let old_size = self.virtual_disk_size();
        if new_size == old_size {
            return Ok(());
        }

        let cluster_size = self.header.cluster_size();
        // Number of l1 table entries.
        let l1_entry_size = cluster_size * (cluster_size / ENTRY_SIZE);
        let new_l1_size = div_round_up(new_size, l1_entry_size).unwrap();

        self.grow_l1_table(new_l1_size)?;

        // Write the size information back to the disk.
        // The field of size in header needs 8 bytes.
        let mut buf = vec![0; 8];
        BigEndian::write_u64(&mut buf, new_size);
        self.sync_aio
            .borrow_mut()
            .write_buffer(offset_of!(QcowHeader, size) as u64, &buf)?;
        self.header.size = new_size;

        self.flush()?;
        self.sync_aio.borrow().metadata_barrier()?;
        Ok(())
    }

    fn get_inflight(&self) -> Arc<AtomicU64> {
        self.driver.incomplete.clone()
    }

    fn register_io_event(
        &mut self,
        broken: Arc<AtomicBool>,
        error_cb: BlockIoErrorCallback,
    ) -> Result<()> {
        self.driver.register_io_event(broken, error_cb)
    }

    fn unregister_io_event(&mut self) -> Result<()> {
        self.driver.unregister_io_event()
    }

    fn get_status(&mut self) -> Arc<Mutex<BlockStatus>> {
        self.status.clone()
    }

    fn get_address_alloc_status(
        &mut self,
        offset: u64,
        bytes: u64,
    ) -> Result<(BlockAllocStatus, u64)> {
        match self.host_offset_for_read(offset, bytes)? {
            HostRange::DataNotInit(size) => Ok((BlockAllocStatus::ZERO, size)),
            HostRange::DataAddress(_, size) => Ok((BlockAllocStatus::DATA, size)),
        }
    }
}

pub fn is_aligned(cluster_sz: u64, offset: u64) -> bool {
    offset & (cluster_sz - 1) == 0
}

#[cfg(test)]
mod test {
    use std::{
        fs::remove_file,
        io::{Seek, SeekFrom, Write},
        os::{
            linux::fs::MetadataExt,
            unix::{fs::OpenOptionsExt, prelude::FileExt},
        },
    };

    use super::*;
    use machine_manager::config::DiskFormat;
    use util::{
        aio::{iov_to_buf_direct, Iovec, WriteZeroesState},
        file::get_file_alignment,
    };

    const CLUSTER_SIZE: u64 = 64 * 1024;

    pub struct TestImage {
        pub img_bits: u64,
        pub cluster_bits: u64,
        pub path: String,
        pub file: File,
    }

    impl TestImage {
        fn new(path: &str, img_bits: u64, cluster_bits: u64) -> TestImage {
            let cluster_sz: u64 = 1 << cluster_bits;
            let img_size: u64 = 1 << img_bits;
            let l1_entry_size: u64 = 1 << (cluster_bits * 2 - 3);
            let l1_size = (img_size + l1_entry_size - 1) / l1_entry_size;
            let header = QcowHeader {
                magic: crate::qcow2::header::QCOW_MAGIC,
                version: 3,
                backing_file_offset: 0,
                backing_file_size: 0,
                cluster_bits: cluster_bits as u32,
                size: 1 << img_bits,
                crypt_method: 0,
                l1_size: l1_size as u32,
                l1_table_offset: 3 * cluster_sz,
                refcount_table_offset: cluster_sz,
                refcount_table_clusters: 1,
                nb_snapshots: 0,
                snapshots_offset: 0,
                incompatible_features: 0,
                compatible_features: 0,
                autoclear_features: 0,
                refcount_order: 4,
                header_length: std::mem::size_of::<QcowHeader>() as u32,
            };

            let mut file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_CREAT | libc::O_TRUNC)
                .open(path)
                .unwrap();
            file.set_len(cluster_sz * 3 + u64::from(header.l1_size) * ENTRY_SIZE)
                .unwrap();
            let zero_buf =
                vec![0_u8; (cluster_sz * 3 + u64::from(header.l1_size) * ENTRY_SIZE) as usize];
            file.write_all(&zero_buf).unwrap();
            file.seek(SeekFrom::Start(0)).unwrap();
            file.write_all(&header.to_vec()).unwrap();

            // Cluster 1 is the refcount table.
            assert_eq!(header.refcount_table_offset, cluster_sz);
            let mut refcount_table = [0_u8; ENTRY_SIZE as usize];
            BigEndian::write_u64(&mut refcount_table, cluster_sz * 2);
            file.seek(SeekFrom::Start(cluster_sz)).unwrap();
            file.write_all(&refcount_table).unwrap();

            // Clusters which has been allocated.
            assert_eq!(header.refcount_order, 4);
            let clusters =
                3 + ((header.l1_size * ENTRY_SIZE as u32 + cluster_sz as u32 - 1) >> cluster_bits);
            let mut refcount_block = Vec::new();
            for _ in 0..clusters {
                refcount_block.push(0x00);
                refcount_block.push(0x01);
            }
            file.seek(SeekFrom::Start(cluster_sz * 2)).unwrap();
            file.write_all(&refcount_block).unwrap();

            TestImage {
                img_bits,
                cluster_bits,
                path: path.to_string(),
                file,
            }
        }

        fn create_qcow2_driver(&self, conf: BlockProperty) -> Qcow2Driver<()> {
            let file = Arc::new(
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&self.path)
                    .unwrap(),
            );
            let aio = Aio::new(
                Arc::new(SyncAioInfo::complete_func),
                util::aio::AioEngine::Off,
                None,
            )
            .unwrap();
            let mut qcow2_driver = Qcow2Driver::new(file, aio, conf.clone()).unwrap();
            qcow2_driver.load_metadata(conf).unwrap();
            qcow2_driver
        }

        /// Write full the disk with value disorderly.
        fn write_full_disk(&self, qcow2_driver: &mut Qcow2Driver<()>, value: u8) -> Result<()> {
            let buf = vec![value; 1 << self.cluster_bits];
            // Simulate discontinuity of host offset.
            let mod_range = 2;
            for mod_value in 0..mod_range {
                for i in 0..1 << (self.img_bits - self.cluster_bits) {
                    if i % mod_range == mod_value {
                        let offset: u64 = i * (1 << self.cluster_bits);
                        qcow2_write(qcow2_driver, &buf, offset as usize)?;
                    }
                }
            }
            Ok(())
        }

        fn get_disk_size(&mut self) -> Result<u64> {
            let meta_data = self.file.metadata()?;
            let blk_size = meta_data.st_blocks() * DEFAULT_SECTOR_SIZE;
            Ok(blk_size)
        }
    }

    impl Drop for TestImage {
        fn drop(&mut self) {
            remove_file(&self.path).unwrap()
        }
    }

    fn vec_is_zero(vec: &[u8]) -> bool {
        for elem in vec {
            if elem != &0 {
                return false;
            }
        }
        true
    }

    struct TestData {
        data: u8,
        sz: usize,
    }

    impl TestData {
        fn new(data: u8, sz: usize) -> Self {
            Self { data, sz }
        }
    }

    struct TestRwCase {
        riovec: Vec<Iovec>,
        wiovec: Vec<Iovec>,
        data: Vec<TestData>,
        offset: usize,
        sz: u64,
    }

    pub fn create_qcow2(path: &str) -> (TestImage, Qcow2Driver<()>) {
        let mut image = TestImage::new(path, 30, 16);
        let file = Arc::new(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .unwrap(),
        );
        let aio = Aio::new(
            Arc::new(SyncAioInfo::complete_func),
            util::aio::AioEngine::Off,
            None,
        )
        .unwrap();
        let (req_align, buf_align) = get_file_alignment(&image.file, true).unwrap();
        let conf = BlockProperty {
            id: path.to_string(),
            format: DiskFormat::Qcow2,
            iothread: None,
            direct: true,
            req_align,
            buf_align,
            discard: false,
            write_zeroes: WriteZeroesState::Off,
            l2_cache_size: None,
            refcount_cache_size: None,
        };
        image.file = file.try_clone().unwrap();
        let mut qcow2_driver = Qcow2Driver::new(file, aio, conf.clone()).unwrap();
        qcow2_driver.load_metadata(conf).unwrap();
        (image, qcow2_driver)
    }

    fn qcow2_read(qcow2: &mut Qcow2Driver<()>, buf: &mut [u8], offset: usize) -> Result<()> {
        qcow2.read_vectored(
            vec![Iovec {
                iov_base: buf.as_ptr() as u64,
                iov_len: buf.len() as u64,
            }],
            offset,
            (),
        )
    }

    fn qcow2_write(qcow2: &mut Qcow2Driver<()>, buf: &[u8], offset: usize) -> Result<()> {
        qcow2.write_vectored(
            vec![Iovec {
                iov_base: buf.as_ptr() as u64,
                iov_len: buf.len() as u64,
            }],
            offset,
            (),
        )
    }

    #[test]
    fn test_read_zero() {
        let path = "/tmp/block_backend_test_read_zero.qcow2";
        let (mut image, mut qcow2) = create_qcow2(path);
        let org_len = image.file.seek(SeekFrom::End(0)).unwrap();

        let mut buf = vec![1_u8; 128];
        qcow2_read(&mut qcow2, &mut buf, 40).unwrap();
        assert_eq!(buf, vec![0; 128]);
        let mut buf = vec![2_u8; 512];
        qcow2_read(&mut qcow2, &mut buf, 65536).unwrap();
        assert_eq!(buf, vec![0; 512]);
        for i in 0..100 {
            let sz = 100_000;
            let mut buf = vec![3_u8; sz];
            qcow2_read(&mut qcow2, &mut buf, 655350 + i * sz).unwrap();
            assert_eq!(buf, vec![0; 100_000]);
        }

        let len = image.file.seek(SeekFrom::End(0)).unwrap();
        assert_eq!(org_len, len);
    }

    #[test]
    fn test_write_single_cluster() {
        let path = "/tmp/block_backend_test_write_single_cluster.qcow2";
        let (_, mut qcow2) = create_qcow2(path);

        let wbuf = vec![7_u8; CLUSTER_SIZE as usize];
        qcow2_write(&mut qcow2, &wbuf, 0).unwrap();
        let mut rbuf = vec![0_u8; CLUSTER_SIZE as usize];
        qcow2_read(&mut qcow2, &mut rbuf, 0).unwrap();
        assert_eq!(rbuf, wbuf);
        let cnt = qcow2.refcount.get_refcount(0).unwrap();
        assert_eq!(cnt, 1);

        let wbuf = vec![5_u8; 1000];
        qcow2_write(&mut qcow2, &wbuf, 2000).unwrap();
        let mut rbuf = vec![0_u8; 1000];
        qcow2_read(&mut qcow2, &mut rbuf, 2000).unwrap();
        assert_eq!(rbuf, wbuf);
        let cnt = qcow2.refcount.get_refcount(2000).unwrap();
        assert_eq!(cnt, 1);
    }

    fn test_write_multi_cluster_helper(
        qcow2: &mut Qcow2Driver<()>,
        off: usize,
        sz: usize,
        cnt: u8,
    ) {
        let mut offset = off;
        for i in 0..cnt {
            let buf = vec![i + 1; sz];
            qcow2_write(qcow2, &buf, offset).unwrap();
            offset += buf.len();
        }
        let mut offset = off;
        for i in 0..cnt {
            let mut buf = vec![i + 1; sz];
            qcow2_read(qcow2, &mut buf, offset).unwrap();
            for (_, item) in buf.iter().enumerate() {
                assert_eq!(item, &(i + 1));
            }
            offset += buf.len();
        }
    }

    #[test]
    fn test_write_multi_cluster() {
        let path = "/tmp/block_backend_test_write_multi_cluster.qcow2";
        let (_, mut qcow2) = create_qcow2(path);

        test_write_multi_cluster_helper(&mut qcow2, 832574, 100_000, 200);
        test_write_multi_cluster_helper(&mut qcow2, 0, 16, 250);
        test_write_multi_cluster_helper(&mut qcow2, 7689, 512, 99);
        test_write_multi_cluster_helper(&mut qcow2, 56285351, 4096, 123);
    }

    #[test]
    fn test_invalid_read_write() {
        let path = "/tmp/block_backend_test_invalid_read_write.qcow2";
        let (_, mut qcow2) = create_qcow2(path);

        let mut buf = vec![0_u8; 100];
        let disk_size = qcow2.disk_size().unwrap();
        let res = qcow2_write(&mut qcow2, &buf, disk_size as usize + 1);
        assert!(res.is_err());

        let res = qcow2_read(&mut qcow2, &mut buf, disk_size as usize + 100);
        assert!(res.is_err());
    }

    #[test]
    fn test_get_l1_table_entry_out_of_range() {
        let path = "/tmp/block_backend_test_l1_entry_out_of_range.qcow2";
        let (_, qcow2) = create_qcow2(path);

        // One L1 entry maps an L2 table, i.e. cluster_size / ENTRY_SIZE clusters.
        let cluster_size = qcow2.header.cluster_size();
        let mapped_size =
            u64::from(qcow2.header.l1_size) * (cluster_size / ENTRY_SIZE) * cluster_size;

        assert!(qcow2.table.get_l1_table_entry(mapped_size - 1).is_ok());
        assert!(qcow2.table.get_l1_table_entry(mapped_size).is_err());
    }

    // StratoVirt does not support compressed clusters. Neither the read path nor the
    // write path may treat one as a normal cluster.
    #[test]
    fn test_compressed_cluster_rejected() {
        let path = "/tmp/block_backend_test_compressed_cluster.qcow2";
        let (_, mut qcow2) = create_qcow2(path);

        // Allocate the first guest cluster, then mark it as compressed.
        qcow2_write(&mut qcow2, &vec![0x5a_u8; 4096], 0).unwrap();
        let l2_table = qcow2.get_table_cluster(0).unwrap();
        let l2_entry = l2_table.borrow_mut().get_entry_map(0).unwrap();

        // The copied flag decides between writing in place and copy on write.
        for compressed_entry in [
            l2_entry | QCOW2_OFFSET_COMPRESSED,
            (l2_entry & !QCOW2_OFFSET_COPIED) | QCOW2_OFFSET_COMPRESSED,
        ] {
            qcow2
                .table
                .update_l2_table(l2_table.clone(), 0, compressed_entry)
                .unwrap();

            assert!(qcow2.host_offset_for_read(0, 4096).is_err());
            assert!(qcow2.host_offset_for_write(0, 4096).is_err());
            assert!(qcow2.host_offset_for_write(0, 512).is_err());
            // The rejected write leaves the entry untouched.
            assert_eq!(
                l2_table.borrow_mut().get_entry_map(0).unwrap(),
                compressed_entry
            );
        }
    }

    // write_zeroes and discard must leave a compressed cluster alone. Its entry must not
    // be changed before freeing the cluster fails: the change is written back right away
    // and the cluster would turn into zeros.
    #[test]
    fn test_compressed_cluster_kept_on_write_zeroes_and_discard() {
        let path = "/tmp/block_backend_test_compressed_cluster_discard.qcow2";
        let (image, mut qcow2) = create_qcow2(path);

        qcow2_write(&mut qcow2, &vec![0x5a_u8; 4096], 0).unwrap();
        let l2_table = qcow2.get_table_cluster(0).unwrap();
        let compressed_entry =
            l2_table.borrow_mut().get_entry_map(0).unwrap() | QCOW2_OFFSET_COMPRESSED;
        qcow2
            .table
            .update_l2_table(l2_table.clone(), 0, compressed_entry)
            .unwrap();
        qcow2.flush().unwrap();
        let l2_address = qcow2.table.l1_table[0] & L1_TABLE_OFFSET_MASK;

        qcow2.write_zeroes(0, 65536, (), false).unwrap();
        qcow2.discard(0, 65536, ()).unwrap();

        // The entry is unchanged, in the cache and on disk.
        assert_eq!(
            l2_table.borrow_mut().get_entry_map(0).unwrap(),
            compressed_entry
        );
        let mut buf = [0_u8; ENTRY_SIZE as usize];
        image.file.read_exact_at(&mut buf, l2_address).unwrap();
        assert_eq!(BigEndian::read_u64(&buf), compressed_entry);
    }

    fn generate_iovecs(
        buf_list: &mut Vec<Vec<u8>>,
        list: &Vec<TestData>,
    ) -> (Vec<Iovec>, Vec<Iovec>) {
        let mut riovec = Vec::new();
        let mut wiovec = Vec::new();
        for item in list {
            let buf = vec![0_u8; item.sz];
            riovec.push(Iovec::new(buf.as_ptr() as u64, buf.len() as u64));
            buf_list.push(buf);
            let buf = vec![item.data; item.sz];
            wiovec.push(Iovec::new(buf.as_ptr() as u64, buf.len() as u64));
            buf_list.push(buf);
        }
        (riovec, wiovec)
    }

    fn generate_rw_case_list() -> (Vec<TestRwCase>, Vec<Vec<u8>>) {
        let mut list = Vec::new();
        let mut buf_list = Vec::new();
        let test_data = vec![
            TestData::new(1, 100_000),
            TestData::new(2, 100_000),
            TestData::new(3, 100_000),
        ];
        let (riovec, wiovec) = generate_iovecs(&mut buf_list, &test_data);
        list.push(TestRwCase {
            riovec,
            wiovec,
            data: test_data,
            offset: 12590,
            sz: 100_000 * 3,
        });

        let test_data = vec![
            TestData::new(1, 1_000),
            TestData::new(2, 100_000),
            TestData::new(3, 10_000),
            TestData::new(4, 20_000),
            TestData::new(5, 80_000),
        ];
        let (riovec, wiovec) = generate_iovecs(&mut buf_list, &test_data);
        list.push(TestRwCase {
            riovec,
            wiovec,
            data: test_data,
            offset: 8935201,
            sz: 211_000,
        });

        (list, buf_list)
    }

    #[test]
    fn test_read_write_vectored() {
        let path = "/tmp/block_backend_test_read_write_vectored.qcow2";
        let (_, mut qcow2) = create_qcow2(path);
        let (case_list, _buf_list) = generate_rw_case_list();
        for case in &case_list {
            qcow2
                .write_vectored(case.wiovec.clone(), case.offset, ())
                .unwrap();
            qcow2
                .read_vectored(case.riovec.clone(), case.offset, ())
                .unwrap();

            let mut wbuf = vec![0; case.sz as usize];
            let mut rbuf = vec![0; case.sz as usize];
            // SAFETY: wiovec is valid.
            let wsz = unsafe { iov_to_buf_direct(&case.wiovec, 0, &mut wbuf).unwrap() };
            // SAFETY: riovec is valid.
            let rsz = unsafe { iov_to_buf_direct(&case.riovec, 0, &mut rbuf).unwrap() };
            assert_eq!(wsz, case.sz as usize);
            assert_eq!(rsz, case.sz as usize);
            assert_eq!(wbuf, rbuf);
        }
    }

    fn generate_rw_random_list() -> (Vec<TestRwCase>, Vec<Vec<u8>>) {
        let mut list = Vec::new();
        let mut buf_list = Vec::new();
        let test_data = vec![TestData::new(1, CLUSTER_SIZE as usize)];
        let (riovec, wiovec) = generate_iovecs(&mut buf_list, &test_data);
        list.push(TestRwCase {
            riovec,
            wiovec,
            data: test_data,
            offset: 0,
            sz: CLUSTER_SIZE,
        });
        let test_data = vec![TestData::new(2, CLUSTER_SIZE as usize)];
        let (riovec, wiovec) = generate_iovecs(&mut buf_list, &test_data);
        list.push(TestRwCase {
            riovec,
            wiovec,
            data: test_data,
            offset: 2 * CLUSTER_SIZE as usize,
            sz: CLUSTER_SIZE,
        });
        let test_data = vec![TestData::new(3, CLUSTER_SIZE as usize)];
        let (riovec, wiovec) = generate_iovecs(&mut buf_list, &test_data);
        list.push(TestRwCase {
            riovec,
            wiovec,
            data: test_data,
            offset: 4 * CLUSTER_SIZE as usize,
            sz: CLUSTER_SIZE,
        });
        let test_data = vec![TestData::new(4, CLUSTER_SIZE as usize)];
        let (riovec, wiovec) = generate_iovecs(&mut buf_list, &test_data);
        list.push(TestRwCase {
            riovec,
            wiovec,
            data: test_data,
            offset: CLUSTER_SIZE as usize,
            sz: CLUSTER_SIZE,
        });
        let test_data = vec![TestData::new(5, CLUSTER_SIZE as usize)];
        let (riovec, wiovec) = generate_iovecs(&mut buf_list, &test_data);
        list.push(TestRwCase {
            riovec,
            wiovec,
            data: test_data,
            offset: 3 * CLUSTER_SIZE as usize,
            sz: CLUSTER_SIZE,
        });

        (list, buf_list)
    }

    #[test]
    fn test_read_write_random() {
        let path = "/tmp/block_backend_test_read_write_random.qcow2";
        let (_, mut qcow2) = create_qcow2(path);
        let (mut case_list, _buf_list) = generate_rw_random_list();
        for case in &case_list {
            qcow2
                .write_vectored(case.wiovec.clone(), case.offset, ())
                .unwrap();
            qcow2
                .read_vectored(case.riovec.clone(), case.offset, ())
                .unwrap();

            let mut wbuf = vec![0; case.sz as usize];
            let mut rbuf = vec![0; case.sz as usize];
            // SAFETY: wiovec is valid.
            let wsz = unsafe { iov_to_buf_direct(&case.wiovec, 0, &mut wbuf).unwrap() };
            // SAFETY: riovec is valid.
            let rsz = unsafe { iov_to_buf_direct(&case.riovec, 0, &mut rbuf).unwrap() };
            assert_eq!(wsz, case.sz as usize);
            assert_eq!(rsz, case.sz as usize);
            assert_eq!(wbuf, rbuf);
        }

        // read all write data once.
        let buf = vec![0_u8; 5 * CLUSTER_SIZE as usize];
        let riovecs = vec![Iovec::new(buf.as_ptr() as u64, 5 * CLUSTER_SIZE)];
        qcow2.read_vectored(riovecs, 0, ()).unwrap();

        case_list.sort_by(|a, b| a.offset.cmp(&b.offset));
        let mut idx = 0;
        for case in case_list.iter() {
            for item in case.data.iter() {
                assert_eq!(buf[idx..(idx + item.sz)].to_vec(), vec![item.data; item.sz]);
                idx += item.sz;
            }
        }
    }

    /// Test the basic functions of alloc cluster.
    /// TestStep:
    ///   1. Init qcow2 file driver with property of discard and write zero.
    ///   2. Write full of disk and then send discard command to recycle space.
    ///   3. Call the function for alloc_cluster with args of write zero
    ///   and read data from the corresponding address of the file.
    /// Expect:
    ///   Newly allocated data is full of zero.
    #[test]
    fn test_alloc_cluster_with_zero() {
        // Create a new image, with size = 16M, cluster_size = 64K.
        let image_bits = 24;
        let cluster_bits = 16;
        let paths = [
            "/tmp/alloc_cluster_with_zero.qcow2",
            "./alloc_cluster_with_zero.qcow2",
        ];
        for path in paths {
            let alloc_clusters: Vec<u64> = vec![1, 2, 4, 8, 16, 32];
            for n_clusters in alloc_clusters {
                let image = TestImage::new(path, image_bits, cluster_bits);
                let (req_align, buf_align) = get_file_alignment(&image.file, true).unwrap();
                let conf = BlockProperty {
                    id: path.to_string(),
                    format: DiskFormat::Qcow2,
                    iothread: None,
                    direct: true,
                    req_align,
                    buf_align,
                    discard: true,
                    write_zeroes: WriteZeroesState::On,
                    l2_cache_size: None,
                    refcount_cache_size: None,
                };
                let mut qcow2_driver = image.create_qcow2_driver(conf.clone());

                assert!(image.write_full_disk(&mut qcow2_driver, 1).is_ok());
                assert!(qcow2_driver.discard(0, 1 << image_bits, ()).is_ok());

                let times: u64 = (1 << (image_bits - cluster_bits)) / n_clusters;
                for _time in 0..times {
                    let addr = qcow2_driver.alloc_cluster(n_clusters, true).unwrap();
                    for i in 0..n_clusters {
                        let mut buf = vec![1_u8; qcow2_driver.header.cluster_size() as usize];
                        let offset = addr + i * qcow2_driver.header.cluster_size();
                        assert!(image.file.read_at(&mut buf, offset).is_ok());
                        assert!(vec_is_zero(&buf));
                    }
                }
            }
        }
    }

    /// Test the basic functions of discard.
    /// TestStep:
    ///   1. Init qcow2 file driver with property of discard.
    ///   2. Create a new qcow2 image, and then write full disk.
    ///   3. Send discard command.
    /// Expect:
    ///   The size of disk space has been reduced.
    #[test]
    fn test_discard_basic() {
        let path = "./discard_basic.qcow2";
        // Create a new image, with size = 16M, cluster_size = 64K.
        let image_bits = 24;
        let cluster_bits = 16;
        let cluster_size = 1 << cluster_bits;
        let mut conf = BlockProperty {
            id: path.to_string(),
            format: DiskFormat::Qcow2,
            iothread: None,
            direct: true,
            req_align: 512,
            buf_align: 512,
            discard: true,
            write_zeroes: WriteZeroesState::Off,
            l2_cache_size: None,
            refcount_cache_size: None,
        };

        // (offset_begin, offset_end)
        let test_data: Vec<(u64, u64)> = vec![
            (0, cluster_size * 5),
            (cluster_size * 5, cluster_size * 10),
            (cluster_size * 5 + 32768, cluster_size * 10),
            (cluster_size * 5, cluster_size * 10 + 32768),
            (cluster_size * 5, cluster_size * 5 + 32768),
            (cluster_size * 5 + 32768, cluster_size * 5 + 32768),
            (cluster_size * 5 + 32768, cluster_size * 5 + 49152),
            (cluster_size * 5 + 32768, cluster_size * 6),
            (cluster_size * 5 + 32768, cluster_size * 10 + 32768),
            (0, 1 << image_bits),
        ];

        // Qcow2 driver will align the offset of requests according to the cluster size,
        // and then use the aligned interval for recying disk.
        for (offset_begin, offset_end) in test_data {
            let mut image = TestImage::new(path, image_bits, cluster_bits);
            let (req_align, buf_align) = get_file_alignment(&image.file, true).unwrap();
            conf.req_align = req_align;
            conf.buf_align = buf_align;
            let mut qcow2_driver = image.create_qcow2_driver(conf.clone());

            assert!(image.write_full_disk(&mut qcow2_driver, 1).is_ok());
            let offset_begin_algn = round_up(offset_begin, cluster_size).unwrap();
            let offset_end_align = round_down(offset_end, cluster_size).unwrap();
            let expect_discard_space = if offset_end_align <= offset_begin_algn {
                0
            } else {
                offset_end_align - offset_begin_algn
            };
            let full_image_size = image.get_disk_size().unwrap();
            assert!(qcow2_driver
                .discard(offset_begin as usize, offset_end - offset_begin, ())
                .is_ok());
            assert!(qcow2_driver.flush().is_ok());

            let discard_image_size = image.get_disk_size().unwrap();
            assert!(full_image_size < discard_image_size + expect_discard_space + cluster_size / 2);
            assert!(full_image_size > discard_image_size + expect_discard_space - cluster_size / 2);
            // TODO: Check the metadata for qcow2 image.
        }
    }

    /// Test the discard during the delete snapshot.
    /// TestStep:
    ///   1. Init qcow2 file driver with property of discard.
    ///   2. Create a new qcow2 image, and then write full disk.
    ///   3. Create a new snapshot, and then rewrite the disk, which will result in copy on write.
    ///   4. Delete snapshot, which will result in discard.
    /// Expect:
    ///   The size of disk space has been reduced.
    #[test]
    fn test_snapshot_with_discard() {
        let path = "./snapshot_with_discard.qcow2";
        // Create a new image, with size = 1G, cluster_size = 64K.
        let image_bits = 24;
        let cluster_bits = 16;
        let cluster_size = 1 << cluster_bits;
        let mut image = TestImage::new(path, image_bits, cluster_bits);
        let (req_align, buf_align) = get_file_alignment(&image.file, true).unwrap();
        let conf = BlockProperty {
            id: path.to_string(),
            format: DiskFormat::Qcow2,
            iothread: None,
            direct: true,
            req_align,
            buf_align,
            discard: true,
            write_zeroes: WriteZeroesState::Off,
            l2_cache_size: None,
            refcount_cache_size: None,
        };

        let mut qcow2_driver = image.create_qcow2_driver(conf);
        assert!(image.write_full_disk(&mut qcow2_driver, 1).is_ok());

        assert!(qcow2_driver
            .create_snapshot("a".repeat(u16::MAX as usize + 1), 1000)
            .is_err());

        let disk_size_1 = image.get_disk_size().unwrap();
        // Create a snapshot and write full disk again, which will result in copy on write.
        // Delete the snapshot, which will result in discard, and recycle disk size.
        assert!(qcow2_driver
            .create_snapshot("test_snapshot_1".to_string(), 1000)
            .is_ok());
        assert!(image.write_full_disk(&mut qcow2_driver, 2).is_ok());
        assert!(qcow2_driver.flush().is_ok());
        let disk_size_2 = image.get_disk_size().unwrap();
        // Data cluster + 1 snapshot table + l1 table(cow) + l2 table(cow)
        // But, the cluster of snapshots may not be fully allocated
        assert!(disk_size_1 < disk_size_2);

        assert!(qcow2_driver
            .create_snapshot("test_snapshot_2".to_string(), 1000)
            .is_ok());
        assert!(image.write_full_disk(&mut qcow2_driver, 2).is_ok());
        assert!(qcow2_driver.flush().is_ok());
        let disk_size_3 = image.get_disk_size().unwrap();
        // Data cluster + l1 table(cow) + l2 table(cow)
        assert!(disk_size_2 < disk_size_3);

        // Snapshot delete will result in discard, which will recycle the disk space.
        assert!(qcow2_driver
            .delete_snapshot("test_snapshot_2".to_string())
            .is_ok());
        let disk_size_4 = image.get_disk_size().unwrap();
        // The actual size of the file should not exceed 1 cluster.
        assert!(disk_size_4 > disk_size_2 - cluster_size / 2);
        assert!(disk_size_4 < disk_size_2 + cluster_size / 2);

        assert!(qcow2_driver
            .delete_snapshot("test_snapshot_1".to_string())
            .is_ok());
        let disk_size_5 = image.get_disk_size().unwrap();
        assert!(disk_size_5 > disk_size_1 - cluster_size / 2);
        assert!(disk_size_5 < disk_size_1 + cluster_size / 2);
    }

    /// Test the basic functions of write zero.
    /// TestStep:
    ///   1. Init qcow2 file driver with property of write zero.
    ///   2. Create a new qcow2 image, and then write full disk with value of 1.
    ///   3. Send write zero command with (offset, nbytes).
    /// Expect:
    ///   1. The data read from disk of the specified interval is zero.
    #[test]
    fn test_write_zero_basic() {
        // Create a new image, with size = 16M, cluster_size = 64K.
        let path = "./discard_write_zero.qcow2";
        let image_bits = 24;
        let cluster_bits = 16;

        // let test_data = vec![65536, 65536 + 32768, 65536 * 2, 65536 + 32768];
        let cluster_size: u64 = 1 << cluster_bits;
        // (offset_begin, offset_end)
        let test_data: Vec<(u64, u64)> = vec![
            (0, cluster_size * 5),
            (cluster_size * 5, cluster_size * 10),
            (cluster_size * 5 + 32768, cluster_size * 10),
            (cluster_size * 5, cluster_size * 10 + 32768),
            (cluster_size * 5, cluster_size * 5 + 32768),
            (cluster_size * 5 + 32768, cluster_size * 5 + 32768),
            (cluster_size * 5 + 32768, cluster_size * 5 + 49152),
            (cluster_size * 5 + 32768, cluster_size * 6),
            (cluster_size * 5 + 32768, cluster_size * 10 + 32768),
            (0, 1 << image_bits),
        ];
        for (offset_start, offset_end) in test_data {
            for discard in [true, false] {
                let image = TestImage::new(path, image_bits, cluster_bits);
                let conf = BlockProperty {
                    id: path.to_string(),
                    format: DiskFormat::Qcow2,
                    iothread: None,
                    direct: true,
                    req_align: 512,
                    buf_align: 512,
                    discard,
                    write_zeroes: WriteZeroesState::On,
                    l2_cache_size: None,
                    refcount_cache_size: None,
                };

                let mut qcow2_driver = image.create_qcow2_driver(conf);
                assert!(image.write_full_disk(&mut qcow2_driver, 1).is_ok());

                assert!(qcow2_driver
                    .write_zeroes(
                        offset_start as usize,
                        offset_end - offset_start,
                        (),
                        discard
                    )
                    .is_ok());

                let mut read_buf = vec![1_u8; (offset_end - offset_start) as usize];
                assert!(
                    qcow2_read(&mut qcow2_driver, &mut read_buf, offset_start as usize).is_ok()
                );
                assert!(vec_is_zero(&read_buf));
            }
        }
    }

    #[test]
    fn test_write_zeroes_unmap() {
        let path = "/tmp/test_write_zeroes_unmap.qcow2";
        let cluster_bits = 16;
        let cluster_size = 1u64 << cluster_bits;
        let mut image = TestImage::new(path, 24, cluster_bits);
        let conf = BlockProperty {
            id: path.to_string(),
            format: DiskFormat::Qcow2,
            iothread: None,
            direct: true,
            req_align: 512,
            buf_align: 512,
            discard: true,
            write_zeroes: WriteZeroesState::On,
            l2_cache_size: None,
            refcount_cache_size: None,
        };
        let mut qcow2_driver = image.create_qcow2_driver(conf);
        let wbuf = vec![0x5a_u8; cluster_size as usize];
        let partial = vec![0x33_u8; 4 * 1024];
        let get_entry = |d: &mut Qcow2Driver<()>, off: usize| {
            let idx = d.table.get_l2_table_index(off as u64) as usize;
            let l2_table = d.get_table_cluster(off as u64).unwrap();
            let entry = l2_table.borrow_mut().get_entry_map(idx).unwrap();
            entry
        };

        // A cluster shared with a snapshot takes the COW path.
        qcow2_write(&mut qcow2_driver, &wbuf, 0).unwrap();
        qcow2_driver.flush().unwrap();
        qcow2_driver
            .qcow2_create_snapshot("s1".to_string(), 0)
            .unwrap();
        let old_offset = get_entry(&mut qcow2_driver, 0) & L2_TABLE_OFFSET_MASK;
        assert_ne!(old_offset, 0);
        qcow2_driver
            .write_zeroes(0, cluster_size, (), false)
            .unwrap();
        assert_eq!(
            get_entry(&mut qcow2_driver, 0) & L2_TABLE_OFFSET_MASK,
            old_offset
        );
        assert_ne!(get_entry(&mut qcow2_driver, 0) & QCOW2_OFLAG_ZERO, 0);
        assert_eq!(qcow2_driver.refcount.get_refcount(old_offset).unwrap(), 2);

        // A partial write on the shared zero cluster must zero the COW destination.
        qcow2_write(&mut qcow2_driver, &partial, 0).unwrap();
        let mut rbuf = vec![1_u8; cluster_size as usize];
        qcow2_read(&mut qcow2_driver, &mut rbuf, 0).unwrap();
        assert!(rbuf[..partial.len()].iter().all(|byte| *byte == 0x33));
        assert!(vec_is_zero(&rbuf[partial.len()..]));
        qcow2_driver.flush().unwrap();
        qcow2_driver.qcow2_apply_snapshot("s1".to_string()).unwrap();
        qcow2_driver.flush().unwrap();
        qcow2_read(&mut qcow2_driver, &mut rbuf, 0).unwrap();
        assert!(rbuf.iter().all(|byte| *byte == 0x5a));

        // An unshared cluster stays allocated without UNMAP and is punched with it.
        let off = cluster_size as usize;
        qcow2_write(&mut qcow2_driver, &wbuf, off).unwrap();
        qcow2_driver.flush().unwrap();
        let data_offset = get_entry(&mut qcow2_driver, off) & L2_TABLE_OFFSET_MASK;
        assert_ne!(data_offset, 0);
        let before = image.get_disk_size().unwrap();
        qcow2_driver
            .write_zeroes(off, cluster_size, (), false)
            .unwrap();
        assert_eq!(
            get_entry(&mut qcow2_driver, off) & L2_TABLE_OFFSET_MASK,
            data_offset
        );
        assert_ne!(get_entry(&mut qcow2_driver, off) & QCOW2_OFLAG_ZERO, 0);
        assert_eq!(qcow2_driver.refcount.get_refcount(data_offset).unwrap(), 1);
        assert_eq!(image.get_disk_size().unwrap(), before);

        // A partial write on the zero-allocated cluster must zero it in place.
        qcow2_write(&mut qcow2_driver, &partial, off).unwrap();
        qcow2_read(&mut qcow2_driver, &mut rbuf, off).unwrap();
        assert!(rbuf[..partial.len()].iter().all(|byte| *byte == 0x33));
        assert!(vec_is_zero(&rbuf[partial.len()..]));

        qcow2_driver
            .write_zeroes(off, cluster_size, (), true)
            .unwrap();
        qcow2_driver.flush().unwrap();
        assert_eq!(get_entry(&mut qcow2_driver, off) & L2_TABLE_OFFSET_MASK, 0);
        assert_ne!(get_entry(&mut qcow2_driver, off) & QCOW2_OFLAG_ZERO, 0);
        assert_eq!(qcow2_driver.refcount.get_refcount(data_offset).unwrap(), 0);
        assert!(image.get_disk_size().unwrap() + cluster_size / 2 < before);

        // A full-cluster write on a zero-allocated cluster needs no zeroing.
        let full = vec![0x77_u8; cluster_size as usize];
        qcow2_write(&mut qcow2_driver, &wbuf, off).unwrap();
        qcow2_driver
            .write_zeroes(off, cluster_size, (), false)
            .unwrap();
        qcow2_write(&mut qcow2_driver, &full, off).unwrap();
        qcow2_read(&mut qcow2_driver, &mut rbuf, off).unwrap();
        assert_eq!(rbuf, full);
        assert_eq!(get_entry(&mut qcow2_driver, off) & QCOW2_OFLAG_ZERO, 0);

        // A full-cluster write on a shared zero cluster skips zeroing the COW target.
        let cow_off = 2 * cluster_size as usize;
        qcow2_write(&mut qcow2_driver, &wbuf, cow_off).unwrap();
        qcow2_driver.flush().unwrap();
        qcow2_driver
            .qcow2_create_snapshot("s2".to_string(), 0)
            .unwrap();
        let shared_offset = get_entry(&mut qcow2_driver, cow_off) & L2_TABLE_OFFSET_MASK;
        qcow2_driver
            .write_zeroes(cow_off, cluster_size, (), false)
            .unwrap();
        assert_eq!(
            qcow2_driver.refcount.get_refcount(shared_offset).unwrap(),
            2
        );
        qcow2_write(&mut qcow2_driver, &full, cow_off).unwrap();
        qcow2_read(&mut qcow2_driver, &mut rbuf, cow_off).unwrap();
        assert_eq!(rbuf, full);
        assert_eq!(get_entry(&mut qcow2_driver, cow_off) & QCOW2_OFLAG_ZERO, 0);
        assert_ne!(
            get_entry(&mut qcow2_driver, cow_off) & L2_TABLE_OFFSET_MASK,
            shared_offset
        );
        qcow2_driver.flush().unwrap();
        qcow2_driver.qcow2_apply_snapshot("s2".to_string()).unwrap();
        qcow2_driver.flush().unwrap();
        qcow2_read(&mut qcow2_driver, &mut rbuf, cow_off).unwrap();
        assert!(rbuf.iter().all(|byte| *byte == 0x5a));

        // A partial write on a recycled cluster after UNMAP must keep the
        // unwritten tail reading as zero, even when host discard is disabled.
        let no_discard_path = "/tmp/test_write_zeroes_unmap_no_discard.qcow2";
        let no_discard_image = TestImage::new(no_discard_path, 24, cluster_bits);
        let no_discard_conf = BlockProperty {
            id: no_discard_path.to_string(),
            format: DiskFormat::Qcow2,
            iothread: None,
            direct: true,
            req_align: 512,
            buf_align: 512,
            discard: false,
            write_zeroes: WriteZeroesState::On,
            l2_cache_size: None,
            refcount_cache_size: None,
        };
        let mut no_discard_driver = no_discard_image.create_qcow2_driver(no_discard_conf);
        qcow2_write(&mut no_discard_driver, &wbuf, 0).unwrap();
        no_discard_driver
            .write_zeroes(0, cluster_size, (), true)
            .unwrap();
        qcow2_write(&mut no_discard_driver, &partial, 0).unwrap();
        qcow2_read(&mut no_discard_driver, &mut rbuf, 0).unwrap();
        assert!(rbuf[..partial.len()].iter().all(|byte| *byte == 0x33));
        assert!(vec_is_zero(&rbuf[partial.len()..]));
    }

    #[test]
    fn test_snapshot_basic() {
        // TODO:
        // 1) add check step when stratovirt-img works.
        // 2) add snapshot apply step to check function.
        let path = "/tmp/snashot_test.qcow2";
        let cluster_bits = 16;
        let cluster_size = 1 << cluster_bits;
        let (_, mut qcow2) = create_qcow2(path);

        let guest_offsets = [
            cluster_size * 0,
            cluster_size * 10,
            cluster_size * 100,
            cluster_size * 1000,
            cluster_size * 10000,
        ];

        let wbuf = vec![1_u8; CLUSTER_SIZE as usize];
        // Write data and create snapshot 'snap1'.
        for offset in guest_offsets {
            qcow2_write(&mut qcow2, &wbuf, offset).unwrap();
        }
        qcow2.qcow2_create_snapshot("snap1".to_string(), 0).unwrap();

        let wbuf = vec![2_u8; CLUSTER_SIZE as usize];
        // Write data and create snapshot 'snap2'.
        for offset in guest_offsets {
            qcow2_write(&mut qcow2, &wbuf, offset).unwrap();
        }
        qcow2.qcow2_create_snapshot("snap2".to_string(), 0).unwrap();

        // Read 1 byte for checking. Add more checks after implementing snapshot restore.
        let mut rbuf = vec![0_u8; 1];
        for offset in guest_offsets {
            qcow2_read(&mut qcow2, &mut rbuf, offset).unwrap();
            assert_eq!(rbuf, [2]);
        }

        // Delete snapshot 'snap2'.
        qcow2.qcow2_delete_snapshot("snap2".to_string()).unwrap();

        // Delete snapshot 'snap1'.
        qcow2.qcow2_delete_snapshot("snap1".to_string()).unwrap();
    }

    fn get_host_offset(qcow2_driver: &mut Qcow2Driver<()>, guest_offset: u64) -> u64 {
        let l2_index = qcow2_driver.table.get_l2_table_index(guest_offset);
        if qcow2_driver
            .table
            .get_l2_table_cache_entry(guest_offset)
            .is_none()
        {
            let l2_address = qcow2_driver
                .table
                .get_l1_table_entry(guest_offset)
                .expect("L1 table index in range")
                & L1_TABLE_OFFSET_MASK;
            let l2_cluster = qcow2_driver.load_cluster(l2_address).unwrap();
            let l2_table = Rc::new(RefCell::new(
                CacheTable::new(l2_address, l2_cluster, ENTRY_SIZE_U64).unwrap(),
            ));
            qcow2_driver.table.cache_l2_table(l2_table).unwrap();
        }

        // All used l2 table will be cached for it's little data size in these tests.
        let l2_table = qcow2_driver
            .table
            .get_l2_table_cache_entry(guest_offset)
            .unwrap();
        let l2_entry = l2_table
            .borrow_mut()
            .get_entry_map(l2_index as usize)
            .unwrap();

        l2_entry & L2_TABLE_OFFSET_MASK
    }

    // Change snapshot table offset to unaligned address which will lead to error in refcount update
    // process.
    #[test]
    fn simulate_revert_snapshot_creation() {
        let path = "/tmp/revert_create.qcow2";
        let (_image, mut qcow2_driver) = create_qcow2(path);

        // Write some random data.
        let (case_list, _buf_list) = generate_rw_random_list();
        for case in &case_list {
            qcow2_driver
                .write_vectored(case.wiovec.clone(), case.offset, ())
                .unwrap();
        }

        // Change snapshot table offset to a fake address which is not align to cluster size and
        // it will fail in update_refcount.
        qcow2_driver.header.snapshots_offset = 0x1111;
        let result = qcow2_driver.create_snapshot("snapshot1".to_string(), 0);
        assert!(result.is_err());

        // Check
        // 1) No snapshot.
        assert_eq!(qcow2_driver.header.nb_snapshots, 0);
        // 2) Refcount is right.
        for case in &case_list {
            let host_offset = get_host_offset(&mut qcow2_driver, case.offset as u64);
            assert_eq!(qcow2_driver.refcount.get_refcount(host_offset).unwrap(), 1);
        }
        // 3) L1 table refcount is right.
        assert_eq!(
            qcow2_driver
                .refcount
                .get_refcount(qcow2_driver.header.l1_table_offset)
                .unwrap(),
            1
        );
        // 4) L2 table refcount is right.
        let mut l1_table = qcow2_driver.table.l1_table.clone();
        for l1_entry in l1_table.iter_mut() {
            if *l1_entry == 0 {
                // No l2 table.
                continue;
            }
            assert_eq!(
                qcow2_driver
                    .refcount
                    .get_refcount(*l1_entry & L1_TABLE_OFFSET_MASK)
                    .unwrap(),
                1
            );
        }
    }

    // Change snapshot table offset to unaligned address which will lead to error in refcount update
    // process.
    #[test]
    fn simulate_revert_snapshot_deletion() {
        let path = "/tmp/revert_delete.qcow2";
        let (_image, mut qcow2_driver) = create_qcow2(path);

        // Write some random data.
        let (case_list, _buf_list) = generate_rw_random_list();
        for case in &case_list {
            qcow2_driver
                .write_vectored(case.wiovec.clone(), case.offset, ())
                .unwrap();
        }

        // Create two new snapshots.
        qcow2_driver
            .qcow2_create_snapshot("snaptest1".to_string(), 0)
            .unwrap();
        qcow2_driver
            .qcow2_create_snapshot("snaptest2".to_string(), 0)
            .unwrap();

        // Check.
        // 1) 2 snapshots: snaptest1, snaptest2.
        assert_eq!(qcow2_driver.header.nb_snapshots, 2);
        assert_eq!(qcow2_driver.snapshot.snapshots[0].name, "snaptest1");
        assert_eq!(qcow2_driver.snapshot.snapshots[1].name, "snaptest2");
        // 2) Data cluster refcount is right.
        for case in &case_list {
            let host_offset = get_host_offset(&mut qcow2_driver, case.offset as u64);
            assert_eq!(qcow2_driver.refcount.get_refcount(host_offset).unwrap(), 3);
        }
        // 3) L1 table refcount is right.
        assert_eq!(
            qcow2_driver
                .refcount
                .get_refcount(qcow2_driver.header.l1_table_offset)
                .unwrap(),
            1
        );
        // 4) L2 table refcount is right.
        let mut l1_table = qcow2_driver.table.l1_table.clone();
        for l1_entry in l1_table.iter_mut() {
            if *l1_entry == 0 {
                // No l2 table.
                continue;
            }
            assert_eq!(
                qcow2_driver
                    .refcount
                    .get_refcount(*l1_entry & L1_TABLE_OFFSET_MASK)
                    .unwrap(),
                3
            );
        }

        // Change snapshot table offset to a fake address which is not align to cluster size and
        // it will fail in update_refcount.
        qcow2_driver.header.snapshots_offset = 0x1111;
        let result = qcow2_driver.delete_snapshot("snapshot1".to_string());
        assert!(result.is_err());

        // Check again.
        // 1) 2 snapshots: snaptest1, snaptest2.
        assert_eq!(qcow2_driver.header.nb_snapshots, 2);
        assert_eq!(qcow2_driver.snapshot.snapshots[0].name, "snaptest1");
        assert_eq!(qcow2_driver.snapshot.snapshots[1].name, "snaptest2");
        // 2) Data cluster refcount is right.
        for case in &case_list {
            let host_offset = get_host_offset(&mut qcow2_driver, case.offset as u64);
            assert_eq!(qcow2_driver.refcount.get_refcount(host_offset).unwrap(), 3);
        }
        // 3) L1 table refcount is right.
        assert_eq!(
            qcow2_driver
                .refcount
                .get_refcount(qcow2_driver.header.l1_table_offset)
                .unwrap(),
            1
        );
        // 4) L2 table refcount is right.
        let mut l1_table = qcow2_driver.table.l1_table.clone();
        for l1_entry in l1_table.iter_mut() {
            if *l1_entry == 0 {
                // No l2 table.
                continue;
            }
            assert_eq!(
                qcow2_driver
                    .refcount
                    .get_refcount(*l1_entry & L1_TABLE_OFFSET_MASK)
                    .unwrap(),
                3
            );
        }
    }
}
