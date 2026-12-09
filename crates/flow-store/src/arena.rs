use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError, RwLock};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
#[cfg(windows)]
use std::os::windows::fs::{FileExt, OpenOptionsExt};

#[cfg(windows)]
const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4; // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE

static TEMP_ARENA_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArenaSpan {
    pub offset: u64,
    pub len: u32,
}

#[derive(Debug)]
struct ArenaWriter {
    file: File,
    offset: u64,
}

#[derive(Debug)]
struct FileArena {
    path: PathBuf,
    owned_temp_dir: Option<PathBuf>,
    truncate_lock: RwLock<()>,
    writer: Mutex<Option<ArenaWriter>>,
    reader: Option<File>,
}

impl Drop for FileArena {
    fn drop(&mut self) {
        // Close file handles before removing the PID-scoped arena file (and temp dir if owned).
        if let Ok(mut guard) = self.writer.lock() {
            let _ = guard.take();
        }
        let _ = self.reader.take();
        let _ = fs::remove_file(&self.path);
        if let Some(dir) = &self.owned_temp_dir {
            let _ = fs::remove_dir(dir);
        }
    }
}

#[derive(Debug)]
enum ArenaBackend {
    File(FileArena),
    Memory(RwLock<Vec<u8>>),
}

/// Single append-only PID-scoped blob arena supporting concurrent slice reads.
#[derive(Debug)]
pub struct BlobArena {
    backend: ArenaBackend,
}

impl BlobArena {
    pub fn open_in_dir(dir: &Path) -> io::Result<Self> {
        create_private_dir(dir)?;
        let path = dir.join(pid_scoped_arena_filename());
        let file_arena = open_file_arena(path, None)?;
        Ok(Self {
            backend: ArenaBackend::File(file_arena),
        })
    }

    pub fn open_temp() -> io::Result<Self> {
        let seq = TEMP_ARENA_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("netpane-arena-{}-{seq}", std::process::id()));
        create_private_dir(&dir)?;
        let path = dir.join(pid_scoped_arena_filename());
        let file_arena = open_file_arena(path, Some(dir))?;
        Ok(Self {
            backend: ArenaBackend::File(file_arena),
        })
    }

    #[must_use]
    pub fn open_temp_or_memory() -> Self {
        match Self::open_temp() {
            Ok(arena) => arena,
            Err(_) => Self {
                backend: ArenaBackend::Memory(RwLock::new(Vec::new())),
            },
        }
    }

    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        match &self.backend {
            ArenaBackend::File(fa) => Some(&fa.path),
            ArenaBackend::Memory(_) => None,
        }
    }

    pub fn append(&self, data: &[u8]) -> io::Result<ArenaSpan> {
        if data.is_empty() {
            return Ok(ArenaSpan::default());
        }
        let len = u32::try_from(data.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "arena chunk exceeds u32"))?;

        match &self.backend {
            ArenaBackend::File(fa) => {
                let _read_guard = fa
                    .truncate_lock
                    .read()
                    .unwrap_or_else(PoisonError::into_inner);
                let mut guard = fa.writer.lock().unwrap_or_else(PoisonError::into_inner);
                let writer = guard
                    .as_mut()
                    .ok_or_else(|| io::Error::other("arena writer closed"))?;
                let offset = writer.offset;
                writer.file.write_all(data)?;
                writer.offset = writer.offset.saturating_add(u64::from(len));
                Ok(ArenaSpan { offset, len })
            }
            ArenaBackend::Memory(mem) => {
                let mut guard = mem.write().unwrap_or_else(PoisonError::into_inner);
                let offset = guard.len() as u64;
                guard.extend_from_slice(data);
                Ok(ArenaSpan { offset, len })
            }
        }
    }

    pub fn read_spans(&self, spans: &[ArenaSpan], max_bytes: Option<usize>) -> io::Result<Vec<u8>> {
        let mut total_len = 0usize;
        for span in spans {
            total_len = total_len.saturating_add(span.len as usize);
            if let Some(cap) = max_bytes
                && total_len >= cap
            {
                total_len = cap;
                break;
            }
        }
        if total_len == 0 {
            return Ok(Vec::new());
        }

        match &self.backend {
            ArenaBackend::File(fa) => {
                let _read_guard = fa
                    .truncate_lock
                    .read()
                    .unwrap_or_else(PoisonError::into_inner);
                let reader = fa
                    .reader
                    .as_ref()
                    .ok_or_else(|| io::Error::other("arena reader closed"))?;
                let mut out = vec![0u8; total_len];
                let mut written = 0usize;
                for span in spans {
                    if written >= total_len {
                        break;
                    }
                    let take = (span.len as usize).min(total_len - written);
                    if take == 0 {
                        continue;
                    }
                    read_exact_at(reader, &mut out[written..written + take], span.offset)?;
                    written += take;
                }
                Ok(out)
            }
            ArenaBackend::Memory(mem) => {
                let guard = mem.read().unwrap_or_else(PoisonError::into_inner);
                let mut out = Vec::with_capacity(total_len);
                for span in spans {
                    if out.len() >= total_len {
                        break;
                    }
                    let take = (span.len as usize).min(total_len - out.len());
                    let start = usize::try_from(span.offset).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "arena offset overflow")
                    })?;
                    let end = start.checked_add(take).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "arena span overflow")
                    })?;
                    let slice = guard.get(start..end).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::UnexpectedEof, "memory arena out of bounds")
                    })?;
                    out.extend_from_slice(slice);
                }
                Ok(out)
            }
        }
    }

    pub fn reset(&self) -> io::Result<()> {
        match &self.backend {
            ArenaBackend::File(fa) => {
                let _write_guard = fa
                    .truncate_lock
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                let mut guard = fa.writer.lock().unwrap_or_else(PoisonError::into_inner);
                let writer = guard
                    .as_mut()
                    .ok_or_else(|| io::Error::other("arena writer closed"))?;
                writer.file.set_len(0)?;
                writer.file.seek(SeekFrom::Start(0))?;
                writer.offset = 0;
                Ok(())
            }
            ArenaBackend::Memory(mem) => {
                let mut guard = mem.write().unwrap_or_else(PoisonError::into_inner);
                guard.clear();
                Ok(())
            }
        }
    }
}

#[must_use]
pub fn pid_scoped_arena_filename() -> String {
    format!("flows.{}.arena", std::process::id())
}

pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
    }
    Ok(())
}

fn open_file_arena(path: PathBuf, owned_temp_dir: Option<PathBuf>) -> io::Result<FileArena> {
    let mut write_opts = OpenOptions::new();
    write_opts
        .create(true)
        .read(true)
        .write(true)
        .truncate(true);
    #[cfg(windows)]
    write_opts.share_mode(FILE_SHARE_ALL);
    #[cfg(unix)]
    write_opts.mode(0o600);
    let write_file = write_opts.open(&path)?;

    let mut read_opts = OpenOptions::new();
    read_opts.read(true);
    #[cfg(windows)]
    read_opts.share_mode(FILE_SHARE_ALL);
    let read_file = read_opts.open(&path)?;

    Ok(FileArena {
        path,
        owned_temp_dir,
        truncate_lock: RwLock::new(()),
        writer: Mutex::new(Some(ArenaWriter {
            file: write_file,
            offset: 0,
        })),
        reader: Some(read_file),
    })
}

fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        #[cfg(windows)]
        let n = file.seek_read(buf, offset)?;
        #[cfg(unix)]
        let n = file.read_at(buf, offset)?;

        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF while reading arena slice",
            ));
        }
        buf = &mut buf[n..];
        offset = offset.saturating_add(n as u64);
    }
    Ok(())
}
