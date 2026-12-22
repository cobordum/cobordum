//! Inspect tar members in memory. An upload retains its exact gzip bytes.
//! Markdown edits replace only the manifest member, copying the original
//! headers and contents of all other members, including binary files.
use super::*;
use cobordum_domain::skill::{
    MAX_SKILL_ENTRIES, MAX_SKILL_EXTRACTED_BYTES, MAX_SKILL_MD_BYTES, MAX_SKILL_PATH_BYTES,
    SkillFile,
};
use flate2::{Compression, bufread::GzDecoder, write::GzEncoder};
use std::io::{self, Read, Write};
use tar::{Archive, Builder, Header};

const MANIFEST: &str = "SKILL.md";
const BLOCK: u64 = 512;
// Bound even the metadata, PAX/long-name extension records and block padding
// consumed by the tar reader, in addition to the file content budget.
const MAX_TAR_BYTES: u64 = (MAX_SKILL_EXTRACTED_BYTES
    + MAX_SKILL_ENTRIES * (MAX_SKILL_PATH_BYTES + 2048)
    + 64 * 1024) as u64;

fn too_large(message: &str) -> DomainError {
    DomainError::new(ErrorCode::RequestTooLarge, message)
}

fn archive_error(err: io::Error) -> DomainError {
    if err.kind() == io::ErrorKind::FileTooLarge {
        too_large("updated skill archive exceeds 25 MiB")
    } else {
        DomainError::validation("invalid or truncated gzip tar skill archive")
    }
}

pub(super) struct SkillRevision {
    pub name: String,
    pub description: String,
    pub skill_md: String,
    pub files: Vec<SkillFile>,
    pub archive: Bytes,
}

impl SkillRevision {
    pub(super) fn markdown(md: &str) -> DomainResult<Self> {
        let (name, description) = parse_skill_frontmatter(md)?;
        Ok(Self {
            name,
            description,
            files: vec![SkillFile::File {
                path: MANIFEST.into(),
                size: md.len() as u64,
            }],
            skill_md: md.to_owned(),
            archive: Bytes::copy_from_slice(md.as_bytes()),
        })
    }

    pub(super) async fn from_archive(
        bytes: Bytes,
        replacement: Option<String>,
    ) -> DomainResult<Self> {
        if bytes.len() > MAX_SKILL_ARCHIVE_BYTES {
            return Err(too_large("skill archive exceeds 25 MiB"));
        }
        tokio::task::spawn_blocking(move || inspect(bytes, replacement))
            .await
            .map_err(|_| DomainError::internal("skill archive processing failed"))?
    }
}

fn member_path(bytes: &[u8], directory: bool) -> DomainResult<String> {
    let path = std::str::from_utf8(bytes)
        .map_err(|_| DomainError::validation("archive paths must be UTF-8"))?;
    if path.len() > MAX_SKILL_PATH_BYTES {
        return Err(too_large("skill archive path exceeds 4096 bytes"));
    }
    let path = path.trim_start_matches("./");
    if directory && !bytes.is_empty() && matches!(path, "" | ".") {
        return Ok(String::new());
    }
    let path = if directory {
        path.strip_suffix('/').unwrap_or(path)
    } else {
        path
    };
    if path.contains(['\\', ':'])
        || path.chars().any(char::is_control)
        || path.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(DomainError::validation(
            "invalid relative skill archive path",
        ));
    }
    Ok(path.to_owned())
}

struct Manifest {
    path: String,
    body: Option<Vec<u8>>,
    header: Header,
    // Include any GNU or PAX extension records belonging to this member.
    start: u64,
    end: u64,
}

struct Index {
    // Directories have no file size. Keys are sorted, normalized member names.
    paths: BTreeMap<String, Option<u64>>,
    manifest: Manifest,
    total: u64,
    end: u64,
}

fn index(bytes: &[u8]) -> DomainResult<Index> {
    let mut reader = GzDecoder::new(bytes).take(MAX_TAR_BYTES + 1);
    let mut tar = Archive::new(&mut reader);
    let mut paths = BTreeMap::new();
    let mut manifest = None;
    let mut total = 0u64;
    let mut end = 0;
    for (index, item) in tar.entries().map_err(archive_error)?.enumerate() {
        if index >= MAX_SKILL_ENTRIES {
            return Err(too_large("skill archive exceeds 1000 entries"));
        }
        let mut entry = item.map_err(archive_error)?;
        let kind = entry.header().entry_type();
        let size = entry.size();
        if !(kind.is_file() || kind.is_dir() && size == 0) {
            return Err(DomainError::validation(
                "skill archive supports only regular files and directories",
            ));
        }
        if size > MAX_SKILL_EXTRACTED_BYTES as u64 - total {
            return Err(too_large("skill files exceed 100 MiB"));
        }
        total += size;
        let start = end;
        end = entry.raw_file_position() + size.next_multiple_of(BLOCK);
        let path = member_path(&entry.path_bytes(), kind.is_dir())?;
        if path.is_empty() {
            continue;
        }
        if paths
            .insert(path.clone(), kind.is_file().then_some(size))
            .is_some()
        {
            return Err(DomainError::validation("duplicate skill archive path"));
        }
        // A root manifest wins over a nested supporting file of the same name.
        if kind.is_file()
            && (path == MANIFEST
                || (manifest.is_none()
                    && path
                        .split_once('/')
                        .is_some_and(|(_, name)| name == MANIFEST)))
        {
            let body = if size <= MAX_SKILL_MD_BYTES as u64 {
                let mut data = vec![0; size as usize];
                entry.read_exact(&mut data).map_err(archive_error)?;
                Some(data)
            } else {
                // A nested SKILL.md may be an ordinary supporting file.
                None
            };
            manifest = Some(Manifest {
                path,
                body,
                header: entry.header().clone(),
                start,
                end,
            });
        }
    }
    finish(reader)?;
    Ok(Index {
        paths,
        manifest: manifest.ok_or_else(|| DomainError::validation("missing SKILL.md"))?,
        total,
        end,
    })
}

fn finish(mut reader: io::Take<GzDecoder<&[u8]>>) -> DomainResult<()> {
    // tar stops on the first zero block. Finish gzip to validate its checksum
    // and trailer, and require the remaining tar blocks to be padding only.
    let mut padding = 0;
    let mut chunk = [0; 8192];
    loop {
        let n = reader.read(&mut chunk).map_err(archive_error)?;
        if n == 0 {
            break;
        }
        if chunk[..n].iter().any(|b| *b != 0) {
            return Err(DomainError::validation("unexpected data after tar members"));
        }
        padding += n;
    }
    if reader.limit() == 0 {
        return Err(too_large("skill tar metadata exceeds limit"));
    }
    // bsdtar can also pad the compressed stream with zeroes when writing
    // to stdout. Reject non-padding data, including another gzip member.
    let trailing = reader.into_inner().into_inner();
    if padding < BLOCK as usize
        || !padding.is_multiple_of(BLOCK as usize)
        || trailing.iter().any(|b| *b != 0)
    {
        return Err(DomainError::validation("invalid skill archive trailer"));
    }

    Ok(())
}

fn file_listing(index: &Index, md_size: u64) -> DomainResult<Vec<SkillFile>> {
    let prefix = &index.manifest.path[..index.manifest.path.len() - MANIFEST.len()];
    let mut files = Vec::new();
    for (path, size) in &index.paths {
        if size.is_none() && path == prefix.trim_end_matches('/') {
            continue;
        }
        let relative = path.strip_prefix(prefix).ok_or_else(|| {
            DomainError::validation("all entries must share the SKILL.md directory")
        })?;
        let Some(size) = *size else { continue };
        let children = format!("{path}/");
        if index
            .paths
            .range(children.clone()..)
            .next()
            .is_some_and(|(next, _)| next.starts_with(&children))
        {
            return Err(DomainError::validation("file is also a parent directory"));
        }
        files.push(SkillFile::File {
            path: relative.to_owned(),
            size: if relative == MANIFEST { md_size } else { size },
        });
    }
    Ok(files)
}

fn inspect(bytes: Bytes, replacement: Option<String>) -> DomainResult<SkillRevision> {
    let mut index = index(&bytes)?;
    let original = index
        .manifest
        .body
        .take()
        .ok_or_else(|| too_large("SKILL.md exceeds 256 KiB"))?;
    let old_len = original.len() as u64;
    let changed = replacement
        .as_ref()
        .is_some_and(|md| md.as_bytes() != original);
    let skill_md = match replacement {
        Some(md) => md,
        None => String::from_utf8(original)
            .map_err(|_| DomainError::validation("SKILL.md must be UTF-8"))?,
    };
    let (name, description) = parse_skill_frontmatter(&skill_md)?;
    let size = skill_md.len() as u64;
    if index.total - old_len + size > MAX_SKILL_EXTRACTED_BYTES as u64 {
        return Err(too_large("updated skill files exceed 100 MiB"));
    }
    let files = file_listing(&index, size)?;
    let archive = if changed {
        edit(&bytes, index.manifest, index.end, skill_md.as_bytes())?
    } else {
        bytes
    };
    Ok(SkillRevision {
        name,
        description,
        skill_md,
        archive,
        files,
    })
}

// A rewrite can compress less efficiently than the original upload. Stop
// at the output limit before collecting an oversized replacement in memory.
#[derive(Default)]
struct ArchiveBuffer(Vec<u8>);

impl Write for ArchiveBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > MAX_SKILL_ARCHIVE_BYTES - self.0.len() {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn edit(bytes: &[u8], mut manifest: Manifest, end: u64, md: &[u8]) -> DomainResult<Bytes> {
    // All offsets came from a complete, validated pass over the same immutable
    // bytes. Re-read the stream to avoid retaining 100 MiB of expanded files.
    let mut input = GzDecoder::new(bytes);
    let mut output = GzEncoder::new(ArchiveBuffer::default(), Compression::default());
    io::copy(&mut input.by_ref().take(manifest.start), &mut output).map_err(archive_error)?;
    io::copy(
        &mut input.by_ref().take(manifest.end - manifest.start),
        &mut io::sink(),
    )
    .map_err(archive_error)?;
    let mut tar = Builder::new(output);
    // append_data sets the full path. A reused USTAR prefix would otherwise
    // be prepended again when that full path fits into the name field.
    if let Some(header) = manifest.header.as_ustar_mut() {
        header.prefix.fill(0);
    }
    manifest.header.set_size(md.len() as u64);
    tar.append_data(&mut manifest.header, &manifest.path, md)
        .map_err(archive_error)?;
    io::copy(&mut input.take(end - manifest.end), tar.get_mut()).map_err(archive_error)?;
    let bytes = tar
        .into_inner()
        .and_then(GzEncoder::finish)
        .map_err(archive_error)?;
    Ok(bytes.0.into())
}

#[cfg(test)]
mod tests;
