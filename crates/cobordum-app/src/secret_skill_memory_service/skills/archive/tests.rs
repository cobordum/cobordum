use super::*;
use std::io::Write;
use tar::EntryType;

const MD: &[u8] = b"---\nname: build-helper\n---\nv1";
const EDIT: &str = "---\nname: build-helper\n---\nv2";

type Package = Builder<GzEncoder<Vec<u8>>>;

fn package(f: impl FnOnce(&mut Package)) -> Bytes {
    let mut tar = Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    f(&mut tar);
    tar.into_inner().unwrap().finish().unwrap().into()
}

fn append(tar: &mut Package, path: &str, data: &[u8]) {
    let mut header = Header::new_gnu();
    header.set_size(data.len() as u64);
    tar.append_data(&mut header, path, data).unwrap();
}

#[test]
fn edit_keeps_ustar_prefix_and_pax_supporting_files() {
    let archive = package(|tar| {
        let mut header = Header::new_ustar();
        // USTAR stores the top directory and filename in separate fields.
        header.set_path("SKILL.md").unwrap();
        header.as_ustar_mut().unwrap().prefix[..5].copy_from_slice(b"tools");
        header.set_size(MD.len() as u64);
        header.set_cksum();
        tar.append(&header, MD).unwrap();
        tar.append_pax_extensions([("path", b"tools/data.bin".as_slice())])
            .unwrap();
        append(tar, "placeholder", &[0x00, 0x80, 0xff]);
    });
    let updated = inspect(archive, Some(EDIT.to_owned())).unwrap();
    let reread = inspect(updated.archive.clone(), None).unwrap();
    assert_eq!(reread.skill_md, EDIT);
    assert_eq!(reread.files, updated.files);
    assert_eq!(reread.files[1].path(), "data.bin");
    let mut tar = Archive::new(GzDecoder::new(reread.archive.as_ref()));
    let mut contents = Vec::new();
    tar.entries()
        .unwrap()
        .nth(1)
        .unwrap()
        .unwrap()
        .read_to_end(&mut contents)
        .unwrap();
    assert_eq!(contents, [0x00, 0x80, 0xff]);
}

fn rejected(bytes: Bytes, expected: ErrorCode) {
    match inspect(bytes, None) {
        Ok(_) => panic!("unexpectedly accepted invalid archive"),
        Err(err) => assert_eq!(err.code, expected, "{err}"),
    }
}

#[test]
fn enforces_entry_count_total_size_and_normalized_paths() {
    let count = |n| {
        package(|tar| {
            append(tar, MANIFEST, MD);
            for i in 1..n {
                append(tar, &format!("empty-{i}"), b"");
            }
        })
    };
    assert_eq!(
        inspect(count(MAX_SKILL_ENTRIES), None).unwrap().files.len(),
        MAX_SKILL_ENTRIES
    );
    rejected(count(MAX_SKILL_ENTRIES + 1), ErrorCode::RequestTooLarge);
    let declared_too_large = package(|tar| {
        append(tar, MANIFEST, MD);
        let mut header = Header::new_gnu();
        header.set_size(MAX_SKILL_EXTRACTED_BYTES as u64);
        tar.append_data(&mut header, "too-large", std::io::empty())
            .unwrap();
    });
    rejected(declared_too_large, ErrorCode::RequestTooLarge);
    for kind in [EntryType::Symlink, EntryType::Link, EntryType::Fifo] {
        let archive = package(|tar| {
            append(tar, MANIFEST, MD);
            let mut header = Header::new_gnu();
            header.set_entry_type(kind);
            header.set_size(0);
            tar.append_data(&mut header, "extra", std::io::empty())
                .unwrap();
        });
        rejected(archive, ErrorCode::ValidationFailed);
    }
    rejected(
        package(|tar| {
            append(tar, MANIFEST, MD);
            append(tar, "a/b", b"data");
            append(tar, "a", b"file");
        }),
        ErrorCode::ValidationFailed,
    );
    for path in [
        "", "/root", "../x", "./a/../x", "a//b", "a/./b", "C:/file", "a\\b", "a\0b",
    ] {
        assert!(member_path(path.as_bytes(), false).is_err(), "{path:?}");
    }
    assert_eq!(member_path(b"./tools/", true).unwrap(), "tools");
    assert_eq!(member_path(b"./SKILL.md", false).unwrap(), "SKILL.md");
}

#[test]
fn detects_truncated_or_ambiguous_trailers() {
    let original = package(|tar| append(tar, MANIFEST, MD));
    // bsdtar pads gzip output written to a pipe to a whole output block.
    let mut padded = original.to_vec();
    padded.resize(10240, 0);
    assert_eq!(
        inspect(padded.clone().into(), None).unwrap().archive,
        padded
    );
    padded.push(1);
    rejected(padded.into(), ErrorCode::ValidationFailed);
    let mut double = original.to_vec();
    double.extend_from_slice(&original);
    rejected(double.into(), ErrorCode::ValidationFailed);
    let mut stream = Vec::new();
    GzDecoder::new(original.as_ref())
        .read_to_end(&mut stream)
        .unwrap();
    let mut out = GzEncoder::new(Vec::new(), Compression::fast());
    out.write_all(&stream[..stream.len() - 512]).unwrap();
    rejected(out.finish().unwrap().into(), ErrorCode::ValidationFailed);
}

#[test]
fn same_instructions_reuse_exact_bytes_even_with_nested_manifests() {
    let original = package(|tar| {
        append(tar, "sample/SKILL.md", &[0xfe, 0xff]);
        append(tar, MANIFEST, MD);
        append(tar, "sample/template", b"sample");
    });
    let same = inspect(
        original.clone(),
        Some(std::str::from_utf8(MD).unwrap().to_owned()),
    )
    .unwrap();
    assert_eq!(same.archive, original);
    let changed = inspect(original, Some(EDIT.to_owned())).unwrap();
    let reread = inspect(changed.archive, None).unwrap();
    assert_eq!(reread.skill_md, EDIT);
    assert_eq!(reread.files.len(), 3);
    assert_eq!(reread.files[1].size(EDIT), 2);
}

#[tokio::test]
async fn compressed_input_and_output_share_the_same_limit() {
    let too_big = Bytes::from(vec![0; MAX_SKILL_ARCHIVE_BYTES + 1]);
    let mut output = ArchiveBuffer::default();
    let err = output.write_all(&too_big).unwrap_err();
    assert_eq!(archive_error(err).code, ErrorCode::RequestTooLarge);
    assert!(output.0.is_empty());
    let result = SkillRevision::from_archive(too_big, None).await;
    assert!(matches!(result,Err(err) if err.code==ErrorCode::RequestTooLarge));
}
