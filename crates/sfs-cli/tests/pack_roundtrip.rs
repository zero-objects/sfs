//! `sfs-pack` packs a directory: the content reads back through
//! `Engine::open`, the image ends where the content does (`seal_to_fit`), and
//! it is smaller than one with `--slack`.

use std::path::Path;
use std::process::Command;

use sfs_core::version::store::Engine;

fn pack_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sfs-pack")
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn packs_directory_reads_back_and_seals_to_hwm() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    let out = dir.path().join("packed.sfs");

    let a = vec![0xABu8; 20_000];
    let b: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    let c = b"small text".to_vec();
    write_file(&src.join("a.bin"), &a);
    write_file(&src.join("nested/b.bin"), &b);
    write_file(&src.join("nested/deep/c.txt"), &c);

    let status = Command::new(pack_bin())
        .args(["--insecure-test-key", src.to_str().unwrap(), out.to_str().unwrap()])
        .status()
        .expect("run sfs-pack");
    assert!(status.success(), "sfs-pack exit: {status:?}");

    let packed_len = std::fs::metadata(&out).unwrap().len();

    // The content reads back.
    {
        let eng = Engine::open(&out).unwrap();
        assert_eq!(eng.read_at("/a.bin", 0, a.len()).unwrap(), a);
        assert_eq!(eng.read_at("/nested/b.bin", 0, b.len()).unwrap(), b);
        assert_eq!(eng.read_at("/nested/deep/c.txt", 0, c.len()).unwrap(), c);
    }

    // The image ends at the end of the content, however many catalog nodes
    // the random uuids took this time.
    {
        let eng = Engine::open(&out).unwrap();
        let hwm = eng.alloc_live_hwm().next_multiple_of(4096);
        assert_eq!(
            packed_len, hwm,
            "the image ({packed_len}) ends at live_hwm ({hwm})"
        );
    }

    // The same source with 4 MiB of slack: more than the catalogs of two runs
    // differ by.
    let slacked_len = {
        let slacked = dir.path().join("slacked.sfs");
        let status = Command::new(pack_bin())
            .args([
                "--insecure-test-key",
                "--slack",
                "4M",
                src.to_str().unwrap(),
                slacked.to_str().unwrap(),
            ])
            .status()
            .expect("run sfs-pack --slack");
        assert!(status.success(), "sfs-pack --slack exit: {status:?}");
        std::fs::metadata(&slacked).unwrap().len()
    };

    assert!(
        packed_len < slacked_len,
        "without slack ({packed_len}), with slack ({slacked_len})"
    );
}

/// Files above 64 MiB have fragments of 4 MiB. Written in smaller pieces they
/// left old versions behind: the image was twice as large as the content, or
/// `sfs-pack` ended with "EvictionTail is not empty".
#[test]
fn large_files_leave_no_history() {
    let dir = tempfile::tempdir().unwrap();
    for cipher in ["none", "gcm", "xts"] {
        let mut content = 0;
        let src = dir.path().join("src");
        let sizes = [(1 << 20) + 1, (64 << 20) - 1, 64 << 20, (65 << 20), (70 << 20) + 123];
        for (i, &len) in sizes.iter().enumerate() {
            let bytes: Vec<u8> = (0..len).map(|b: usize| (b >> 12) as u8 ^ b as u8 ^ i as u8).collect();
            write_file(&src.join(i.to_string()), &bytes);
            content += len as u64;
        }
        let out = dir.path().join(format!("{cipher}.sfs"));
        let run = Command::new(pack_bin())
            .args(["--insecure-test-key", "--cipher", cipher, src.to_str().unwrap(), out.to_str().unwrap()])
            .output()
            .expect("run sfs-pack");
        assert!(run.status.success(), "{cipher}: {}", String::from_utf8_lossy(&run.stderr));

        let image = std::fs::metadata(&out).unwrap().len();
        assert!(image < content + (1 << 20), "{cipher}: {content} bytes of content, an image of {image}");
        let eng = Engine::open(&out).unwrap();
        for (i, &len) in sizes.iter().enumerate() {
            let (read, file) = (eng.read_at(&format!("/{i}"), 0, len + 1).unwrap(), std::fs::read(src.join(i.to_string())).unwrap());
            assert!(read == file, "{cipher}: /{i} differs");
        }
    }
}
