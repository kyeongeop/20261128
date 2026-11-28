//! 重新生成 `fixtures/` 目录下的确定性 tar 夹具（仅写入仓库内目录）。

use std::fs;
use std::path::PathBuf;

use archive_check::fixtures;

fn main() {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    fs::create_dir_all(&base).expect("create fixtures directory");

    let cases: [(&str, Vec<u8>); 7] = [
        ("release-good.tar", fixtures::good_tar()),
        ("release-bad.tar", fixtures::bad_tar()),
        ("release-fixed.tar", fixtures::fixed_tar()),
        ("release-partial-fix.tar", fixtures::partial_fix_tar()),
        ("truncated.tar", fixtures::truncated_tar()),
        ("trailing-garbage.tar", fixtures::trailing_garbage_tar()),
        ("longname.tar", fixtures::longname_tar()),
    ];
    for (name, bytes) in cases {
        let path = base.join(name);
        fs::write(&path, bytes).expect("write fixture tar");
        println!("wrote {}", path.display());
    }
}
