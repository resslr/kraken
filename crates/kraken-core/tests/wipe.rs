//! Watches freed memory for a password. In its own file because it replaces the allocator.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

use kraken_core::{
    Vault,
    crypto::kdf::KdfParams,
    import::Format,
    vault::{ImportTarget, ItemInput},
};

const MARK: &str = "MARKER-password-0123456789-abcde";
static WATCHING: AtomicBool = AtomicBool::new(false);
static LEAKS: AtomicUsize = AtomicUsize::new(0);

struct Watcher;

unsafe impl GlobalAlloc for Watcher {
    // Zeroed, so the scan below never reads uninitialized memory.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // Argon2's blocks are skipped for speed.
        if WATCHING.load(SeqCst) && layout.size() < 1 << 20 {
            let freed = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if freed.windows(MARK.len()).any(|w| w == MARK.as_bytes()) {
                LEAKS.fetch_add(1, SeqCst);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watcher = Watcher;

fn leaks<T>(run: impl FnOnce() -> T) -> (T, usize) {
    LEAKS.store(0, SeqCst);
    WATCHING.store(true, SeqCst);
    let out = run();
    WATCHING.store(false, SeqCst);
    (out, LEAKS.load(SeqCst))
}

#[test]
fn saving_reading_and_dropping_a_password_leaves_no_freed_copy() {
    let master = "correct horse battery staple";
    let mut v = Vault::create(master, KdfParams::MINIMUM, 1).unwrap();
    let persona = v.personas()[0].id.clone();
    let with = |password: &str| ItemInput {
        password: Some(password.into()),
        notes: Some("n".repeat(5_000)),
        ..Default::default()
    };
    let (marked, other) = (with(MARK), with("other"));

    let (id, n) = leaks(|| v.create_item(&persona, &marked, 2).unwrap());
    assert_eq!(n, 0, "create");
    let (_, n) = leaks(|| v.update_item(&id, &other, 3).unwrap());
    assert_eq!(n, 0, "move to history");
    let (_, n) = leaks(|| v.update_item(&id, &marked, 4).unwrap());
    assert_eq!(n, 0, "update");
    let (file, n) = leaks(|| v.export().unwrap());
    assert_eq!(n, 0, "export");
    let (_, n) = leaks(|| drop(Vault::unlock(&file, master).unwrap()));
    assert_eq!(n, 0, "unlock and drop");
    let (_, n) = leaks(|| drop(v.item(&id).unwrap()));
    assert_eq!(n, 0, "read");

    let exports = [
        (
            Format::Bitwarden,
            r#"{"items":[{"name":"b","login":{"password":"MARK"},"passwordHistory":[{"password":"MARK2"}]}]}"#,
        ),
        (Format::Csv, "title,password\nc,MARK\nd,\"\"\"MARK\"\"\"\n"),
        (
            Format::OnePassword,
            r#"{"accounts":[{"vaults":[{"items":[{"overview":{"title":"o"},"details":{
                "loginFields":[{"designation":"password","value":"MARK"}],"passwordHistory":[{"value":"MARK2"}]}}]}]}]}"#,
        ),
    ];
    for (format, text) in exports {
        let text = text.replace("MARK", MARK);
        for round in ["first", "repeated"] {
            let (_, n) = leaks(|| v.import(format, &text, ImportTarget::Folders, 5).unwrap());
            assert_eq!(n, 0, "{round} import, {format:?}");
        }
    }
}
