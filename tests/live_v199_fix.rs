//! live v199 verification residues (InstaBox systemd leg):
//! D1 bare deploy guidance, D3 swap remove. Red first.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_abox-rs"))
}
fn root(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "abox-livev199-{}-{}-{:x}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|x| x.as_nanos())
            .unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr")).unwrap();
    d
}
fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(bin())
        .arg("--root")
        .arg(root)
        .args(args)
        .output()
        .unwrap()
}
fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}
fn write(p: &Path, s: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, s).unwrap();
}

// D1: bare-machine offline deploy must name the missing core
// binaries and geo data with the exact next step, never a bare
// success that crash-loops on first start.
#[test]
fn d1_bare_deploy_names_missing_core_and_geo() {
    let r = root("d1");
    let o = run(
        &r,
        &[
            "deploy-stack",
            "--core",
            "xray",
            "--mode",
            "ALL",
            "--server",
            "203.0.113.7",
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    let s = out(&o);
    assert!(
        s.contains("core binary missing") && s.contains("xray"),
        "missing-core guidance absent: {s}"
    );
    assert!(
        s.contains("hysteria"),
        "hysteria binary also missing in ALL mode: {s}"
    );
    assert!(
        s.contains("geo") && s.contains("guard geo"),
        "geo guidance must name the product command: {s}"
    );
    let _ = fs::remove_dir_all(&r);
}

// D3: swap remove exists, offline is a plan only, and a foreign
// (unmarked) swapfile is refused, never deleted.
#[test]
fn d3_swap_remove_offline_plan_and_foreign_refusal() {
    let r = root("swaprm");
    write(&r.join("etc/fstab"), "/dev/root / ext4 defaults 0 1\n# A-Box swap BEGIN\n/swapfile none swap sw 0 0\n# A-Box swap END\n");
    write(
        &r.join("etc/ddr/.swapfile.managed"),
        "A-Box managed swap v1\n",
    );
    write(&r.join("swapfile"), "fake-swap");
    let o = run(&r, &["ops", "swap", "remove", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    let s = out(&o);
    assert!(s.contains("swap remove offline"), "{s}");
    assert!(r.join("swapfile").exists(), "offline must not delete");
    assert!(
        fs::read_to_string(r.join("etc/fstab"))
            .unwrap()
            .contains("A-Box swap BEGIN"),
        "offline must not rewrite fstab"
    );
    // Foreign swapfile: no marker -> refuse.
    fs::remove_file(r.join("etc/ddr/.swapfile.managed")).unwrap();
    let o = run(&r, &["ops", "swap", "remove", "--json"]);
    assert!(!o.status.success(), "foreign swap must refuse: {}", out(&o));
    assert!(out(&o).contains("not A-Box managed"), "{}", out(&o));
    assert!(r.join("swapfile").exists());
    let _ = fs::remove_dir_all(&r);
}

// v200 retest residue: fresh xray ALL deploy FATALed hysteria
// "permission denied" -- identities were ensured after the hy2
// cert pair, so cert dir/key ownership normalization no-oped on
// the missing abox-hysteria account (dir 0700 root). Lock the
// ordering: identity ensure precedes cert ensure in
// deploy_converge, and the post-apply_units belt re-normalizes.
#[test]
fn fresh_deploy_identity_before_hy2_cert() {
    let src =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs")).unwrap();
    // Scope to the deploy_converge body only: everything after the
    // next top-level fn must not satisfy these assertions (a later
    // function/comment mentioning the same names is not the belt).
    let start = src
        .find("fn deploy_converge")
        .expect("deploy_converge present");
    let rest = &src[start..];
    let end = rest[1..].find("\nfn ").map(|i| i + 1).unwrap_or(rest.len());
    let deploy = &rest[..end];
    let identity = deploy
        .find("ensure_service_identity(")
        .expect("identity ensure call in deploy_converge");
    let cert = deploy
        .find("ensure_hy2_self_signed_cert(")
        .expect("cert ensure call in deploy_converge");
    assert!(
        identity < cert,
        "service identities must be ensured before the hy2 cert pair"
    );
    let apply = deploy
        .find("service::apply_units(")
        .expect("apply_units call in deploy_converge");
    assert!(cert < apply, "first cert ensure must precede apply_units");
    let belt = deploy
        .rfind("ensure_hy2_self_signed_cert(")
        .expect("cert ensure call in deploy_converge");
    assert!(belt > apply, "post-apply_units cert ownership belt missing");
}
