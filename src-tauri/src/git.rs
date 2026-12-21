//! Syncing the vault folder with a Git repository, using the installed `git` and its sign-in.
//!
//! Git cannot merge encrypted files, so PellKey does: it decrypts the entry lists of both sides
//! and of their common ancestor and merges entry by entry. If both sides changed the content of
//! the same entry, the newer one stays and the other is kept as a copy.

use crate::vault::{self, Index, ItemMeta, Vault, HEADER, INDEX, ITEMS};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

struct Output { ok: bool, stdout: Vec<u8>, stderr: String }

fn run(dir: Option<&Path>, args: &[&str]) -> Result<Output, String> {
    let mut c = Command::new("git");
    if let Some(d) = dir { c.arg("-C").arg(d); }
    // No hooks or helpers from the vault folder, no signing prompt.
    c.args(["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "commit.gpgSign=false", "-c", "core.quotePath=false"]);
    c.args(args).stdin(Stdio::null());
    for v in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"] { c.env_remove(v); }
    c.env("GIT_TERMINAL_PROMPT", "0").env("LC_ALL", "C");
    #[cfg(windows)]
    { use std::os::windows::process::CommandExt; c.creation_flags(0x0800_0000); } // no console window
    let o = c.output().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => "Git ist nicht installiert. Es gibt es unter git-scm.com, danach PellKey neu starten.".to_string(),
        _ => format!("Git ließ sich nicht starten: {e}"),
    })?;
    Ok(Output { ok: o.status.success(), stdout: o.stdout, stderr: String::from_utf8_lossy(&o.stderr).into_owned() })
}

fn git(dir: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let o = run(Some(dir), args)?;
    if o.ok { Ok(o.stdout) } else { Err(explain(&o.stderr)) }
}

fn text(dir: &Path, args: &[&str]) -> Result<String, String> {
    git(dir, args).map(|o| String::from_utf8_lossy(&o).trim().to_string())
}

/// Git's message in plain words, without credentials from an address.
fn explain(stderr: &str) -> String {
    let s = stderr.to_lowercase();
    let has = |x: &str| s.contains(x);
    if has("authentication failed") || has("could not read username") || has("permission denied (publickey") || has("terminal prompts disabled") {
        return "Git konnte sich nicht anmelden. Melde dich einmal mit Git an diesem Server an, z. B. mit „git clone“ im Terminal.".into();
    }
    if has("could not resolve host") || has("failed to connect") || has("timed out") {
        return "Der Git-Server ist nicht erreichbar.".into();
    }
    if has("repository not found") || has("does not appear to be a git repository") || has("not found") && has("repository") {
        return "Das Git-Repository wurde nicht gefunden, oder du hast keinen Zugriff darauf.".into();
    }
    if has("host key verification failed") {
        return "Git kennt den Schlüssel dieses SSH-Servers noch nicht. Verbinde dich einmal mit „ssh“ im Terminal und bestätige ihn.".into();
    }
    let lines: Vec<&str> = stderr.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("warning:") && !l.starts_with("hint:")).collect();
    format!("Git: {}", hide_credentials(&lines[lines.len().saturating_sub(3)..].join(" ")))
}

/// "https://user:token@host" -> "https://host"
fn hide_credentials(s: &str) -> String {
    s.split(' ').map(|w| match (w.find("://"), w.rfind('@')) {
        (Some(a), Some(b)) if b > a && !w[a..].starts_with("://git@") => format!("{}{}", &w[..a + 3], &w[b + 1..]),
        _ => w.to_string(),
    }).collect::<Vec<_>>().join(" ")
}

fn check_url(url: &str) -> Result<&str, String> {
    let u = url.trim();
    if u.is_empty() || u.starts_with('-') || u.contains("::") || u.contains(char::is_whitespace) && !Path::new(u).exists() {
        return Err("Die Adresse des Repositorys ist ungültig.".into());
    }
    if u.starts_with("http://") {
        return Err("Bitte eine Adresse mit https:// oder SSH verwenden.".into());
    }
    if u.starts_with("https://") && u.contains('@') {
        return Err("Bitte ohne Zugangsdaten in der Adresse. Git fragt selbst danach und merkt sie sich sicher.".into());
    }
    Ok(u)
}

#[derive(serde::Serialize)]
pub struct Status {
    /// The vault folder itself is a Git repository.
    repo: bool,
    /// The vault lies inside a bigger repository, which PellKey leaves alone.
    nested: bool,
    remote: Option<String>,
}

pub fn status(dir: &Path) -> Status {
    let repo = dir.join(".git").exists();
    let nested = !repo && run(Some(dir), &["rev-parse", "--show-toplevel"]).is_ok_and(|o| o.ok);
    let remote = if repo { text(dir, &["remote", "get-url", "origin"]).ok().map(|u| hide_credentials(&u)) } else { None };
    Status { repo, nested, remote }
}

/// Connects the vault folder with a remote repository. Nothing is transferred yet.
pub fn setup(dir: &Path, url: &str) -> Result<(), String> {
    let url = check_url(url)?;
    let st = status(dir);
    if st.nested {
        return Err("Der Tresor liegt in einem Unterordner eines anderen Git-Repositorys. Der Abgleich braucht ein eigenes Repository nur für den Tresor.".into());
    }
    // Checks the address and the sign-in before anything is created, and tells the branch name.
    let o = run(None, &["ls-remote", "--symref", "--", url, "HEAD"])?;
    if !o.ok { return Err(explain(&o.stderr)); }
    if !st.repo {
        let out = String::from_utf8_lossy(&o.stdout).into_owned();
        let branch = out.lines().find_map(|l| l.strip_prefix("ref: refs/heads/")?.split('\t').next()).unwrap_or("main");
        git(dir, &["init", "-q", "-b", branch])?;
    }
    let verb = if st.remote.is_some() { "set-url" } else { "add" };
    git(dir, &["remote", verb, "origin", url]).map(|_| ())
}

/// Fetches a vault from a repository into an empty folder.
pub fn clone(url: &str, dir: &Path) -> Result<(), String> {
    let url = check_url(url)?;
    if fs::read_dir(dir).is_ok_and(|mut d| d.next().is_some()) {
        return Err("Der Ordner ist nicht leer. Bitte einen leeren Ordner wählen.".into());
    }
    let o = run(None, &["clone", "-q", "--", url, &dir.to_string_lossy()])?;
    if !o.ok { return Err(explain(&o.stderr)); }
    if vault::probe(dir) != vault::Probe::Vault {
        return Err("In diesem Repository liegt kein PellKey-Tresor. Es wurde trotzdem in den Ordner geholt.".into());
    }
    Ok(())
}

pub fn branch(dir: &Path) -> Result<String, String> {
    text(dir, &["symbolic-ref", "--short", "HEAD"]).map_err(|_| "Im Repository des Tresors ist kein Branch ausgecheckt.".into())
}

fn commit(dir: &Path, msg: &str, paths: &[&str]) -> Result<(), String> {
    let mut args = vec![];
    if text(dir, &["config", "user.email"]).unwrap_or_default().is_empty() {
        args.extend(["-c", "user.name=PellKey", "-c", "user.email=pellkey@localhost"]);
    }
    args.extend(["commit", "-q", "-m", msg]);
    if !paths.is_empty() { args.push("--"); args.extend(paths); }
    git(dir, &args).map(|_| ())
}

fn vault_paths(dir: &Path) -> Vec<&'static str> {
    [HEADER, INDEX, ITEMS, ".gitattributes"].into_iter().filter(|p| dir.join(p).exists()).collect()
}

/// Commits the vault's files, and nothing else in the folder.
pub fn commit_local(v: &Vault) -> Result<(), String> {
    let dir = v.dir();
    if run(Some(dir), &["rev-parse", "-q", "--verify", "MERGE_HEAD"])?.ok {
        return Err("Im Repository des Tresors ist eine Zusammenführung offen. Bitte erst mit Git abschließen oder abbrechen.".into());
    }
    let paths = vault_paths(dir);
    let mut add = vec!["add", "-A", "--"];
    add.extend(&paths);
    git(dir, &add)?;
    let mut diff = vec!["diff", "--cached", "--quiet", "--"];
    diff.extend(&paths);
    if run(Some(dir), &diff)?.ok { return Ok(()); }
    commit(dir, "Tresor aktualisiert", &paths)
}

pub fn fetch(dir: &Path) -> Result<(), String> {
    git(dir, &["fetch", "-q", "--prune", "origin"]).map(|_| ())
}

/// Pushes. `false`: someone else was faster, fetch and merge again.
pub fn push(dir: &Path, branch: &str) -> Result<bool, String> {
    let o = run(Some(dir), &["push", "-q", "-u", "origin", &format!("HEAD:refs/heads/{branch}")])?;
    if o.ok { return Ok(true); }
    if o.stderr.contains("fetch first") || o.stderr.contains("non-fast-forward") || o.stderr.contains("cannot lock ref") { return Ok(false); }
    Err(explain(&o.stderr))
}

#[derive(serde::Serialize, Default, Clone)]
pub struct Merged {
    /// Something came in from the repository.
    pub received: bool,
    /// Entries changed on both sides; the older version was kept as a copy.
    pub copies: usize,
    /// Master password or recovery code changed on both sides; the local one stays.
    pub header_conflict: bool,
}

/// The vault files of one revision: path -> blob hash.
fn tree(dir: &Path, rev: &str) -> Result<HashMap<String, String>, String> {
    let out = git(dir, &["ls-tree", "-r", "-z", rev])?;
    Ok(String::from_utf8_lossy(&out).split('\0').filter_map(|l| {
        let (info, path) = l.split_once('\t')?;
        Some((path.to_string(), info.split(' ').nth(2)?.to_string()))
    }).collect())
}

fn blob(dir: &Path, hash: &str) -> Result<Vec<u8>, String> { git(dir, &["cat-file", "blob", hash]) }

struct Side { index: Index, files: HashMap<String, String> }

impl Side {
    fn load(v: &Vault, rev: &str) -> Result<Side, String> {
        let files = tree(v.dir(), rev)?;
        let index = match files.get(INDEX) {
            Some(h) => v.read_index(&blob(v.dir(), h)?).map_err(|_| "Im Git-Repository liegt ein anderer Tresor, oder seine Liste ist beschädigt. Es wurde nichts geändert.")?,
            None => Index::default(),
        };
        Ok(Side { index, files })
    }
    fn meta(&self, id: &str) -> Option<&ItemMeta> { self.index.items.iter().find(|m| m.id == id) }
    fn file(&self, id: &str) -> Option<&String> { self.files.get(&item_file(id)) }
}

fn item_file(id: &str) -> String { format!("{ITEMS}/{id}.enc") }

/// Three-way choice: whoever changed it wins; if both did, `theirs_newer` decides.
fn pick<T: PartialEq + Clone>(base: Option<&T>, ours: &T, theirs: &T, theirs_newer: bool) -> T {
    if ours == theirs || base == Some(theirs) { ours.clone() }
    else if base == Some(ours) || theirs_newer { theirs.clone() }
    else { ours.clone() }
}

/// Brings the fetched state into the vault folder. Call with the vault locked (`Vault::begin`).
pub fn integrate(v: &mut Vault, branch: &str) -> Result<Merged, String> {
    let dir = v.dir().to_path_buf();
    let remote = format!("refs/remotes/origin/{branch}");
    commit_local(v)?;
    let theirs = run(Some(&dir), &["rev-parse", "-q", "--verify", &remote])?;
    if !theirs.ok { return Ok(Merged::default()); } // first push
    let theirs = String::from_utf8_lossy(&theirs.stdout).trim().to_string();
    let ours = text(&dir, &["rev-parse", "HEAD"])?;
    let base = run(Some(&dir), &["merge-base", &ours, &theirs])?;
    let base = base.ok.then(|| String::from_utf8_lossy(&base.stdout).trim().to_string());
    if base.as_ref() == Some(&theirs) { return Ok(Merged::default()); }

    // Loading also proves that the other side is this vault, before anything is touched.
    let t = Side::load(v, &theirs)?;
    if base.as_ref() == Some(&ours) && t.files.contains_key(HEADER) && t.files.contains_key(INDEX) {
        git(&dir, &["merge", "-q", "--ff-only", &theirs])?;
        v.refresh()?;
        return Ok(Merged { received: true, ..Default::default() });
    }
    let o = Side::load(v, &ours)?;
    let b = match &base { Some(r) => Side::load(v, r)?, None => Side { index: Index::default(), files: HashMap::new() } };

    let m = run(Some(&dir), &["merge", "-q", "--no-commit", "--no-ff", "--allow-unrelated-histories", &theirs])?;
    if !run(Some(&dir), &["rev-parse", "-q", "--verify", "MERGE_HEAD"])?.ok { return Err(explain(&m.stderr)); }
    let foreign = || -> Result<(), String> {
        let open = text(&dir, &["diff", "--name-only", "--diff-filter=U"])?;
        let open: Vec<&str> = open.lines().filter(|p| ![HEADER, INDEX, ".gitattributes"].contains(p) && !p.starts_with("items/")).collect();
        if open.is_empty() { return Ok(()); }
        Err(format!("Diese Dateien im Repository widersprechen sich und gehören nicht zum Tresor. Bitte mit Git lösen: {}", open.join(", ")))
    };
    let result = foreign().and_then(|_| apply(v, &b, &o, &t)).and_then(|r| {
        let mut add = vec!["add", "-A", "--"];
        let paths = vault_paths(&dir);
        add.extend(&paths);
        git(&dir, &add)?;
        commit(&dir, "Tresor zusammengeführt", &[])?;
        Ok(r)
    });
    if result.is_err() {
        let _ = run(Some(&dir), &["merge", "--abort"]);
        // Files the merge wrote anew are not Git's to remove; HEAD has everything it needs.
        let _ = run(Some(&dir), &["checkout", "-q", "-f", "HEAD", "--", HEADER, INDEX, ITEMS]);
        let _ = v.refresh();
    }
    result
}

fn apply(v: &mut Vault, b: &Side, o: &Side, t: &Side) -> Result<Merged, String> {
    let dir = v.dir().to_path_buf();
    let mut out = Merged { received: true, ..Default::default() };
    let ids: BTreeSet<String> = o.index.items.iter().chain(&t.index.items).chain(&b.index.items).map(|m| m.id.clone()).collect();
    let mut keep: BTreeMap<String, (ItemMeta, String)> = BTreeMap::new();
    let mut copies: Vec<(ItemMeta, Vec<u8>)> = Vec::new();

    for id in &ids {
        let (bm, om, tm) = (b.meta(id), o.meta(id), t.meta(id));
        let (bf, of, tf) = (b.file(id), o.file(id), t.file(id));
        match (om, tm) {
            (Some(om), Some(tm)) => {
                let newer = tm.updated > om.updated;
                let meta = ItemMeta {
                    id: id.clone(),
                    kind: pick(bm.map(|m| &m.kind), &om.kind, &tm.kind, newer),
                    name: pick(bm.map(|m| &m.name), &om.name, &tm.name, newer),
                    tags: pick(bm.map(|m| &m.tags), &om.tags, &tm.tags, newer),
                    folder: pick(bm.map(|m| &m.folder), &om.folder, &tm.folder, newer),
                    created: om.created.min(tm.created),
                    updated: om.updated.max(tm.updated),
                };
                let (of, tf) = match (of, tf) {
                    (Some(a), Some(b)) => (a, b),
                    (Some(a), None) | (None, Some(a)) => (a, a),
                    (None, None) => { continue; }
                };
                let file = pick(bf, of, tf, newer);
                if of != tf && bf != Some(of) && bf != Some(tf) {
                    let read = |h: &String| blob(&dir, h).and_then(|d| v.read_item(id, &d));
                    let (a, c) = (read(of)?, read(tf)?);
                    if *a != *c {
                        let (lost, from) = if newer { (a, om) } else { (c, tm) };
                        copies.push((from.clone(), lost.to_vec()));
                    }
                }
                keep.insert(id.clone(), (meta, file));
            }
            // Missing on one side: deleted there, unless the other side changed it since or it is new.
            (Some(m), None) if bm != Some(m) || bf != of => { if let Some(f) = of { keep.insert(id.clone(), (m.clone(), f.clone())); } }
            (None, Some(m)) if bm != Some(m) || bf != tf => { if let Some(f) = tf { keep.insert(id.clone(), (m.clone(), f.clone())); } }
            _ => {}
        }
    }

    // Folders: keep what both have and what is new on one side.
    let has = |s: &Side, f: &String| s.index.folders.contains(f);
    let mut folders: Vec<String> = o.index.folders.iter().chain(&t.index.folders)
        .filter(|f| (has(o, f) && has(t, f)) || !has(b, f)).cloned().collect();
    folders.extend(keep.values().filter_map(|(m, _)| m.folder.clone()));
    folders.extend(copies.iter().filter_map(|(m, _)| m.folder.clone()));
    folders.sort_by_key(|f| f.to_lowercase());
    folders.dedup();

    // Header (master password, recovery code). No PellKey header there: keep ours.
    if let (Some(oh), Some(th)) = (o.files.get(HEADER), t.files.get(HEADER)) {
        let bh = b.files.get(HEADER);
        out.header_conflict = oh != th && bh != Some(oh) && bh != Some(th);
        vault::write_atomic(&dir.join(HEADER), &blob(&dir, &pick(bh, oh, th, false))?)?;
    } else if let Some(oh) = o.files.get(HEADER) {
        vault::write_atomic(&dir.join(HEADER), &blob(&dir, oh)?)?;
    }

    fs::create_dir_all(dir.join(ITEMS)).map_err(|e| e.to_string())?;
    for (id, (_, hash)) in &keep {
        let data = blob(&dir, hash)?;
        v.read_item(id, &data).map_err(|e| format!("Eintrag {}: {e}", &id[..8]))?;
        vault::write_atomic(&dir.join(item_file(id)), &data)?;
    }
    for id in ids.iter().filter(|id| !keep.contains_key(*id)) {
        let _ = fs::remove_file(dir.join(item_file(id)));
    }
    let mut items: Vec<ItemMeta> = keep.into_values().map(|(m, _)| m).collect();
    for (m, plain) in copies {
        let id = uuid::Uuid::new_v4().to_string();
        v.write_item(&id, &plain)?;
        items.push(ItemMeta { id, name: format!("{} (andere Fassung)", m.name), ..m });
        out.copies += 1;
    }
    items.sort_by_key(|m| m.created);
    v.replace_index(Index { items, folders })?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::PathBuf;

    const PW: &str = "korrekt pferd batterie";

    fn sync(v: &mut Vault) -> Result<Merged, String> {
        let dir = v.dir().to_path_buf();
        let br = { let _l = v.begin()?; commit_local(v)?; branch(&dir)? };
        fetch(&dir)?;
        let m = { let _l = v.begin()?; integrate(v, &br)? };
        assert!(push(&dir, &br)?);
        Ok(m)
    }

    /// A bare remote with a vault, and two computers that have it.
    fn two() -> (PathBuf, Vault, Vault) {
        let base = std::env::temp_dir().join(format!("pellkey-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();
        let remote = base.join("remote.git");
        git(&base, &["init", "-q", "--bare", "-b", "main", "remote.git"]).unwrap();
        let (mut a, _) = Vault::create(&base.join("a"), PW).unwrap();
        a.put(None, "ssh", "Eins", vec![], &json!({"n": 1})).unwrap();
        setup(a.dir(), &remote.to_string_lossy()).unwrap();
        sync(&mut a).unwrap();
        clone(&remote.to_string_lossy(), &base.join("b")).unwrap();
        let b = Vault::unlock(&base.join("b"), PW).unwrap();
        (base, a, b)
    }

    fn names(v: &Vault) -> Vec<String> {
        let mut n: Vec<_> = v.list().iter().map(|m| { v.get(&m.id).unwrap(); m.name.clone() }).collect();
        n.sort();
        n
    }

    #[test]
    fn both_sides_add_rename_and_delete() {
        let (base, mut a, mut b) = two();
        let one = a.list()[0].id.clone();
        let two = a.put(None, "ssh", "Zwei", vec![], &json!({"n": 2})).unwrap();
        sync(&mut a).unwrap();
        assert!(sync(&mut b).unwrap().received);
        assert_eq!(names(&b), ["Eins", "Zwei"]);

        a.put(None, "ssh", "Von A", vec![], &json!({})).unwrap();
        a.item_rename(&one, "Eins neu").unwrap();
        b.put(None, "ssh", "Von B", vec![], &json!({})).unwrap();
        b.folder_create("Arbeit").unwrap();
        b.item_move(&one, Some("Arbeit")).unwrap();
        b.delete(&two.id).unwrap();
        sync(&mut a).unwrap();
        let m = sync(&mut b).unwrap();
        assert_eq!((m.copies, m.header_conflict), (0, false));
        sync(&mut a).unwrap();
        for v in [&a, &b] {
            assert_eq!(names(v), ["Eins neu", "Von A", "Von B"]);
            assert_eq!(v.list().iter().find(|m| m.id == one).unwrap().folder.as_deref(), Some("Arbeit"));
            assert!(v.orphans().is_empty());
            assert!(text(v.dir(), &["status", "--porcelain"]).unwrap().is_empty());
        }
        fs::remove_dir_all(base).ok();
    }

    #[test]
    fn same_entry_changed_twice_keeps_both() {
        let (base, mut a, mut b) = two();
        let id = a.list()[0].id.clone();
        a.update_data(&id, |d| d["n"] = json!("A")).unwrap();
        b.update_data(&id, |d| d["n"] = json!("B")).unwrap();
        sync(&mut a).unwrap();
        assert_eq!(sync(&mut b).unwrap().copies, 1);
        let mut n: Vec<_> = b.list().iter().map(|m| b.get(&m.id).unwrap()["n"].as_str().unwrap().to_string()).collect();
        n.sort();
        assert_eq!(n, ["A", "B"]);
        // Deleted here, changed there: the change survives.
        sync(&mut a).unwrap();
        a.delete(&id).unwrap();
        b.update_data(&id, |d| d["n"] = json!("C")).unwrap();
        sync(&mut a).unwrap();
        sync(&mut b).unwrap();
        assert_eq!(b.get(&id).unwrap()["n"], "C");
        fs::remove_dir_all(base).ok();
    }

    #[test]
    fn password_change_travels() {
        let (base, mut a, mut b) = two();
        a.change_password(PW, "ein ganz neues passwort").unwrap();
        b.put(None, "ssh", "Von B", vec![], &json!({})).unwrap();
        sync(&mut a).unwrap();
        assert!(!sync(&mut b).unwrap().header_conflict);
        Vault::unlock(b.dir(), "ein ganz neues passwort").unwrap();
        assert_eq!(names(&b), ["Eins", "Von B"]);
        fs::remove_dir_all(base).ok();
    }

    #[test]
    fn foreign_vault_and_foreign_conflict_change_nothing() {
        let (base, mut a, mut b) = two();
        let (mut c, _) = Vault::create(&base.join("c"), PW).unwrap();
        c.put(None, "ssh", "Fremd", vec![], &json!({})).unwrap();
        setup(c.dir(), &base.join("remote.git").to_string_lossy()).unwrap();
        assert!(sync(&mut c).err().unwrap().contains("anderer Tresor"));
        assert_eq!(names(&c), ["Fremd"]);

        // Another file in the repository, changed on both sides: PellKey backs out cleanly.
        for (v, t) in [(&mut a, "A"), (&mut b, "B")] {
            fs::write(v.dir().join("README.md"), t).unwrap();
            git(v.dir(), &["add", "README.md"]).unwrap();
            commit(v.dir(), "README", &["README.md"]).unwrap();
            v.put(None, "ssh", t, vec![], &json!({})).unwrap();
        }
        sync(&mut a).unwrap();
        assert!(sync(&mut b).err().unwrap().contains("README.md"));
        assert_eq!(names(&b), ["B", "Eins"]);
        assert_eq!(fs::read_to_string(b.dir().join("README.md")).unwrap(), "B");
        assert!(text(b.dir(), &["status", "--porcelain"]).unwrap().is_empty());
        fs::remove_dir_all(base).ok();
    }

    #[test]
    fn remote_with_readme_only() {
        let base = std::env::temp_dir().join(format!("pellkey-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(base.join("w")).unwrap();
        git(&base, &["init", "-q", "--bare", "-b", "trunk", "remote.git"]).unwrap();
        let remote = base.join("remote.git").to_string_lossy().into_owned();
        let w = base.join("w");
        git(&w, &["init", "-q", "-b", "trunk"]).unwrap();
        fs::write(w.join("README.md"), "Hallo").unwrap();
        git(&w, &["add", "."]).unwrap();
        commit(&w, "Start", &[]).unwrap();
        git(&w, &["push", "-q", &remote, "trunk"]).unwrap();
        let (mut a, _) = Vault::create(&base.join("a"), PW).unwrap();
        a.put(None, "ssh", "Eins", vec![], &json!({})).unwrap();
        setup(a.dir(), &remote).unwrap();
        assert_eq!(branch(a.dir()).unwrap(), "trunk");
        sync(&mut a).unwrap();
        assert!(a.dir().join("README.md").is_file());
        assert_eq!(names(&a), ["Eins"]);
        fs::remove_dir_all(base).ok();
    }

    #[test]
    fn urls_and_messages() {
        for bad in ["", "-x", "ext::sh -c x", "http://example.org/x", "https://u:p@example.org/x"] { assert!(check_url(bad).is_err(), "{bad}"); }
        for good in ["https://example.org/x.git", "git@example.org:x/y.git", "ssh://git@example.org/x"] { check_url(good).unwrap(); }
        assert_eq!(hide_credentials("fatal: https://u:geheim@example.org/x"), "fatal: https://example.org/x");
    }
}
