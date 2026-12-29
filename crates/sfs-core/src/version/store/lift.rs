//! From format v12 to v14 ([`Engine::upgrade`]), in one header commit.

use super::*;

/// HEAD of commits before rc.3 from the unit `.sfs/COMMIT_HEAD`
/// ([`COMMIT_HEAD_KEY`]) the key catalog `kc` names, shared by
/// [`Engine::lift`] and scan recovery: its 16-byte commitish, and the path
/// dropped from `kc` (no tombstone, as [`Engine::unlink_pathless`]).  The
/// caller puts the HEAD into the header and publishes both in one header
/// commit; it calls this only while the header's `commit_head` is empty.
/// `Ok(None)`: the path does not exist.
///
/// The head record is read through the id catalog `ic` with the header's
/// signature check: in a WriterSet container `writer_set` has to be the
/// loaded set.
///
/// # Errors
///
/// [`Error::Integrity`] when the unit's content is not exactly 16 bytes;
/// the path stays then and no HEAD is taken.  Read errors as they come.
pub(crate) fn take_commit_head_unit(
    b: &mut Backend,
    alloc: &mut Allocator,
    kc: &mut KeyCatalog,
    ic: &IdCatalog,
    h: &ContainerHeader,
    root_key: &[u8; 32],
    writer_set: Option<&crate::version::writerset::WriterSet>,
) -> Result<Option<[u8; 16]>> {
    let Some(uuid) = kc.get_path(b, COMMIT_HEAD_KEY.as_bytes())? else {
        return Ok(None);
    };
    let addr = ic
        .get_uuid(b, &uuid)?
        .ok_or_else(|| Error::Integrity(format!("{COMMIT_HEAD_KEY}: the unit has no record")))?;
    let rec = read_unit_record(b, addr, h.cipher, root_key, h.sign_mode, &h.writer_pubkey, writer_set, &NO_CONTAINER)?;
    let sm = rec.streams[StreamKind::Content as usize]
        .as_ref()
        .ok_or_else(|| Error::Integrity(format!("{COMMIT_HEAD_KEY}: the unit has no content")))?;
    let len = stream_byte_len(sm);
    if len != 16 {
        return Err(Error::Integrity(format!(
            "{COMMIT_HEAD_KEY}: {len} bytes, a HEAD has 16; the path is kept"
        )));
    }
    let mut head = Vec::with_capacity(16);
    for (i, f) in sm.frags.iter().enumerate() {
        if f.version == 0 {
            head.resize(head.len() + (1usize << sm.fragsize_exp), 0);
            continue;
        }
        let mut stored = vec![0u8; f.loc.len as usize];
        b.read_at(f.loc.addr, &mut stored)?;
        crate::crypto::tag::attach(&mut stored, &f.tag);
        let ctx = BlockCtx { uuid, frag: i as u32, version: f.version, key_epoch: h.key_epoch };
        head.extend_from_slice(&cipher_of(f.suite)?.open(root_key, &ctx, &stored)?);
    }
    if head.len() < 16 {
        return Err(Error::Integrity(format!(
            "{COMMIT_HEAD_KEY}: the content holds {} bytes, a HEAD has 16; the path is kept",
            head.len()
        )));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&head[..16]);
    kc.remove_path(b, alloc, COMMIT_HEAD_KEY.as_bytes())?;
    Ok(Some(out))
}

impl Engine {
    /// Lift a container before v14 ([`Self::lift`]) as an operation of its own
    /// ([`Self::guarded_op`]), before a changing operation writes anything.
    /// No-op for a container in v14, a read-only engine and inside an
    /// operation (the outermost one lifted).
    pub(super) fn lift_if_needed(&mut self) -> Result<()> {
        if is_v14(&self.header) || self.read_only || self.op_depth > 0 {
            return Ok(());
        }
        self.guarded_op(Self::lift)
    }

    /// `Err` inside a write batch or transaction, for an operation that frees
    /// blocks the committed state still names once its own commit replaced it
    /// ([`Self::evict`], [`Self::defrag`], [`Self::gc`]).  Inside a batch that
    /// commit does not happen: a later write of the batch took such a block,
    /// and after a crash or a rollback the committed state read foreign bytes.
    pub(super) fn refuse_in_batch(&self, what: &str) -> Result<()> {
        if self.suppress_commit {
            return Err(Error::Integrity(format!(
                "{what}: not inside a write batch or transaction; commit the batch first"
            )));
        }
        Ok(())
    }

    /// [`Self::lift_if_needed`] for an operation that commits the header
    /// itself ([`Self::prepare_header`] and `ContainerHeader::commit`) instead
    /// of through [`Self::publish`]: Writer-Set changes, `seal_to_fit`,
    /// `finish_key_refresh`.  Such a commit takes the header in memory with
    /// its committed catalog roots; inside a write batch or transaction it
    /// would commit what is staged there in part (a lift without the removal
    /// of `.sfs/COMMIT_HEAD`, changes a rollback could no longer take back).
    /// So it is refused there, for a container of every format version:
    /// commit the batch first.
    pub(super) fn lift_before_header_commit(&mut self, what: &str) -> Result<()> {
        if self.read_only {
            return Ok(());
        }
        if self.suppress_commit {
            return Err(Error::Integrity(format!(
                "{what}: not inside a write batch or transaction (it commits the header); commit the batch first"
            )));
        }
        self.lift_if_needed()
    }

    /// Lift a container before v14 (rc.1, rc.2: v12; interim builds: v13) to
    /// format v14, in one header commit (format consolidation v14):
    ///
    /// - `commit_head` from the unit `.sfs/COMMIT_HEAD` (HEAD of commits
    ///   before rc.3, read only here and in scan recovery, and only while
    ///   the header field is empty), and the path dropped
    ///   ([`take_commit_head_unit`]); a unit that is not exactly 16 bytes (or
    ///   does not read) is `Err`, the container stays as it is.  With the
    ///   header field already set, the path is dropped without reading the
    ///   unit and `commit_head` stays;
    /// - `frontier` recorded ([`Self::stamped`]);
    /// - the key ring in version 3 with the integrity key
    ///   ([`Self::integrity_key`], [`Self::ring_v3`]), sealed under the
    ///   current root key;
    /// - content suite 1 → 4 ([`write_suite`]; fragments of suite 1 stay
    ///   readable);
    /// - `format_version = 14`.
    ///
    /// Records, history and the Writer-Set are not touched.  The integrity
    /// key is checked first: a container without one (re-keyed before the
    /// key ring) is not lifted, nothing is written, and the error names the
    /// remedy ([`crate::crypto::key_ring::NEED_NEW_CONTAINER`]).
    ///
    /// Runs through [`Self::guarded_op`] ([`Self::lift_if_needed`],
    /// [`Self::upgrade`]).  The commit is that of [`Self::publish`]: inside a
    /// write batch the lift is staged with the batch, and a crash before the
    /// commit leaves the container as it was (header 12/13, path present).
    fn lift(&mut self) -> Result<()> {
        use crate::crypto::key_ring::Ring;
        if is_v14(&self.header) {
            return Ok(());
        }
        self.integrity_key()?;
        let ring = self.ring_v3()?;

        // HEAD of commits before The unit `.sfs/COMMIT_HEAD` names
        // it while the header field is empty (only then is it read); the
        // path goes with this commit (shared with scan recovery,
        // `take_commit_head_unit`).
        let mut commit_head = self.header.commit_head;
        if commit_head == [0u8; 16] {
            let taken = take_commit_head_unit(
                &mut self.backend,
                &mut self.alloc,
                &mut self.key_catalog,
                &self.id_catalog,
                &self.header,
                &self.root_key,
                self.writer_set.as_ref(),
            )?;
            if let Some(head) = taken {
                self.resolve_cache.lock().unwrap().remove(COMMIT_HEAD_KEY);
                commit_head = head;
            }
        } else if self.key_catalog.remove_path(&mut self.backend, &mut self.alloc, COMMIT_HEAD_KEY.as_bytes())? {
            // The header field is set: the unit is not read, the path goes all the same.
            self.resolve_cache.lock().unwrap().remove(COMMIT_HEAD_KEY);
        }

        // The key ring in version 3 under the current root key and epoch.
        let blob = ring.seal(&self.root_key, self.header.key_epoch);
        let loc = store_writerset_blob(&mut self.backend, &mut self.alloc, &blob)?;

        // Everything below goes into one header commit.
        if commit_head != self.header.commit_head {
            // The change set was relative to no commit; the next commit scans.
            self.changes.mark_unknown();
        }
        self.header.commit_head = commit_head;
        self.header.key_ring = encode_blob_loc(loc.addr, blob.len() as u64);
        self.header.content_cipher = write_suite(self.header.content_cipher);
        self.header.format_version = FORMAT_VERSION;
        self.publish()?;
        self.key_ring = Ring::V3(ring);
        Ok(())
    }

    /// Lift a container before v14 (rc.1, rc.2, interim builds) to format v14
    /// (`Self::lift`); no-op for a container in v14.  Every changing
    /// operation lifts on its own; `upgrade` lifts without changing
    /// anything else (`sfs upgrade <container>`).  Reading (open, read,
    /// `verify`, the info tools) does not lift.
    ///
    /// # Errors
    ///
    /// - The engine is read-only.
    /// - The container holds no root key of key epoch 0 and no grant gave
    ///   the integrity key (re-keyed before the key ring, rc.1/rc.2): the
    ///   remedy [`crate::crypto::key_ring::NEED_NEW_CONTAINER`]; nothing is
    ///   written.
    pub fn upgrade(&mut self) -> Result<()> {
        if is_v14(&self.header) {
            return Ok(());
        }
        if self.read_only {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "upgrade: container is opened read-only",
            )));
        }
        if self.op_depth > 0 {
            return self.lift();
        }
        self.guarded_op(Self::lift)
    }
}
