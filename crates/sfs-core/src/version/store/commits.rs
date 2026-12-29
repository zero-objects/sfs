//! Commits that come from other replicas.
//!
//! A commit is a unit whose uuid is the commitish; it has no path.  For the
//! sync it has the key `.sfs/commits/<uuid>`, which is not in the catalog.  HEAD
//! is a field of the header and stays local.  After a round
//! [`Engine::settle_commits`] looks at the commits that are new here:
//!
//! * HEAD moves to one that descends from it.
//! * One that does not descend from HEAD, nor HEAD from it, is another head
//!   ([`Engine::commit_heads`]).  The next commit has all heads as parents.
//! * The states of the new commits that this replica has are pinned, so that
//!   the retention keeps them.  A state that a peer had replaced before the
//!   round does not come with the commit; reading it says so.

use super::gc::parse_uuid_hex;
use super::*;

/// The heads beside HEAD, 16 bytes each.
const OTHER_HEADS_KEY: &str = ".sfs/local/heads";

/// The key of the commit `uuid` in the sync.
pub(super) fn commit_key(uuid: &Uuid) -> Vec<u8> {
    let hex: String = uuid.iter().map(|b| format!("{b:02x}")).collect();
    format!("{LEGACY_COMMITS_PREFIX}{hex}").into_bytes()
}

/// The commit that `key` names.
pub(super) fn commit_of_key(key: &[u8]) -> Option<Uuid> {
    parse_uuid_hex(key.strip_prefix(LEGACY_COMMITS_PREFIX.as_bytes())?)
}

/// Commits by their parents, those of which this replica has the content.
struct Graph {
    parents: HashMap<Uuid, Vec<Uuid>>,
    /// Here without content: a block has not arrived, or is damaged.
    waiting: HashSet<Uuid>,
}

impl Graph {
    /// `from` and every commit before them; `None` when one of them waits.
    /// A parent this replica does not know at all ends the line, but not for a
    /// commit whose list is relative to it: that one waits.
    fn history(&self, from: &[Uuid]) -> Option<HashSet<Uuid>> {
        let mut seen: HashSet<Uuid> = HashSet::new();
        let mut stack = from.to_vec();
        while let Some(id) = stack.pop() {
            if self.waiting.contains(&id) {
                return None;
            }
            if seen.insert(id) {
                stack.extend(self.parents.get(&id).into_iter().flatten().copied());
            }
        }
        Some(seen)
    }

    /// HEAD and the other heads, for the present `head`.
    ///
    /// Of several commits that descend from HEAD the one with the greatest
    /// uuid is the next HEAD: every replica takes the same one.
    fn heads(&self, head: Option<Uuid>) -> (Option<Uuid>, Vec<Uuid>) {
        let inner: HashSet<&Uuid> = self.parents.values().flatten().collect();
        let of_head = head.and_then(|h| self.history(&[h])).unwrap_or_default();
        let mut tips: Vec<(Uuid, HashSet<Uuid>)> = self
            .parents
            .keys()
            .filter(|id| !inner.contains(id) && !of_head.contains(*id))
            .filter_map(|id| self.history(&[*id]).map(|h| (*id, h)))
            .collect();
        tips.sort_by_key(|tip| std::cmp::Reverse(tip.0));
        let next = tips.iter().position(|(_, h)| head.is_none_or(|head| h.contains(&head)));
        let head = next.map(|i| tips.remove(i).0).or(head);
        (head, tips.into_iter().map(|(id, _)| id).collect())
    }
}

impl Engine {
    /// The unit that `key` names in the sync: that of the path, or a commit.
    pub(super) fn uuid_of_sync_key(&self, key: &[u8]) -> Result<Option<Uuid>> {
        if let Some(uuid) = self.cat_get_path(key)? {
            return Ok(Some(uuid));
        }
        match commit_of_key(key) {
            Some(uuid) if self.is_commit_unit(&uuid)? => Ok(Some(uuid)),
            _ => Ok(None),
        }
    }

    /// Whether `uuid` is a commit without a path.
    pub fn is_commit_unit(&self, uuid: &Uuid) -> Result<bool> {
        let Some(head) = self.cat_get_uuid(uuid)? else { return Ok(false) };
        Ok(self.cat_paths_of(uuid)?.is_empty() && self.record_is_commit(&self.read_head_record(head)?)?)
    }

    /// Whether `rec`, the head of a unit without a path, is that of a commit.
    /// Every other unit with content has names in a v14 record.
    fn record_is_commit(&self, rec: &UnitRecord) -> Result<bool> {
        if rec.binding.is_some() || rec.streams[StreamKind::Content as usize].is_none() {
            return Ok(false);
        }
        match rec.signed {
            Signed::V14 { .. } => Ok(true),
            // Also a unit that was removed before v14.
            Signed::Alt { .. } => {
                if let Some(known) = self.commit_links.lock().unwrap().get(&rec.uuid) {
                    return Ok(known.is_some());
                }
                let is = self.holds_commit(rec)?;
                if !is {
                    self.commit_links.lock().unwrap().insert(rec.uuid, None);
                }
                Ok(is)
            }
        }
    }

    /// The commits without a path; `named` are the units a catalog key names.
    pub(super) fn commits_without_path(&self, named: &HashSet<Uuid>) -> Result<Vec<Uuid>> {
        let mut out = Vec::new();
        for (uuid, head) in self.cat_scan_all()? {
            if !named.contains(&uuid) && self.record_is_commit(&self.read_head_record(head)?)? {
                out.push(uuid);
            }
        }
        Ok(out)
    }

    /// The plaintext of the first content fragment; `None` without content or
    /// while its block has not arrived.
    pub(super) fn first_fragment(&self, rec: &UnitRecord) -> Result<Option<Vec<u8>>> {
        let Some(sm) = &rec.streams[StreamKind::Content as usize] else { return Ok(None) };
        let Some(first) = sm.frags.first().filter(|f| !is_hole(f.loc)) else { return Ok(None) };
        let suite = self.cipher_for_frag(rec, 0)?;
        self.read_fragment(suite.as_ref(), &rec.uuid, 0, first.version, first.loc, &first.tag).map(Some)
    }

    /// HEAD, then the other heads.
    pub fn commit_heads(&self) -> Result<Vec<Uuid>> {
        let Some(head) = self.commit_head()? else { return Ok(Vec::new()) };
        let mut out = vec![head];
        if self.cat_get_path(OTHER_HEADS_KEY.as_bytes())?.is_some() {
            out.extend(self.read(OTHER_HEADS_KEY)?.chunks_exact(16).map(|id| <Uuid>::try_from(id).expect("16 bytes")));
        }
        Ok(out)
    }

    /// Notes the heads beside HEAD.  A replica that cannot sign a record
    /// cannot make a commit either and notes none.
    pub(super) fn set_other_heads(&mut self, heads: &[Uuid]) -> Result<()> {
        let known = self.cat_get_path(OTHER_HEADS_KEY.as_bytes())?.is_some();
        if !self.can_sign_fresh() || (!known && heads.is_empty()) {
            return Ok(());
        }
        if !known {
            self.create_unit_inner(OTHER_HEADS_KEY, true, None, None)?;
        }
        self.replace_content(OTHER_HEADS_KEY, &heads.concat())
    }

    /// Takes the commits that came from other replicas into the history of this
    /// one: moves HEAD, notes other heads, and pins the states of the new
    /// commits that are here.  Call it after a round, when the blocks have
    /// arrived; a commit without its blocks waits for the next call.  Returns
    /// whether HEAD moved.
    pub fn settle_commits(&mut self) -> Result<bool> {
        if !self.batch_active() && self.commits_settled == Some(self.header.commit_seq) {
            return Ok(false);
        }
        let graph = self.commit_graph()?;
        let moved = !graph.parents.is_empty() && self.guarded(|e| e.settle_commits_unguarded(&graph))?;
        if !self.batch_active() {
            self.commits_settled = Some(self.header.commit_seq);
        }
        Ok(moved)
    }

    fn commit_graph(&self) -> Result<Graph> {
        let mut named: HashSet<Uuid> = HashSet::new();
        let mut ids: Vec<Uuid> = Vec::new();
        for (key, uuid) in self.cat_scan_paths(&[])? {
            named.insert(uuid);
            // A commit before rc.3; the uuid in the key names it.
            ids.extend(commit_of_key(&key));
        }
        ids.extend(self.commits_without_path(&named)?);
        let mut graph = Graph { parents: HashMap::new(), waiting: HashSet::new() };
        let mut relative: Vec<(Uuid, Uuid)> = Vec::new();
        for id in ids {
            match self.links_of(id) {
                Ok(links) => {
                    if links.relative {
                        relative.extend(links.parents.first().map(|base| (id, *base)));
                    }
                    graph.parents.insert(id, links.parents);
                }
                // The listing of the commits and the check of the container
                // report a damaged one; it does not end the round.
                Err(Error::NotFound(_) | Error::Integrity(_)) => {
                    graph.waiting.insert(id);
                }
                Err(e) => return Err(e),
            }
        }
        for (id, base) in relative {
            // One that waits itself holds this one back already.
            if !graph.parents.contains_key(&base) && !graph.waiting.contains(&base) {
                graph.parents.remove(&id);
                graph.waiting.insert(id);
            }
        }
        Ok(graph)
    }

    /// The links of the commit `id`, from the start of its content.
    fn links_of(&self, id: Uuid) -> Result<Links> {
        if let Some(Some(links)) = self.commit_links.lock().unwrap().get(&id) {
            return Ok(links.clone());
        }
        let start = match self.cat_get_uuid(&id)? {
            Some(head) => self
                .first_fragment(&self.read_head_record(head)?)?
                .ok_or_else(|| Error::NotFound("the block of the commit has not arrived".into()))?,
            None => Vec::new(),
        };
        let links = match Commit::links(&start) {
            Some((commitish, links)) if commitish == id => links,
            // Under a path, or with a message longer than a fragment.
            _ => {
                let record = self.commit_record(id)?;
                Links { relative: record.depth > 0, parents: record.commit.parents }
            }
        };
        self.commit_links.lock().unwrap().insert(id, Some(links.clone()));
        Ok(links)
    }

    fn settle_commits_unguarded(&mut self, graph: &Graph) -> Result<bool> {
        let before = self.commit_heads()?;
        let old = before.first().copied();
        let (head, others) = graph.heads(old);
        let Some(head) = head else { return Ok(false) };
        let known = graph.history(&before).unwrap_or_default();
        let now: Vec<Uuid> = std::iter::once(head).chain(others.iter().copied()).collect();
        let mut pins: Vec<(Uuid, Uuid)> = Vec::new();
        for id in graph.history(&now).unwrap_or_default().difference(&known) {
            if graph.parents.contains_key(id) {
                self.states_here(&self.commit_record(*id)?, &mut pins)?;
            }
        }
        let same_others = !self.can_sign_fresh() || others.iter().eq(before.iter().skip(1));
        if pins.is_empty() && Some(head) == old && same_others {
            return Ok(false);
        }
        pins.sort_unstable();
        self.transaction(|e| {
            for (unit, commit) in &pins {
                if let Some(addr) = e.cat_get_uuid(unit)? {
                    e.stage_pin(unit, addr, *commit)?;
                }
            }
            e.set_other_heads(&others)?;
            if Some(head) != old {
                // What changed since the new HEAD is not known: the next
                // commit looks at every unit once.
                e.header.commit_head = head;
                e.changes.reset(&e.backend, &mut e.alloc);
                e.changes.mark_unknown();
            }
            Ok(())
        })?;
        Ok(Some(head) != old)
    }

    /// Adds to `pins` what the commit of `record` pinned where it was made, as
    /// far as the unit is in that state here: `(unit, commit)`.  Those entries
    /// are in the record itself, also when its list is relative.
    fn states_here(&self, record: &CommitRecord, pins: &mut Vec<(Uuid, Uuid)>) -> Result<()> {
        let commit = &record.commit;
        for e in commit.entries_with_paths() {
            let (Some(state), Some(holder)) = (e.state, e.pinned_by) else { continue };
            if holder != commit.commitish {
                continue;
            }
            let Some(now) = self.unit_now(&e.uuid)? else { continue };
            if now.pinnable && now.state == state && !now.pins.contains(&holder) {
                pins.push((e.uuid, holder));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph(commits: &[(u8, &[u8])], waiting: &[u8]) -> Graph {
        let id = |n: &u8| [*n; 16];
        Graph {
            parents: commits.iter().map(|(c, p)| (id(c), p.iter().map(id).collect())).collect(),
            waiting: waiting.iter().map(id).collect(),
        }
    }

    fn heads(g: &Graph, head: Option<u8>) -> (Option<u8>, Vec<u8>) {
        let (h, others) = g.heads(head.map(|n| [n; 16]));
        (h.map(|h| h[0]), others.iter().map(|o| o[0]).collect())
    }

    #[test]
    fn head_follows_its_descendants_only() {
        // 1 ─ 2 ─ 3
        //      └─ 4 ─ 5
        let g = graph(&[(1, &[]), (2, &[1]), (3, &[2]), (4, &[2]), (5, &[4])], &[]);
        assert_eq!(heads(&g, None), (Some(5), vec![3]), "the greatest uuid, the other beside it");
        assert_eq!(heads(&g, Some(1)), (Some(5), vec![3]));
        assert_eq!(heads(&g, Some(3)), (Some(3), vec![5]), "no descendant");
        assert_eq!(heads(&g, Some(4)), (Some(5), vec![3]));
        assert_eq!(heads(&g, Some(5)), (Some(5), vec![3]));
        // A commit with both as parents ends it.
        let g = graph(&[(1, &[]), (3, &[1]), (5, &[1]), (2, &[3, 5])], &[]);
        assert_eq!(heads(&g, Some(3)), (Some(2), vec![]));
        assert_eq!(heads(&g, Some(5)), (Some(2), vec![]));
        assert_eq!(heads(&g, Some(2)), (Some(2), vec![]));
    }

    #[test]
    fn a_commit_that_waits_holds_its_descendants_back() {
        // 2 has not arrived: 3 is not taken, 1 is.
        let g = graph(&[(1, &[]), (3, &[2])], &[2]);
        assert_eq!(heads(&g, None), (Some(1), vec![]));
        assert_eq!(heads(&g, Some(1)), (Some(1), vec![]));
        // A parent no replica has any more is the start of the line.
        let g = graph(&[(3, &[2])], &[]);
        assert_eq!(heads(&g, None), (Some(3), vec![]));
        assert_eq!(heads(&graph(&[], &[]), None), (None, vec![]));
    }
}
