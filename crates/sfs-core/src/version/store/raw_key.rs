//! Units under a key that is not a path, as the database layer has them.

use super::*;

impl Engine {
    /// Create a unit at an arbitrary byte `key` (not necessarily a UTF-8 path).
    ///
    /// Equivalent to [`Self::create_unit`] but accepts raw bytes as the key.
    /// This is necessary for abstract application keys (e.g. `b"\x00\x01app-key\xff"`)
    /// that are not valid UTF-8 strings.
    pub fn create_unit_raw_key(&mut self, key: &[u8]) -> Result<Uuid> {
        self.guarded(|e| e.create_unit_raw_key_unguarded(key))
    }

    fn create_unit_raw_key_unguarded(&mut self, key: &[u8]) -> Result<Uuid> {
        if self.cat_get_path(key)?
            .is_some()
        {
            return Err(Error::Integrity(
                format!("create_unit_raw_key: unit already exists at key {:?}", key)
            ));
        }
        let uuid = self.fresh_uuid();
        let rec = UnitRecord {
            uuid,
            streams: [Some(empty_content_stream()), None],
            parent: None,
            concurrent_strains: Vec::new(),
            signed: Signed::V14 { write_epoch: self.header.key_epoch, signature: None },
            db: None,
            superseded: Vec::new(),
            written: Written::default(),
            entries_changed: None,
            binding: Some(crate::unit::Binding::new_single(crate::unit::NameEntry { parent: crate::unit::FLAT_PARENT, name: key.to_vec() }, self.local_alias)),
        };
        let rec_addr = write_unit_record(
            &mut self.backend,
            &mut self.alloc,
            &rec,
            self.header.cipher,
            &self.root_key,
            self.header.sign_mode,
            self.header.key_epoch,
            self.signing_key.as_ref(),
            self.writer_set.as_ref(),
            &self.header.writer_pubkey,
            self.key_ring.container_id(),
            RecordSignIntent::Fresh,
        )?;
        self.id_catalog
            .put_uuid(&mut self.backend, &mut self.alloc, &uuid, rec_addr)?;
        self.key_catalog
            .put_path(&mut self.backend, &mut self.alloc, key, &uuid)?;
        self.publish()?;
        Ok(uuid)
    }

    /// Return the UUID for the unit at raw byte `key`.
    pub fn uuid_for_raw_key(&self, key: &[u8]) -> Result<Uuid> {
        self.cat_get_path(key)?
            .ok_or_else(|| Error::NotFound("uuid_for_raw_key: key not found".into()))
    }

    /// Return a [`UnitSummary`] for the unit at raw byte `key`.
    pub fn unit_summary_raw_key(&self, key: &[u8]) -> Result<UnitSummary> {
        let uuid = self.uuid_for_raw_key(key)?;
        let head_addr = self.cat_get_uuid(&uuid)?
            .ok_or_else(|| Error::NotFound("unit_summary_raw_key: no record".to_string()))?;
        Ok(self.summary_of(&self.read_head_record(head_addr)?))
    }

    /// Write `data` at `offset` for the unit at raw byte `key`, as
    /// [`Self::write`] does.  Before, a unit written this way kept the fragments
    /// of its first size however long it grew.
    pub fn write_raw_key(&mut self, key: &[u8], offset: u64, data: &[u8]) -> Result<()> {
        self.settle_wal_all()?;
        self.guarded(|e| {
            let uuid = e.uuid_for_raw_key(key)?;
            e.write_unit(uuid, offset, data)
        })
    }

    /// Read the full content of the unit at raw byte `key`.
    pub fn read_raw_key(&self, key: &[u8]) -> Result<Vec<u8>> {
        let uuid = self.uuid_for_raw_key(key)?;
        let head_addr = self.cat_get_uuid(&uuid)?
            .ok_or_else(|| Error::NotFound("read_raw_key: no record".to_string()))?;
        let rec = self.read_head_record(head_addr)?;
        match &rec.streams[StreamKind::Content as usize] {
            Some(sm) => self.assemble_head_stream(&rec, sm),
            None => Ok(Vec::new()),
        }
    }
}
