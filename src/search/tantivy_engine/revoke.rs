use tantivy::collector::{Collector, SegmentCollector};
use tantivy::schema::TantivyDocument;
use tantivy::store::StoreReader;
use tantivy::{DocId, Score, SegmentOrdinal, SegmentReader};

use super::schema::{extract_stored_doc, SearchSchemaFields};

pub(super) struct RevokePrefixCollector {
    pub(super) fields: SearchSchemaFields,
    pub(super) prefix: String,
    pub(super) revoke_seq: u64,
    pub(super) revoke_op_idx: u32,
}

pub(super) struct RevokePrefixSegmentCollector {
    fields: SearchSchemaFields,
    prefix: String,
    revoke_seq: u64,
    revoke_op_idx: u32,
    store_reader: StoreReader,
    matched_keys: Vec<String>,
    error: Option<String>,
}

impl Collector for RevokePrefixCollector {
    type Fruit = Vec<String>;
    type Child = RevokePrefixSegmentCollector;

    fn for_segment(
        &self,
        _segment_local_id: SegmentOrdinal,
        segment: &SegmentReader,
    ) -> tantivy::Result<Self::Child> {
        let store_reader = segment.get_store_reader(8)?;
        Ok(RevokePrefixSegmentCollector {
            fields: self.fields,
            prefix: self.prefix.clone(),
            revoke_seq: self.revoke_seq,
            revoke_op_idx: self.revoke_op_idx,
            store_reader,
            matched_keys: Vec::new(),
            error: None,
        })
    }

    fn requires_scoring(&self) -> bool {
        false
    }

    fn merge_fruits(
        &self,
        segment_fruits: Vec<Result<Vec<String>, String>>,
    ) -> tantivy::Result<Self::Fruit> {
        let mut out = Vec::new();
        for res in segment_fruits {
            match res {
                Ok(mut keys) => out.append(&mut keys),
                Err(msg) => return Err(tantivy::TantivyError::SystemError(msg)),
            }
        }
        Ok(out)
    }
}

impl SegmentCollector for RevokePrefixSegmentCollector {
    type Fruit = Result<Vec<String>, String>;

    fn collect(&mut self, doc: DocId, _score: Score) {
        if self.error.is_some() {
            return;
        }
        match self.store_reader.get::<TantivyDocument>(doc) {
            Ok(tdoc) => {
                if let Some(extracted) = extract_stored_doc(&tdoc, self.fields) {
                    if extracted.doc_id.starts_with(self.prefix.as_str())
                        && (extracted.doc_seq, extracted.doc_op_idx)
                            < (self.revoke_seq, self.revoke_op_idx)
                    {
                        self.matched_keys.push(extracted.doc_key);
                    }
                }
            }
            Err(err) => {
                self.error = Some(err.to_string());
            }
        }
    }

    fn harvest(self) -> Self::Fruit {
        if let Some(err) = self.error {
            Err(err)
        } else {
            Ok(self.matched_keys)
        }
    }
}
