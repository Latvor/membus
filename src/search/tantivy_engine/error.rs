use crate::types::MembusError;

pub(super) fn map_tantivy_err(err: tantivy::TantivyError) -> MembusError {
    MembusError::Storage(format!("tantivy error: {err}"))
}
