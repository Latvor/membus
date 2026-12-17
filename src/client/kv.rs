use crate::protocol::{Request, Response, WriteOptions};
use crate::types::{
    Ack, CommitResult, ExpectedVersion, IndexMutations, IndexedMutation, LeaseGuard, MembusError,
    OrderedIndexVersionGuard,
    ScanOptions, ScanPage, SearchLogOp, StoredRecord, VersionGuard, WriteMutation,
};

use super::core::Client;

impl Client {
    /// Execute a server-side read/modify/write in one request, including the observed bytes.
    pub async fn atomic_kv(
        &self,
        namespace: &str,
        key: &[u8],
        op: crate::types::AtomicKvOp,
        ack: Ack,
    ) -> Result<crate::types::AtomicKvResult, MembusError> {
        match self
            .call(Request::AtomicKv {
                namespace: namespace.to_owned(),
                key: key.to_vec(),
                op,
                ack,
            })
            .await?
        {
            Response::AtomicKv(result) => Ok(result),
            Response::Error(error) => Err(error),
            other => Err(MembusError::Protocol(format!(
                "unexpected atomic KV response: {other:?}"
            ))),
        }
    }

    pub async fn get(
        &self,
        namespace: &str,
        key: &[u8],
    ) -> Result<Option<StoredRecord>, MembusError> {
        self.get_with_snapshot(namespace, key, None).await
    }

    pub async fn get_many(
        &self,
        namespace: &str,
        keys: Vec<Vec<u8>>,
    ) -> Result<Vec<Option<StoredRecord>>, MembusError> {
        self.get_many_with_snapshot(namespace, keys, None).await
    }

    pub async fn put(
        &self,
        namespace: &str,
        key: &[u8],
        value: &[u8],
        ack: Ack,
    ) -> Result<CommitResult, MembusError> {
        self.cas(namespace, key, value, ack, ExpectedVersion::Any)
            .await
    }

    pub async fn cas(
        &self,
        namespace: &str,
        key: &[u8],
        value: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
    ) -> Result<CommitResult, MembusError> {
        let resp = self
            .call(Request::Put {
                namespace: namespace.to_owned(),
                key: key.to_vec(),
                value: value.to_vec(),
                ack,
                expected,
            })
            .await?;
        match resp {
            Response::Commit(c) => Ok(c),
            Response::Error(e) => Err(e),
            other => Err(MembusError::Protocol(format!(
                "unexpected response for put/cas: {other:?}"
            ))),
        }
    }

    /// Execute `put`/`cas` with optional `idempotency_key` and/or `role_epoch`.
    pub async fn put_with_options(
        &self,
        namespace: &str,
        key: &[u8],
        value: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
        options: WriteOptions,
    ) -> Result<CommitResult, MembusError> {
        let resp = self
            .call(Request::WithWriteOptions {
                options,
                inner: Box::new(Request::Put {
                    namespace: namespace.to_owned(),
                    key: key.to_vec(),
                    value: value.to_vec(),
                    ack,
                    expected,
                }),
            })
            .await?;
        match resp {
            Response::Commit(c) => Ok(c),
            Response::Error(e) => Err(e),
            other => Err(MembusError::Protocol(format!(
                "unexpected response for put_with_options: {other:?}"
            ))),
        }
    }

    /// Execute `atomic_kv` with optional `idempotency_key` and/or `role_epoch`.
    pub async fn atomic_kv_with_options(
        &self,
        namespace: &str,
        key: &[u8],
        op: crate::types::AtomicKvOp,
        ack: Ack,
        options: WriteOptions,
    ) -> Result<crate::types::AtomicKvResult, MembusError> {
        let resp = self
            .call(Request::WithWriteOptions {
                options,
                inner: Box::new(Request::AtomicKv {
                    namespace: namespace.to_owned(),
                    key: key.to_vec(),
                    op,
                    ack,
                }),
            })
            .await?;
        match resp {
            Response::AtomicKv(result) => Ok(result),
            Response::Error(e) => Err(e),
            other => Err(MembusError::Protocol(format!(
                "unexpected response for atomic_kv_with_options: {other:?}"
            ))),
        }
    }

    /// Execute `commit_tx` with optional `idempotency_key` and/or `role_epoch`.
    pub async fn commit_tx_with_options(
        &self,
        ack: Ack,
        guards: Vec<VersionGuard>,
        mutations: Vec<WriteMutation>,
        options: WriteOptions,
    ) -> Result<CommitResult, MembusError> {
        let resp = self
            .call(Request::WithWriteOptions {
                options,
                inner: Box::new(Request::CommitTx {
                    ack,
                    guards,
                    mutations,
                }),
            })
            .await?;
        match resp {
            Response::Commit(c) => Ok(c),
            Response::Error(e) => Err(e),
            other => Err(MembusError::Protocol(format!(
                "unexpected response for commit_tx_with_options: {other:?}"
            ))),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn put_indexed(
        &self,
        namespace: &str,
        key: &[u8],
        value: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
        indexes: Option<IndexMutations>,
        search_op: Option<SearchLogOp>,
    ) -> Result<CommitResult, MembusError> {
        let resp = self
            .call(Request::PutIndexed {
                namespace: namespace.to_owned(),
                key: key.to_vec(),
                value: value.to_vec(),
                ack,
                expected,
                indexes,
                search_op,
            })
            .await?;
        match resp {
            Response::Commit(c) => Ok(c),
            Response::Error(e) => Err(e),
            other => Err(MembusError::Protocol(format!(
                "unexpected response for put_indexed: {other:?}"
            ))),
        }
    }

    pub async fn remove(
        &self,
        namespace: &str,
        key: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
    ) -> Result<CommitResult, MembusError> {
        let resp = self
            .call(Request::Remove {
                namespace: namespace.to_owned(),
                key: key.to_vec(),
                ack,
                expected,
            })
            .await?;
        match resp {
            Response::Commit(c) => Ok(c),
            Response::Error(e) => Err(e),
            other => Err(MembusError::Protocol(format!(
                "unexpected response for remove: {other:?}"
            ))),
        }
    }

    pub async fn remove_indexed(
        &self,
        namespace: &str,
        key: &[u8],
        ack: Ack,
        expected: ExpectedVersion,
        search_op: Option<SearchLogOp>,
    ) -> Result<CommitResult, MembusError> {
        let resp = self
            .call(Request::RemoveIndexed {
                namespace: namespace.to_owned(),
                key: key.to_vec(),
                ack,
                expected,
                search_op,
            })
            .await?;
        match resp {
            Response::Commit(c) => Ok(c),
            Response::Error(e) => Err(e),
            other => Err(MembusError::Protocol(format!(
                "unexpected response for remove_indexed: {other:?}"
            ))),
        }
    }

    pub async fn commit_tx(
        &self,
        guards: Vec<VersionGuard>,
        mutations: Vec<WriteMutation>,
        ack: Ack,
    ) -> Result<CommitResult, MembusError> {
        let resp = self
            .call(Request::CommitTx {
                ack,
                guards,
                mutations,
            })
            .await?;
        match resp {
            Response::Commit(c) => Ok(c),
            Response::Error(e) => Err(e),
            other => Err(MembusError::Protocol(format!(
                "unexpected response for commit_tx: {other:?}"
            ))),
        }
    }

    pub async fn commit_indexed_tx(
        &self,
        guards: Vec<VersionGuard>,
        mutations: Vec<IndexedMutation>,
        ack: Ack,
    ) -> Result<CommitResult, MembusError> {
        let resp = self
            .call(Request::CommitIndexedTx {
                ack,
                guards,
                mutations,
            })
            .await?;
        match resp {
            Response::Commit(c) => Ok(c),
            Response::Error(e) => Err(e),
            other => Err(MembusError::Protocol(format!(
                "unexpected response for commit_indexed_tx: {other:?}"
            ))),
        }
    }

    pub async fn commit_indexed_tx_with_leases(
        &self,
        guards: Vec<VersionGuard>,
        lease_guards: Vec<LeaseGuard>,
        mutations: Vec<IndexedMutation>,
        ack: Ack,
    ) -> Result<CommitResult, MembusError> {
        let resp = self
            .call(Request::CommitIndexedTxWithLeases {
                ack,
                guards,
                lease_guards,
                mutations,
            })
            .await?;
        match resp {
            Response::Commit(c) => Ok(c),
            Response::Error(e) => Err(e),
            other => Err(MembusError::Protocol(format!(
                "unexpected response for commit_indexed_tx_with_leases: {other:?}"
            ))),
        }
    }

    pub async fn commit_indexed_tx_with_guards(
        &self,
        guards: Vec<VersionGuard>,
        lease_guards: Vec<LeaseGuard>,
        ordered_index_guards: Vec<OrderedIndexVersionGuard>,
        mutations: Vec<IndexedMutation>,
        ack: Ack,
    ) -> Result<CommitResult, MembusError> {
        let resp = self
            .call(Request::CommitIndexedTxWithGuards {
                ack,
                guards,
                lease_guards,
                ordered_index_guards,
                mutations,
            })
            .await?;
        match resp {
            Response::Commit(c) => Ok(c),
            Response::Error(e) => Err(e),
            other => Err(MembusError::Protocol(format!(
                "unexpected response for commit_indexed_tx_with_guards: {other:?}"
            ))),
        }
    }

    pub async fn commit_indexed_tx_with_guards_options(
        &self,
        guards: Vec<VersionGuard>,
        lease_guards: Vec<LeaseGuard>,
        ordered_index_guards: Vec<OrderedIndexVersionGuard>,
        mutations: Vec<IndexedMutation>,
        ack: Ack,
        options: crate::protocol::WriteOptions,
    ) -> Result<CommitResult, MembusError> {
        let resp = self
            .call(Request::WithWriteOptions {
                options,
                inner: Box::new(Request::CommitIndexedTxWithGuards {
                    ack,
                    guards,
                    lease_guards,
                    ordered_index_guards,
                    mutations,
                }),
            })
            .await?;
        match resp {
            Response::Commit(c) => Ok(c),
            Response::Error(e) => Err(e),
            other => Err(MembusError::Protocol(format!(
                "unexpected response for commit_indexed_tx_with_guards_options: {other:?}"
            ))),
        }
    }

    pub async fn scan_prefix(
        &self,
        namespace: &str,
        prefix: &[u8],
        options: ScanOptions,
        snapshot_id: Option<u64>,
    ) -> Result<ScanPage, MembusError> {
        let resp = self
            .call(Request::ScanPrefix {
                namespace: namespace.to_owned(),
                prefix: prefix.to_vec(),
                options,
                snapshot_id,
            })
            .await?;
        match resp {
            Response::Scan(page) => Ok(page),
            Response::Error(e) => Err(e),
            other => Err(MembusError::Protocol(format!(
                "unexpected response for scan_prefix: {other:?}"
            ))),
        }
    }

    pub async fn scan_range(
        &self,
        namespace: &str,
        start_key: &[u8],
        end_key: &[u8],
        options: ScanOptions,
        snapshot_id: Option<u64>,
    ) -> Result<ScanPage, MembusError> {
        let resp = self
            .call(Request::ScanRange {
                namespace: namespace.to_owned(),
                start_key: start_key.to_vec(),
                end_key: end_key.to_vec(),
                options,
                snapshot_id,
            })
            .await?;
        match resp {
            Response::Scan(page) => Ok(page),
            Response::Error(e) => Err(e),
            other => Err(MembusError::Protocol(format!(
                "unexpected response for scan_range: {other:?}"
            ))),
        }
    }

    pub(super) async fn get_with_snapshot(
        &self,
        namespace: &str,
        key: &[u8],
        snapshot_id: Option<u64>,
    ) -> Result<Option<StoredRecord>, MembusError> {
        let resp = self
            .call(Request::Get {
                namespace: namespace.to_owned(),
                key: key.to_vec(),
                snapshot_id,
            })
            .await?;
        match resp {
            Response::Get(rec) => Ok(rec),
            Response::Error(e) => Err(e),
            other => Err(MembusError::Protocol(format!(
                "unexpected response for get: {other:?}"
            ))),
        }
    }

    pub(super) async fn get_many_with_snapshot(
        &self,
        namespace: &str,
        keys: Vec<Vec<u8>>,
        snapshot_id: Option<u64>,
    ) -> Result<Vec<Option<StoredRecord>>, MembusError> {
        let resp = self
            .call(Request::GetMany {
                namespace: namespace.to_owned(),
                keys,
                snapshot_id,
            })
            .await?;
        match resp {
            Response::GetMany(recs) => Ok(recs),
            Response::Error(e) => Err(e),
            other => Err(MembusError::Protocol(format!(
                "unexpected response for get_many: {other:?}"
            ))),
        }
    }

    pub(super) async fn close_snapshot_id(&self, snapshot_id: u64) -> Result<(), MembusError> {
        let resp = self.call(Request::CloseSnapshot { snapshot_id }).await?;
        match resp {
            Response::Unit => Ok(()),
            Response::Error(e) => Err(e),
            other => Err(MembusError::Protocol(format!(
                "unexpected response for close_snapshot: {other:?}"
            ))),
        }
    }
}
