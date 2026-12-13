use std::sync::atomic::Ordering;
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::protocol::{Request, Response, WriteOptions};
use crate::transport::connection::state::{ConnectionState, SnapshotReservationGuard};
use crate::transport::helpers::run_blocking_query;
use crate::transport::write_coord::{
    coordinated_commit_indexed_tx, coordinated_commit_indexed_tx_idempotent_with_guards,
    coordinated_commit_indexed_tx_idempotent_with_leases, coordinated_put_indexed,
    coordinated_remove_indexed, CoordinatedPutArgs, CoordinatedRemoveArgs,
};
use crate::types::{
    encode_sha256_hex, AuthMode, ExpectedVersion, IdempotencyContext, IndexMutations,
    IndexedMutation, LeaseGuard, MembusError, OrderedIndexVersionGuard, Principal, SearchLogOp,
    VersionGuard,
};

fn idem_principal_id(conn: &ConnectionState, principal: Option<&Principal>) -> Option<String> {
    if conn.ctx.auth.mode() == AuthMode::Enforced {
        principal.map(|p| p.id.clone())
    } else {
        None
    }
}

fn fp_kv_put(
    ns: &str,
    key: &[u8],
    value: &[u8],
    expected: ExpectedVersion,
    indexes: Option<&IndexMutations>,
    search_op: Option<&SearchLogOp>,
) -> Result<[u8; 32], MembusError> {
    let mut h = Sha256::new();
    h.update(b"membus:idem:kv_put:v1\0");
    h.update((ns.len() as u32).to_be_bytes());
    h.update(ns.as_bytes());
    h.update((key.len() as u32).to_be_bytes());
    h.update(key);
    h.update((value.len() as u32).to_be_bytes());
    h.update(value);
    let aux = serde_json::to_vec(&(expected, indexes, search_op))
        .map_err(|err| MembusError::Storage(format!("fingerprint encode failed: {err}")))?;
    h.update((aux.len() as u32).to_be_bytes());
    h.update(&aux);
    Ok(h.finalize().into())
}

fn fp_kv_delete(
    ns: &str,
    key: &[u8],
    expected: ExpectedVersion,
    search_op: Option<&SearchLogOp>,
) -> Result<[u8; 32], MembusError> {
    let mut h = Sha256::new();
    h.update(b"membus:idem:kv_delete:v1\0");
    h.update((ns.len() as u32).to_be_bytes());
    h.update(ns.as_bytes());
    h.update((key.len() as u32).to_be_bytes());
    h.update(key);
    let aux = serde_json::to_vec(&(expected, search_op))
        .map_err(|err| MembusError::Storage(format!("fingerprint encode failed: {err}")))?;
    h.update((aux.len() as u32).to_be_bytes());
    h.update(&aux);
    Ok(h.finalize().into())
}

fn fp_tx(
    guards: &[VersionGuard],
    lease_guards: &[LeaseGuard],
    ordered_index_guards: &[OrderedIndexVersionGuard],
    mutations: &[IndexedMutation],
) -> Result<(String, [u8; 32]), MembusError> {
    let mut namespaces: Vec<&str> = Vec::with_capacity(
        guards.len() + lease_guards.len() + ordered_index_guards.len() + mutations.len(),
    );
    for g in guards {
        namespaces.push(g.namespace.as_str());
    }
    for lg in lease_guards {
        namespaces.push(lg.namespace.as_str());
    }
    for og in ordered_index_guards {
        namespaces.push(og.namespace.as_str());
    }
    for m in mutations {
        namespaces.push(m.mutation.namespace.as_str());
    }
    namespaces.sort_unstable();
    namespaces.dedup();
    let mut sh = Sha256::new();
    sh.update(b"membus:idem:tx_scope:v1\0");
    sh.update((namespaces.len() as u32).to_be_bytes());
    for ns in namespaces {
        sh.update((ns.len() as u32).to_be_bytes());
        sh.update(ns.as_bytes());
    }
    let scope_dig: [u8; 32] = sh.finalize().into();

    let mut h = Sha256::new();
    h.update(b"membus:idem:tx:v1\0");
    let body = serde_json::to_vec(&(guards, mutations))
        .map_err(|err| MembusError::Storage(format!("fingerprint encode failed: {err}")))?;
    h.update((body.len() as u32).to_be_bytes());
    h.update(&body);
    if !lease_guards.is_empty() {
        h.update(b"membus:idem:tx_lease_guards:v1\0");
        let lease_ids: Vec<(&str, &str, &str, u64)> = lease_guards
            .iter()
            .map(|lg| {
                (
                    lg.namespace.as_str(),
                    lg.resource.as_str(),
                    lg.holder.as_str(),
                    lg.generation,
                )
            })
            .collect();
        let lease_bytes = serde_json::to_vec(&lease_ids).map_err(|err| {
            MembusError::Storage(format!("lease fingerprint encode failed: {err}"))
        })?;
        h.update((lease_bytes.len() as u32).to_be_bytes());
        h.update(&lease_bytes);
    }
    if !ordered_index_guards.is_empty() {
        h.update(b"membus:idem:tx_ordered_index_guards:v1\0");
        let ord_bytes = serde_json::to_vec(ordered_index_guards).map_err(|err| {
            MembusError::Storage(format!("ordered_index_guards fingerprint encode failed: {err}"))
        })?;
        h.update((ord_bytes.len() as u32).to_be_bytes());
        h.update(&ord_bytes);
    }
    Ok((encode_sha256_hex(&scope_dig), h.finalize().into()))
}

pub(super) async fn dispatch_kv_rw(
    conn: &Arc<ConnectionState>,
    principal: Option<&Principal>,
    req: Request,
    opts: WriteOptions,
) -> Response {
    match req {
        Request::Get { .. } | Request::GetMany { .. } => dispatch_kv_read(conn, req).await,
        Request::AtomicKv { .. }
        | Request::Put { .. }
        | Request::PutIndexed { .. }
        | Request::Remove { .. }
        | Request::RemoveIndexed { .. } => dispatch_kv_write(conn, principal, req, opts).await,
        _ => Response::Error(MembusError::Protocol(
            "unexpected request in kv_rw dispatch".to_owned(),
        )),
    }
}

async fn dispatch_kv_read(conn: &Arc<ConnectionState>, req: Request) -> Response {
    let storage = Arc::clone(&conn.ctx.storage);
    match req {
        Request::Get {
            namespace,
            key,
            snapshot_id,
        } => {
            let snap = match conn.resolve_snapshot(snapshot_id) {
                Ok(s) => s,
                Err(e) => return Response::Error(e),
            };
            let result = tokio::task::spawn_blocking(move || match snap {
                Some(s) => storage.get_in_snapshot(&s, &namespace, &key),
                None => storage.get(&namespace, &key),
            })
            .await
            .unwrap_or_else(|e| Err(MembusError::Storage(format!("get task failed: {e}"))));
            match result {
                Ok(rec) => Response::Get(rec),
                Err(e) => Response::Error(e),
            }
        }
        Request::GetMany {
            namespace,
            keys,
            snapshot_id,
        } => {
            let snap = match conn.resolve_snapshot(snapshot_id) {
                Ok(s) => s,
                Err(e) => return Response::Error(e),
            };
            let result = tokio::task::spawn_blocking(move || match snap {
                Some(s) => storage.get_many_in_snapshot(&s, &namespace, &keys),
                None => storage.get_many(&namespace, &keys),
            })
            .await
            .unwrap_or_else(|e| Err(MembusError::Storage(format!("get_many task failed: {e}"))));
            match result {
                Ok(recs) => Response::GetMany(recs),
                Err(e) => Response::Error(e),
            }
        }
        _ => Response::Error(MembusError::Protocol(
            "unexpected request in kv_read dispatch".to_owned(),
        )),
    }
}

async fn dispatch_kv_write(
    conn: &Arc<ConnectionState>,
    principal: Option<&Principal>,
    req: Request,
    opts: WriteOptions,
) -> Response {
    let storage = Arc::clone(&conn.ctx.storage);
    let role_epoch = opts.role_epoch;
    let principal_id = idem_principal_id(conn, principal);
    match req {
        Request::AtomicKv {
            namespace,
            key,
            op,
            ack,
        } => {
            let idem = match opts.idempotency_key {
                None => None,
                Some(idem_key) => {
                    let mut digest = Sha256::new();
                    digest.update(b"membus:idem:atomic:v1\0");
                    let key_str = String::from_utf8_lossy(&key);
                    let fp_res = serde_json::to_writer(&mut digest, &(&namespace, &key_str, &op))
                        .map_err(|e| MembusError::Storage(e.to_string()));
                    if let Err(err) = fp_res {
                        return Response::Error(err);
                    }
                    Some(IdempotencyContext {
                        scope_namespace: namespace.clone(),
                        principal_id,
                        is_tx: false,
                        key: idem_key,
                        request_fingerprint_sha256: digest.finalize().into(),
                    })
                }
            };
            let ctx = conn.ctx.clone();
            tokio::task::spawn_blocking(move || {
                let _permit = ctx.acquire_client_write_fence(role_epoch)?;
                storage
                    .atomic_kv(&namespace, &key, &op, ack, idem.as_ref())
                    .map(|(res, _)| Response::AtomicKv(res))
            })
            .await
            .unwrap_or_else(|e| Err(MembusError::Storage(format!("atomic KV task failed: {e}"))))
            .unwrap_or_else(Response::Error)
        }
        Request::Put {
            namespace,
            key,
            value,
            ack,
            expected,
        } => {
            let idem = match opts.idempotency_key {
                None => None,
                Some(idem_key) => match fp_kv_put(&namespace, &key, &value, expected, None, None) {
                    Ok(fp) => Some(IdempotencyContext {
                        scope_namespace: namespace.clone(),
                        principal_id,
                        is_tx: false,
                        key: idem_key,
                        request_fingerprint_sha256: fp,
                    }),
                    Err(err) => return Response::Error(err),
                },
            };
            let ctx = conn.ctx.clone();
            let search = conn.ctx.search.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _fence = ctx.acquire_client_write_fence(role_epoch)?;
                if idem.is_some() {
                    coordinated_put_indexed(
                        &storage,
                        search.as_ref(),
                        CoordinatedPutArgs {
                            namespace: &namespace,
                            key: &key,
                            value: &value,
                            ack,
                            expected,
                            indexes: None,
                            search_op: None,
                            idempotency: idem.as_ref(),
                            lease_guard: None,
                        },
                    )
                    .map(|coord| coord.commit)
                } else {
                    storage.put(&namespace, &key, &value, ack, expected)
                }
            })
            .await
            .unwrap_or_else(|e| Err(MembusError::Storage(format!("put task failed: {e}"))));
            match result {
                Ok(commit) => Response::Commit(commit),
                Err(e) => Response::Error(e),
            }
        }
        Request::PutIndexed {
            namespace,
            key,
            value,
            ack,
            expected,
            indexes,
            search_op,
        } => {
            let idem = match opts.idempotency_key {
                None => None,
                Some(idem_key) => match fp_kv_put(
                    &namespace,
                    &key,
                    &value,
                    expected,
                    indexes.as_ref(),
                    search_op.as_ref(),
                ) {
                    Ok(fp) => Some(IdempotencyContext {
                        scope_namespace: namespace.clone(),
                        principal_id,
                        is_tx: false,
                        key: idem_key,
                        request_fingerprint_sha256: fp,
                    }),
                    Err(err) => return Response::Error(err),
                },
            };
            let ctx = conn.ctx.clone();
            let search = conn.ctx.search.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _fence = ctx.acquire_client_write_fence(role_epoch)?;
                coordinated_put_indexed(
                    &storage,
                    search.as_ref(),
                    CoordinatedPutArgs {
                        namespace: &namespace,
                        key: &key,
                        value: &value,
                        ack,
                        expected,
                        indexes: indexes.as_ref(),
                        search_op,
                        idempotency: idem.as_ref(),
                        lease_guard: None,
                    },
                )
            })
            .await
            .unwrap_or_else(|e| Err(MembusError::Storage(format!("put_indexed failed: {e}"))));
            match result {
                Ok(coord) => Response::Commit(coord.commit),
                Err(e) => Response::Error(e),
            }
        }
        Request::Remove {
            namespace,
            key,
            ack,
            expected,
        } => {
            let idem = match opts.idempotency_key {
                None => None,
                Some(idem_key) => match fp_kv_delete(&namespace, &key, expected, None) {
                    Ok(fp) => Some(IdempotencyContext {
                        scope_namespace: namespace.clone(),
                        principal_id,
                        is_tx: false,
                        key: idem_key,
                        request_fingerprint_sha256: fp,
                    }),
                    Err(err) => return Response::Error(err),
                },
            };
            let ctx = conn.ctx.clone();
            let search = conn.ctx.search.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _fence = ctx.acquire_client_write_fence(role_epoch)?;
                if idem.is_some() {
                    coordinated_remove_indexed(
                        &storage,
                        search.as_ref(),
                        CoordinatedRemoveArgs {
                            namespace: &namespace,
                            key: &key,
                            ack,
                            expected,
                            search_op: None,
                            idempotency: idem.as_ref(),
                            lease_guard: None,
                        },
                    )
                    .map(|coord| coord.commit)
                } else {
                    storage.remove(&namespace, &key, ack, expected)
                }
            })
            .await
            .unwrap_or_else(|e| Err(MembusError::Storage(format!("remove task failed: {e}"))));
            match result {
                Ok(commit) => Response::Commit(commit),
                Err(e) => Response::Error(e),
            }
        }
        Request::RemoveIndexed {
            namespace,
            key,
            ack,
            expected,
            search_op,
        } => {
            let idem = match opts.idempotency_key {
                None => None,
                Some(idem_key) => {
                    match fp_kv_delete(&namespace, &key, expected, search_op.as_ref()) {
                        Ok(fp) => Some(IdempotencyContext {
                            scope_namespace: namespace.clone(),
                            principal_id,
                            is_tx: false,
                            key: idem_key,
                            request_fingerprint_sha256: fp,
                        }),
                        Err(err) => return Response::Error(err),
                    }
                }
            };
            let ctx = conn.ctx.clone();
            let search = conn.ctx.search.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _fence = ctx.acquire_client_write_fence(role_epoch)?;
                coordinated_remove_indexed(
                    &storage,
                    search.as_ref(),
                    CoordinatedRemoveArgs {
                        namespace: &namespace,
                        key: &key,
                        ack,
                        expected,
                        search_op,
                        idempotency: idem.as_ref(),
                        lease_guard: None,
                    },
                )
            })
            .await
            .unwrap_or_else(|e| Err(MembusError::Storage(format!("remove_indexed failed: {e}"))));
            match result {
                Ok(coord) => Response::Commit(coord.commit),
                Err(e) => Response::Error(e),
            }
        }
        _ => Response::Error(MembusError::Protocol(
            "unexpected request in kv_rw dispatch".to_owned(),
        )),
    }
}

pub(super) async fn dispatch_tx(
    conn: &Arc<ConnectionState>,
    principal: Option<&Principal>,
    req: Request,
    opts: WriteOptions,
) -> Response {
    let storage = Arc::clone(&conn.ctx.storage);
    let role_epoch = opts.role_epoch;
    let principal_id = idem_principal_id(conn, principal);
    match req {
        Request::CommitTx {
            ack,
            guards,
            mutations,
        } => {
            let ctx = conn.ctx.clone();
            let search = conn.ctx.search.clone();
            let indexed_if_idem = if let Some(idem_key) = opts.idempotency_key {
                let idx_muts: Vec<IndexedMutation> = mutations
                    .iter()
                    .cloned()
                    .map(|mutation| IndexedMutation {
                        mutation,
                        indexes: None,
                        search_op: None,
                    })
                    .collect();
                match fp_tx(&guards, &[], &[], &idx_muts) {
                    Ok((scope_namespace, fp)) => Some((
                        idx_muts,
                        IdempotencyContext {
                            scope_namespace,
                            principal_id,
                            is_tx: true,
                            key: idem_key,
                            request_fingerprint_sha256: fp,
                        },
                    )),
                    Err(err) => return Response::Error(err),
                }
            } else {
                None
            };
            let result = tokio::task::spawn_blocking(move || {
                let _fence = ctx.acquire_client_write_fence(role_epoch)?;
                if let Some((idx_muts, idem)) = indexed_if_idem {
                    coordinated_commit_indexed_tx_idempotent_with_leases(
                        &storage,
                        search.as_ref(),
                        &guards,
                        &[],
                        idx_muts,
                        ack,
                        Some(&idem),
                    )
                    .map(|coord| coord.commit)
                } else {
                    storage.commit_tx(&guards, &mutations, ack)
                }
            })
            .await
            .unwrap_or_else(|e| Err(MembusError::Storage(format!("commit_tx task failed: {e}"))));
            match result {
                Ok(commit) => Response::Commit(commit),
                Err(e) => Response::Error(e),
            }
        }
        Request::CommitIndexedTx {
            ack,
            guards,
            mutations,
        } => {
            let idem = match opts.idempotency_key {
                None => None,
                Some(idem_key) => match fp_tx(&guards, &[], &[], &mutations) {
                    Ok((scope_namespace, fp)) => Some(IdempotencyContext {
                        scope_namespace,
                        principal_id,
                        is_tx: true,
                        key: idem_key,
                        request_fingerprint_sha256: fp,
                    }),
                    Err(err) => return Response::Error(err),
                },
            };
            let ctx = conn.ctx.clone();
            let search = conn.ctx.search.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _fence = ctx.acquire_client_write_fence(role_epoch)?;
                if let Some(idem_ctx) = idem.as_ref() {
                    coordinated_commit_indexed_tx_idempotent_with_leases(
                        &storage,
                        search.as_ref(),
                        &guards,
                        &[],
                        mutations,
                        ack,
                        Some(idem_ctx),
                    )
                } else {
                    coordinated_commit_indexed_tx(&storage, search.as_ref(), &guards, mutations, ack)
                }
            })
            .await
            .unwrap_or_else(|e| {
                Err(MembusError::Storage(format!(
                    "commit_indexed_tx failed: {e}"
                )))
            });
            match result {
                Ok(coord) => Response::Commit(coord.commit),
                Err(e) => Response::Error(e),
            }
        }
        Request::CommitIndexedTxWithLeases {
            ack,
            guards,
            lease_guards,
            mutations,
        } => {
            let idem = match opts.idempotency_key {
                None => None,
                Some(idem_key) => match fp_tx(&guards, &lease_guards, &[], &mutations) {
                    Ok((scope_namespace, fp)) => Some(IdempotencyContext {
                        scope_namespace,
                        principal_id,
                        is_tx: true,
                        key: idem_key,
                        request_fingerprint_sha256: fp,
                    }),
                    Err(err) => return Response::Error(err),
                },
            };
            let ctx = conn.ctx.clone();
            let search = conn.ctx.search.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _fence = ctx.acquire_client_write_fence(role_epoch)?;
                coordinated_commit_indexed_tx_idempotent_with_leases(
                    &storage,
                    search.as_ref(),
                    &guards,
                    &lease_guards,
                    mutations,
                    ack,
                    idem.as_ref(),
                )
            })
            .await
            .unwrap_or_else(|e| {
                Err(MembusError::Storage(format!(
                    "commit_indexed_tx_with_leases failed: {e}"
                )))
            });
            match result {
                Ok(coord) => Response::Commit(coord.commit),
                Err(e) => Response::Error(e),
            }
        }
        Request::CommitIndexedTxWithGuards {
            ack,
            guards,
            lease_guards,
            ordered_index_guards,
            mutations,
        } => {
            let idem = match opts.idempotency_key {
                None => None,
                Some(idem_key) => {
                    match fp_tx(&guards, &lease_guards, &ordered_index_guards, &mutations) {
                        Ok((scope_namespace, fp)) => Some(IdempotencyContext {
                            scope_namespace,
                            principal_id,
                            is_tx: true,
                            key: idem_key,
                            request_fingerprint_sha256: fp,
                        }),
                        Err(err) => return Response::Error(err),
                    }
                }
            };
            let ctx = conn.ctx.clone();
            let search = conn.ctx.search.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _fence = ctx.acquire_client_write_fence(role_epoch)?;
                coordinated_commit_indexed_tx_idempotent_with_guards(
                    &storage,
                    search.as_ref(),
                    &guards,
                    &lease_guards,
                    &ordered_index_guards,
                    mutations,
                    ack,
                    idem.as_ref(),
                )
            })
            .await
            .unwrap_or_else(|e| {
                Err(MembusError::Storage(format!(
                    "commit_indexed_tx_with_guards failed: {e}"
                )))
            });
            match result {
                Ok(coord) => Response::Commit(coord.commit),
                Err(e) => Response::Error(e),
            }
        }
        _ => Response::Error(MembusError::Protocol(
            "unexpected request in tx dispatch".to_owned(),
        )),
    }
}

pub(super) async fn dispatch_snapshot_scan(conn: &Arc<ConnectionState>, req: Request) -> Response {
    let storage = Arc::clone(&conn.ctx.storage);
    match req {
        Request::OpenSnapshot => {
            let reservation = {
                let mut table = conn.snapshots.lock();
                table.reap_expired(conn.ctx.config.snapshot_ttl);
                if table.entries.len().saturating_add(table.reserved)
                    >= conn.ctx.config.max_snapshots_per_conn
                {
                    return Response::Error(MembusError::Busy {
                        retry_after_ms: 10,
                        reason: "per-connection snapshot limit reached".to_owned(),
                    });
                }
                table.reserved += 1;
                SnapshotReservationGuard {
                    table: Arc::clone(&conn.snapshots),
                    committed: false,
                }
            };

            let result = tokio::task::spawn_blocking(move || storage.open_snapshot())
                .await
                .unwrap_or_else(|e| {
                    Err(MembusError::Storage(format!(
                        "open_snapshot task failed: {e}"
                    )))
                });
            match result {
                Ok(snapshot) => {
                    let snapshot_seq = snapshot.snapshot_seq();
                    let snapshot_id = conn.ctx.next_snapshot_id.fetch_add(1, Ordering::AcqRel);
                    reservation.commit(snapshot_id, Arc::new(snapshot));
                    Response::SnapshotOpened {
                        snapshot_id,
                        snapshot_seq,
                    }
                }
                Err(e) => Response::Error(e),
            }
        }
        Request::CloseSnapshot { snapshot_id } => {
            if conn.snapshots.lock().entries.remove(&snapshot_id).is_some() {
                Response::Unit
            } else {
                Response::Error(MembusError::NotFound(format!(
                    "unknown snapshot_id {snapshot_id}"
                )))
            }
        }
        Request::ScanPrefix {
            namespace,
            prefix,
            options,
            snapshot_id,
        } => {
            let pinned_snap = match conn.resolve_snapshot(snapshot_id) {
                Ok(s) => s,
                Err(e) => return Response::Error(e),
            };
            let result = run_blocking_query(
                conn.ctx.config.query_timeout,
                "scan_prefix",
                move || {
                    let snap = match pinned_snap {
                        Some(s) => s,
                        None => Arc::new(storage.open_snapshot()?),
                    };
                    storage.scan_prefix(&snap, &namespace, &prefix, &options)
                },
            )
            .await;
            match result {
                Ok(page) => Response::Scan(page),
                Err(e) => Response::Error(e),
            }
        }
        Request::ScanRange {
            namespace,
            start_key,
            end_key,
            options,
            snapshot_id,
        } => {
            let pinned_snap = match conn.resolve_snapshot(snapshot_id) {
                Ok(s) => s,
                Err(e) => return Response::Error(e),
            };
            let result = run_blocking_query(
                conn.ctx.config.query_timeout,
                "scan_range",
                move || {
                    let snap = match pinned_snap {
                        Some(s) => s,
                        None => Arc::new(storage.open_snapshot()?),
                    };
                    storage.scan_range(&snap, &namespace, &start_key, &end_key, &options)
                },
            )
            .await;
            match result {
                Ok(page) => Response::Scan(page),
                Err(e) => Response::Error(e),
            }
        }
        _ => Response::Error(MembusError::Protocol(
            "unexpected request in snapshot_scan dispatch".to_owned(),
        )),
    }
}

pub(super) async fn dispatch_blob(conn: &Arc<ConnectionState>, req: Request) -> Response {
    let storage = Arc::clone(&conn.ctx.storage);
    match req {
        Request::PutBlob { digest, data, ack } => {
            let ctx = conn.ctx.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _fence = ctx.acquire_client_write_fence(None)?;
                storage.put_blob(&digest, &data, ack)
            })
            .await
            .unwrap_or_else(|e| Err(MembusError::Storage(format!("put_blob failed: {e}"))));
            match result {
                Ok(()) => Response::Unit,
                Err(e) => Response::Error(e),
            }
        }
        Request::GetBlob { digest } => {
            let result = tokio::task::spawn_blocking(move || storage.get_blob(&digest))
                .await
                .unwrap_or_else(|e| Err(MembusError::Storage(format!("get_blob failed: {e}"))));
            match result {
                Ok(data) => Response::Blob(data),
                Err(e) => Response::Error(e),
            }
        }
        Request::PutCasBlob {
            namespace,
            data,
            ack,
        } => {
            let ctx = conn.ctx.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _fence = ctx.acquire_client_write_fence(None)?;
                storage.put_cas_blob(&namespace, &data, ack)
            })
            .await
            .unwrap_or_else(|e| Err(MembusError::Storage(format!("put_cas_blob failed: {e}"))));
            match result {
                Ok(digest) => Response::CasBlobDigest(digest),
                Err(e) => Response::Error(e),
            }
        }
        Request::GetCasBlob { namespace, sha256 } => {
            let result =
                tokio::task::spawn_blocking(move || storage.get_cas_blob(&namespace, &sha256))
                    .await
                    .unwrap_or_else(|e| {
                        Err(MembusError::Storage(format!("get_cas_blob failed: {e}")))
                    });
            match result {
                Ok(data) => Response::Blob(data),
                Err(e) => Response::Error(e),
            }
        }
        Request::HasCasBlob { namespace, sha256 } => {
            let result =
                tokio::task::spawn_blocking(move || storage.has_cas_blob(&namespace, &sha256))
                    .await
                    .unwrap_or_else(|e| {
                        Err(MembusError::Storage(format!("has_cas_blob failed: {e}")))
                    });
            match result {
                Ok(exists) => Response::Bool(exists),
                Err(e) => Response::Error(e),
            }
        }
        _ => Response::Error(MembusError::Protocol(
            "unexpected request in blob dispatch".to_owned(),
        )),
    }
}
