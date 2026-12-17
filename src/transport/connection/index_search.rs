use std::sync::Arc;

use crate::protocol::{Request, Response};
use crate::transport::connection::state::ConnectionState;
use crate::transport::helpers::run_blocking_query;
use crate::transport::write_coord::{
    coordinated_delete_search_document, coordinated_index_document,
    coordinated_revoke_search_prefix,
};
use crate::index::MAX_BATCH_FRONTIER;
use crate::types::{MembusError, Permission, Principal, SearchPage};

/// Conservative raw byte page budget ensuring JSON-encoded binary replies (where `Vec<u8>`
/// expands up to ~4x as decimal byte arrays) never overflow `max_frame_body`.
pub(crate) fn frame_page_budget(max_frame_body: usize) -> usize {
    if max_frame_body <= 4096 {
        (max_frame_body / 6).max(64)
    } else {
        (max_frame_body - 4096) / 5
    }
}

fn clamp_search_page_to_frame(
    mut page: SearchPage,
    max_frame_body: usize,
) -> Result<SearchPage, MembusError> {
    // 1 byte response tag + 4 byte JSON length prefix + serialized JSON body.
    const WIRE_OVERHEAD: usize = 5;
    let encoded_len = |p: &SearchPage| -> Result<usize, MembusError> {
        let len = serde_json::to_vec(p)
            .map_err(|err| MembusError::Protocol(format!("search response encode failed: {err}")))?
            .len();
        Ok(len.saturating_add(WIRE_OVERHEAD))
    };
    let mut size = encoded_len(&page)?;
    if size <= max_frame_body {
        return Ok(page);
    }
    while page.hits.len() > 1 {
        let next_len = (page.hits.len() / 2).max(1);
        page.hits.truncate(next_len);
        size = encoded_len(&page)?;
        if size <= max_frame_body {
            return Ok(page);
        }
    }
    Err(MembusError::SizeBudgetTooSmall {
        budget: "frame_body".to_owned(),
        required_bytes: size as u64,
        max_bytes: max_frame_body as u64,
    })
}

pub(super) async fn dispatch_index_query(
    conn: &Arc<ConnectionState>,
    principal: Option<&Principal>,
    req: Request,
) -> Response {
    let storage = Arc::clone(&conn.ctx.storage);
    let page_budget = frame_page_budget(conn.ctx.config.max_frame_body);
    match req {
        Request::QueryOrderedIndex {
            namespace,
            index_id,
            mut options,
            snapshot_id,
        } => {
            if options.max_bytes > 0 {
                options.max_bytes = options.max_bytes.min(page_budget);
            }
            let pinned_snap = match conn.resolve_snapshot(snapshot_id) {
                Ok(s) => s,
                Err(e) => return Response::Error(e),
            };
            let result = run_blocking_query(
                conn.ctx.config.query_timeout,
                "query_ordered_index",
                move || {
                    let snap = match pinned_snap {
                        Some(s) => s,
                        None => Arc::new(storage.open_snapshot()?),
                    };
                    storage.query_ordered_index(&snap, &namespace, &index_id, &options)
                },
            )
            .await;
            match result {
                Ok(page) => Response::OrderedIndex(page),
                Err(e) => Response::Error(e),
            }
        }
        Request::QueryNeighbors {
            namespace,
            index_id,
            node_id,
            mut options,
            snapshot_id,
        } => {
            options.max_bytes = Some(match options.max_bytes {
                Some(0) => 0,
                Some(explicit) => explicit.min(page_budget),
                None => page_budget,
            });
            let pinned_snap = match conn.resolve_snapshot(snapshot_id) {
                Ok(s) => s,
                Err(e) => return Response::Error(e),
            };
            let result = run_blocking_query(
                conn.ctx.config.query_timeout,
                "query_neighbors",
                move || {
                    let snap = match pinned_snap {
                        Some(s) => s,
                        None => Arc::new(storage.open_snapshot()?),
                    };
                    storage.query_neighbors(&snap, &namespace, &index_id, &node_id, &options)
                },
            )
            .await;
            match result {
                Ok(page) => Response::Neighbors(page),
                Err(e) => Response::Error(e),
            }
        }
        Request::BfsTraverse {
            namespace,
            index_id,
            seed_node,
            mut options,
            snapshot_id,
        } => {
            options.max_bytes = Some(match options.max_bytes {
                Some(0) => 0,
                Some(explicit) => explicit.min(page_budget),
                None => page_budget,
            });
            let pinned_snap = match conn.resolve_snapshot(snapshot_id) {
                Ok(s) => s,
                Err(e) => return Response::Error(e),
            };
            let result = run_blocking_query(
                conn.ctx.config.query_timeout,
                "bfs_traverse",
                move || {
                    let snap = match pinned_snap {
                        Some(s) => s,
                        None => Arc::new(storage.open_snapshot()?),
                    };
                    storage.bfs_traverse(&snap, &namespace, &index_id, &seed_node, &options)
                },
            )
            .await;
            match result {
                Ok(res) => Response::Bfs(res),
                Err(e) => Response::Error(e),
            }
        }
        Request::BatchNeighbors {
            namespace,
            index_id,
            mut frontier,
            mut options,
            snapshot_id,
        } => {
            if frontier.len() > MAX_BATCH_FRONTIER {
                return Response::Error(MembusError::InvalidArgument(format!(
                    "batch neighbor frontier exceeds {MAX_BATCH_FRONTIER}"
                )));
            }
            if options.max_bytes > 0 {
                options.max_bytes = options.max_bytes.min(page_budget);
            }
            let pinned_snap = match conn.resolve_snapshot(snapshot_id) {
                Ok(s) => s,
                Err(e) => return Response::Error(e),
            };
            let requested = frontier.len();
            frontier.sort_unstable();
            frontier.dedup();
            let duplicate_frontier = requested - frontier.len();

            let auth = Arc::clone(&conn.ctx.auth);
            let principal = principal.cloned();
            let auth_ns = namespace.clone();
            let can_read = move |key: &[u8]| {
                auth.authorize(principal.as_ref(), &auth_ns, key, Permission::Read)
                    .is_ok()
            };
            let allowed: Vec<Vec<u8>> = frontier.into_iter().filter(|id| can_read(id)).collect();
            let result = run_blocking_query(
                conn.ctx.config.query_timeout,
                "batch_neighbors",
                move || {
                    let snap = match pinned_snap {
                        Some(s) => s,
                        None => Arc::new(storage.open_snapshot()?),
                    };
                    let mut page = storage.batch_neighbors(
                        &snap,
                        &namespace,
                        &index_id,
                        &allowed,
                        &options,
                        &can_read,
                    )?;
                    page.duplicate_frontier = duplicate_frontier;
                    Ok(page)
                },
            )
            .await;
            match result {
                Ok(page) => Response::BatchNeighbors(page),
                Err(e) => Response::Error(e),
            }
        }
        _ => Response::Error(MembusError::Protocol(
            "unexpected request in index_query dispatch".to_owned(),
        )),
    }
}

pub(super) async fn dispatch_search(conn: &Arc<ConnectionState>, req: Request) -> Response {
    match req {
        Request::IndexDocument { doc, ack } => {
            let ctx = conn.ctx.clone();
            let Some(search) = conn.ctx.search.clone() else {
                return Response::Error(MembusError::InvalidArgument(
                    "search engine is not enabled on this server".to_owned(),
                ));
            };
            let result = tokio::task::spawn_blocking(move || {
                let _fence = ctx.acquire_client_write_fence(None)?;
                coordinated_index_document(&search, doc, ack)
            })
            .await
            .unwrap_or_else(|e| Err(MembusError::Storage(format!("index_document failed: {e}"))));
            match result {
                Ok(coord) => Response::Commit(coord.commit),
                Err(e) => Response::Error(e),
            }
        }
        Request::DeleteSearchDocument {
            namespace,
            doc_id,
            ack,
        } => {
            let ctx = conn.ctx.clone();
            let Some(search) = conn.ctx.search.clone() else {
                return Response::Error(MembusError::InvalidArgument(
                    "search engine is not enabled on this server".to_owned(),
                ));
            };
            let result = tokio::task::spawn_blocking(move || {
                let _fence = ctx.acquire_client_write_fence(None)?;
                coordinated_delete_search_document(&search, &namespace, &doc_id, ack)
            })
            .await
            .unwrap_or_else(|e| {
                Err(MembusError::Storage(format!(
                    "delete_search_document failed: {e}"
                )))
            });
            match result {
                Ok(coord) => Response::Commit(coord.commit),
                Err(e) => Response::Error(e),
            }
        }
        Request::RevokeSearchPrefix {
            namespace,
            prefix,
            ack,
        } => {
            let ctx = conn.ctx.clone();
            let Some(search) = conn.ctx.search.clone() else {
                return Response::Error(MembusError::InvalidArgument(
                    "search engine is not enabled on this server".to_owned(),
                ));
            };
            let result = tokio::task::spawn_blocking(move || {
                let _fence = ctx.acquire_client_write_fence(None)?;
                coordinated_revoke_search_prefix(&search, &namespace, &prefix, ack)
            })
            .await
            .unwrap_or_else(|e| {
                Err(MembusError::Storage(format!(
                    "revoke_search_prefix failed: {e}"
                )))
            });
            match result {
                Ok(coord) => Response::Commit(coord.commit),
                Err(e) => Response::Error(e),
            }
        }
        Request::Search(query) => {
            let Some(search) = conn.ctx.search.clone() else {
                return Response::Error(MembusError::InvalidArgument(
                    "search engine is not enabled on this server".to_owned(),
                ));
            };
            let result = run_blocking_query(
                conn.ctx.config.query_timeout,
                "search",
                move || search.search(&query),
            )
            .await;
            let max_frame_body = conn.ctx.config.max_frame_body;
            match result.and_then(|page| clamp_search_page_to_frame(page, max_frame_body)) {
                Ok(page) => Response::Search(page),
                Err(e) => Response::Error(e),
            }
        }
        _ => Response::Error(MembusError::Protocol(
            "unexpected request in search dispatch".to_owned(),
        )),
    }
}
