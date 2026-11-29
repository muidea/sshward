use crate::filter::{CommandFilter, FilterVerdict};
use axum::extract::ws::{CloseFrame, Message, WebSocket};
use bastion_core::model::{ActiveSessionInfo, AuditStreamFrame, SessionAuditRecord, WsTicketData};
use bastion_core::topics::{SecurityAlertEvent, TOPIC_SECURITY_ALERT};
use bastion_core::traits::{ConfigServiceRef, SessionRegistryServiceRef, SshRouterServiceRef};
use chrono::Utc;
use futures::{SinkExt, StreamExt};
use modorch::{ComponentRef, Destination, EventHub, MessageOptions, PublishPolicy, ServiceHandle};
use russh::ChannelMsg;
use serde::Deserialize;
use std::time::Duration;
use tokio::time::Instant;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum WsControlMsg {
    Resize { cols: u16, rows: u16 },
    Ping,
}

#[allow(clippy::too_many_arguments)]
pub async fn run_ws_terminal_session(
    ws: WebSocket,
    ticket: WsTicketData,
    config: ServiceHandle<ConfigServiceRef>,
    sessions: ServiceHandle<SessionRegistryServiceRef>,
    router: ServiceHandle<SshRouterServiceRef>,
    event_hub: EventHub,
    shutdown_cancel: tokio_util::sync::CancellationToken,
) {
    let session_id = Uuid::new_v4().to_string();
    let started_at = Utc::now().timestamp();

    let (storage_dir, idle_timeout_sec, audit_enabled) = match config.acquire() {
        Ok(lease) => {
            let c = lease.0.config();
            let settings = lease.0.audit_settings();
            (
                c.audit.storage_dir.clone(),
                c.server.session_idle_timeout_sec,
                settings.enabled,
            )
        }
        Err(_) => return,
    };

    let (mut ws_tx, mut ws_rx) = ws.split();

    let (mut ssh_chan, _route_guard) = match router.acquire() {
        Ok(lease) => match lease
            .0
            .open_terminal_channel(&ticket.asset_id, 120, 36)
            .await
        {
            Ok(res) => res,
            Err(e) => {
                tracing::warn!(
                    asset_id = %ticket.asset_id,
                    user = %ticket.username,
                    error = %e,
                    "failed to open ssh terminal channel"
                );
                let _ = ws_tx
                    .send(Message::Text(
                        serde_json::json!({"type": "error", "message": e.to_string()})
                            .to_string()
                            .into(),
                    ))
                    .await;
                let _ = ws_tx.flush().await;
                let _ = ws_tx
                    .send(Message::Close(Some(CloseFrame {
                        code: 1011,
                        reason: "ssh_connect_failed".into(),
                    })))
                    .await;
                let _ = ws_tx.flush().await;
                tokio::time::sleep(Duration::from_millis(30)).await;
                return;
            }
        },
        Err(_) => return,
    };

    let recording_path = if audit_enabled {
        format!("{storage_dir}/{session_id}.cast")
    } else {
        String::new()
    };
    let mut dropped_frames: i64 = 0;
    let session_cancel = match sessions.acquire() {
        Ok(lease) => {
            let rec = SessionAuditRecord {
                id: session_id.clone(),
                user_id: ticket.user_id.clone(),
                asset_id: ticket.asset_id.clone(),
                client_ip: ticket.client_ip.clone(),
                status: "active".into(),
                recording_path: recording_path.clone(),
                blocked_count: 0,
                dropped_frames: 0,
                recording_incomplete: false,
                started_at,
                ended_at: None,
            };
            let _ = lease.0.create_session_audit_record(&rec).await;
            if audit_enabled
                && lease
                    .0
                    .emit_audit_frame(AuditStreamFrame::Start {
                        session_id: session_id.clone(),
                        recording_path: recording_path.clone(),
                        cols: 120,
                        rows: 36,
                        timestamp: started_at,
                    })
                    .await
            {
                dropped_frames += 1;
            }
            lease.0.register_session(ActiveSessionInfo {
                id: session_id.clone(),
                user_id: ticket.user_id.clone(),
                username: ticket.username.clone(),
                asset_id: ticket.asset_id.clone(),
                client_ip: ticket.client_ip.clone(),
                started_at,
            })
        }
        Err(_) => return,
    };

    let _ = ws_tx
        .send(Message::Text(
            serde_json::json!({"type": "connected", "session_id": session_id})
                .to_string()
                .into(),
        ))
        .await;

    let mut filter = CommandFilter::default();
    let mut blocked_count: i64 = 0;
    let mut final_status = "closed".to_string();
    let idle_dur = Duration::from_secs(idle_timeout_sec.max(30));
    let idle_sleep = tokio::time::sleep(idle_dur);
    tokio::pin!(idle_sleep);

    loop {
        tokio::select! {
            _ = shutdown_cancel.cancelled() => {
                final_status = "closed".into();
                break;
            }
            _ = session_cancel.cancelled() => {
                final_status = "kicked".into();
                let _ = ws_tx.send(Message::Text(
                    serde_json::json!({"type": "kicked", "reason": "Terminated by admin"})
                        .to_string()
                        .into(),
                )).await;
                break;
            }
            _ = &mut idle_sleep => {
                final_status = "closed".into();
                let _ = ws_tx.send(Message::Text(
                    serde_json::json!({"type": "timeout", "reason": "Session idle timeout"})
                        .to_string()
                        .into(),
                )).await;
                break;
            }
            ws_msg = ws_rx.next() => {
                idle_sleep.as_mut().reset(Instant::now() + idle_dur);
                match ws_msg {
                    Some(Ok(Message::Binary(bytes))) => {
                        let rules = match config.acquire() {
                            Ok(lease) => lease.0.compiled_rules(),
                            Err(_) => break,
                        };
                        match filter.process_input(&bytes, &rules) {
                            FilterVerdict::Pass(out) => {
                                if !out.is_empty() && ssh_chan.data(&out[..]).await.is_err() {
                                    break;
                                }
                            }
                            FilterVerdict::Blocked { rule_name, command, forward_prefix } => {
                                blocked_count += 1;
                                if !forward_prefix.is_empty() {
                                    let _ = ssh_chan.data(&forward_prefix[..]).await;
                                }
                                let warn_msg = format!(
                                    "\r\n\x1b[31m[BASTION BLOCKED] rule={rule_name}: {command}\x1b[0m\r\n"
                                );
                                let _ = ws_tx.send(Message::Binary(warn_msg.into_bytes().into())).await;
                                let _ = event_hub.publish(
                                    TOPIC_SECURITY_ALERT,
                                    Destination::Component(ComponentRef::module("audit-recorder")),
                                    SecurityAlertEvent {
                                        session_id: Some(session_id.clone()),
                                        user_id: ticket.user_id.clone(),
                                        asset_id: Some(ticket.asset_id.clone()),
                                        event_type: "command_blocked".into(),
                                        detail_json: serde_json::json!({
                                            "rule": rule_name,
                                            "command": command,
                                        })
                                        .to_string(),
                                        client_ip: ticket.client_ip.clone(),
                                        created_at: Utc::now().timestamp(),
                                    },
                                    MessageOptions::default(),
                                    PublishPolicy::Reject,
                                );
                            }
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(ctrl) = serde_json::from_str::<WsControlMsg>(&text) {
                            match ctrl {
                                WsControlMsg::Resize { cols, rows } => {
                                    let _ = ssh_chan.window_change(u32::from(cols), u32::from(rows), 0, 0).await;
                                    if audit_enabled
                                        && let Ok(lease) = sessions.acquire()
                                        && lease
                                            .0
                                            .emit_audit_frame(AuditStreamFrame::Resize {
                                                session_id: session_id.clone(),
                                                cols,
                                                rows,
                                            })
                                            .await
                                    {
                                        dropped_frames += 1;
                                    }
                                }
                                WsControlMsg::Ping => {}
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
            ssh_msg = ssh_chan.wait() => {
                match ssh_msg {
                    Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                        let bytes = data.to_vec();
                        filter.observe_output(&bytes);
                        if audit_enabled
                            && let Ok(lease) = sessions.acquire()
                            && lease
                                .0
                                .emit_audit_frame(AuditStreamFrame::Output {
                                    session_id: session_id.clone(),
                                    bytes: bytes.clone(),
                                })
                                .await
                        {
                            dropped_frames += 1;
                        }
                        if ws_tx.send(Message::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => break,
                    _ => {}
                }
            }
        }
    }

    let _ = ssh_chan.eof().await;
    let _ = ws_tx.close().await;

    if let Ok(lease) = sessions.acquire() {
        lease.0.unregister_session(&session_id);
        let _ = lease
            .0
            .emit_audit_frame(AuditStreamFrame::Finish {
                session_id,
                status: final_status,
                blocked_count,
                dropped_frames,
            })
            .await;
    }
}
