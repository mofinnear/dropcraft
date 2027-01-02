use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, RwLock};
use uuid::Uuid;

static MSG_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

const MAX_STORED_MESSAGES: usize = 500;
const MAX_MESSAGE_BYTES: usize = 256 * 1024; // 256 KiB per message

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DropMessage {
    pub id: String,
    pub sender: String,
    pub kind: String, // "text" | "code" | "file"
    pub content: String,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WsEvent {
    #[serde(rename = "type")]
    pub msg_type: String, // "message_created" | "messages_cleared" | "files_changed" | "message_deleted"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<DropMessage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

pub struct MessageStore {
    storage_path: PathBuf,
    messages: RwLock<Vec<DropMessage>>,
    pub events_tx: broadcast::Sender<String>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl MessageStore {
    pub fn load(storage_path: PathBuf) -> Self {
        let initial = match std::fs::read_to_string(&storage_path) {
            Ok(raw) => serde_json::from_str::<Vec<DropMessage>>(&raw).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        let (events_tx, _) = broadcast::channel::<String>(256);
        Self {
            storage_path,
            messages: RwLock::new(initial),
            events_tx,
        }
    }

    pub async fn list(&self) -> Vec<DropMessage> {
        self.messages.read().await.clone()
    }

    pub async fn append(&self, sender: String, kind: String, content: String) -> Result<DropMessage, String> {
        if content.trim().is_empty() {
            return Err("消息内容不能为空".into());
        }
        if content.len() > MAX_MESSAGE_BYTES {
            return Err("消息内容过大 (上限 256 KiB)".into());
        }
        let clean_sender = {
            let t = sender.trim();
            if t.is_empty() {
                "匿名设备".to_string()
            } else {
                t.chars().take(48).collect()
            }
        };
        let clean_kind = match kind.as_str() {
            "code" | "file" => kind,
            _ => "text".to_string(),
        };

        let msg = DropMessage {
            id: Uuid::new_v4().to_string(),
            sender: clean_sender,
            kind: clean_kind,
            content,
            timestamp_ms: now_ms(),
        };

        {
            let mut guard = self.messages.write().await;
            let mut next = guard.clone();
            next.push(msg.clone());
            if next.len() > MAX_STORED_MESSAGES {
                let overflow = next.len() - MAX_STORED_MESSAGES;
                next.drain(0..overflow);
            }
            self.persist_snapshot(&next)?;
            *guard = next;
        }

        self.broadcast_event(WsEvent {
            msg_type: "message_created".into(),
            message: Some(msg.clone()),
            message_id: None,
            path: None,
        });
        Ok(msg)
    }

    pub async fn delete_one(&self, id: &str) -> Result<bool, String> {
        let removed = {
            let mut guard = self.messages.write().await;
            let before = guard.len();
            let mut next = guard.clone();
            next.retain(|m| m.id != id);
            let changed = next.len() != before;
            if changed {
                self.persist_snapshot(&next)?;
                *guard = next;
            }
            changed
        };
        if removed {
            self.broadcast_event(WsEvent {
                msg_type: "message_deleted".into(),
                message: None,
                message_id: Some(id.to_string()),
                path: None,
            });
        }
        Ok(removed)
    }

    pub async fn clear(&self) -> Result<(), String> {
        {
            let mut guard = self.messages.write().await;
            self.persist_snapshot(&[])?;
            guard.clear();
        }
        self.broadcast_event(WsEvent {
            msg_type: "messages_cleared".into(),
            message: None,
            message_id: None,
            path: None,
        });
        Ok(())
    }

    pub fn notify_files_changed(&self, path: &str) {
        self.broadcast_event(WsEvent {
            msg_type: "files_changed".into(),
            message: None,
            message_id: None,
            path: Some(path.to_string()),
        });
    }

    fn broadcast_event(&self, ev: WsEvent) {
        if let Ok(json) = serde_json::to_string(&ev) {
            let _ = self.events_tx.send(json);
        }
    }

    fn persist_snapshot(&self, snapshot: &[DropMessage]) -> Result<(), String> {
        if let Some(parent) = self.storage_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("创建消息目录失败: {e}"))?;
        }
        let json = serde_json::to_string_pretty(snapshot).map_err(|e| format!("序列化消息失败: {e}"))?;
        let pid = std::process::id();
        let seq = MSG_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let file_name = self
            .storage_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(".dropcraft_messages.json");
        let base = file_name.strip_suffix(".json").unwrap_or(file_name);
        let tmp_path = self
            .storage_path
            .with_file_name(format!("{base}.{pid}.{seq}.tmp"));

        if let Err(e) = std::fs::write(&tmp_path, json) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("写入消息临时文件失败: {e}"));
        }
        if let Err(e) = std::fs::rename(&tmp_path, &self.storage_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("提交消息持久化文件失败: {e}"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_concurrent_message_persistence_is_serialized_and_atomic() {
        let dir = TempDir::new().unwrap();
        let storage_path = dir.path().join(".dropcraft_messages.json");
        let store = Arc::new(MessageStore::load(storage_path.clone()));

        let mut handles = Vec::new();
        for i in 0..24 {
            let s = store.clone();
            handles.push(tokio::spawn(async move {
                s.append(format!("User{i}"), "text".into(), format!("msg-{i}"))
                    .await
                    .unwrap();
            }));
        }
        for h in handles {
            h.await.unwrap();
        }

        let reloaded = MessageStore::load(storage_path);
        assert_eq!(reloaded.list().await.len(), 24);

        let leftover_tmps: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(leftover_tmps.is_empty(), "stale tmp files left behind: {leftover_tmps:?}");
    }
}
