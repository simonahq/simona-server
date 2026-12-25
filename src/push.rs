use crate::{
    http::{Body, Shared},
    store::{Result, hash},
};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Bytes, Frame};
use loader_api::{
    AdminRoute, ClientRoute, Route, SESSION_TTL_SECS, SSE_HEARTBEAT_FRAME, SSE_SYNC_FRAME,
};
use std::{sync::Arc, time::Duration};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;

#[derive(Clone)]
pub struct Push {
    panel: watch::Sender<()>,
    client: watch::Sender<()>,
    slots: Arc<Semaphore>,
}

impl Default for Push {
    fn default() -> Self {
        Self::new()
    }
}

impl Push {
    pub fn new() -> Self {
        Self {
            panel: watch::channel(()).0,
            client: watch::channel(()).0,
            slots: Arc::new(Semaphore::new(16)),
        }
    }
    pub fn notify(&self, route: Route, success: bool) {
        if matches!(
            route,
            Route::Admin(
                AdminRoute::Release
                    | AdminRoute::Grant
                    | AdminRoute::Ban
                    | AdminRoute::ResetPassword
                    | AdminRoute::ResetHwid
                    | AdminRoute::DeleteUser
                    | AdminRoute::Publish
                    | AdminRoute::Unit
                    | AdminRoute::Remove
            )
        ) && success
        {
            self.client.send_replace(());
        }
        if matches!(
            route,
            Route::Client(
                ClientRoute::Login
                    | ClientRoute::Register
                    | ClientRoute::RememberLogin
                    | ClientRoute::Logout
                    | ClientRoute::Run
            ) | Route::Admin(
                AdminRoute::Panel
                    | AdminRoute::Grant
                    | AdminRoute::Ban
                    | AdminRoute::ResetPassword
                    | AdminRoute::ResetHwid
                    | AdminRoute::DeleteUser
                    | AdminRoute::InviteCreate
                    | AdminRoute::InviteRevoke
                    | AdminRoute::Publish
                    | AdminRoute::Unit
                    | AdminRoute::Remove
                    | AdminRoute::Release
                    | AdminRoute::Save
                    | AdminRoute::Discard
                    | AdminRoute::ClientRelease
            )
        ) {
            self.panel.send_replace(());
        }
    }
    pub fn stream(&self, state: Shared, token: &str, panel: bool) -> Result<Body> {
        let permit = self.slots.clone().try_acquire_owned().map_err(|_| 429u16)?;
        let mut changes = if panel {
            self.panel.subscribe()
        } else {
            self.client.subscribe()
        };
        let (tx, rx) = mpsc::channel(2);
        let key = hash(token);
        tokio::spawn(async move {
            let _permit = permit;
            let mut message = SSE_SYNC_FRAME;
            loop {
                if let Ok(app) = state.try_lock()
                    && app
                        .sessions
                        .get(&key)
                        .is_none_or(|s| s.since.elapsed().as_secs() >= SESSION_TTL_SECS)
                {
                    break;
                }
                if tx
                    .try_send(Ok(Frame::data(Bytes::from_static(message.as_bytes()))))
                    .is_err()
                {
                    break;
                }
                tokio::select! {
                    _ = tx.closed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(12)) => message = SSE_HEARTBEAT_FRAME,
                    changed = changes.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        message = SSE_SYNC_FRAME;
                    }
                }
            }
        });
        Ok(StreamBody::new(ReceiverStream::new(rx)).boxed_unsync())
    }
}
