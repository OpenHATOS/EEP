//! Desktop GUI (`eep-gui`) built with Iced (Elm architecture).
//!
//! Communicates asynchronously with the local `eep-service` daemon via [`LocalServiceClient`]
//! so network/IPC I/O never blocks the UI thread.

use eep_client::LocalServiceClient;
use eep_core::{DEFAULT_LOCAL_SERVICE_URL, ProtectionStatus, ServiceStatus};
use iced::widget::{button, column, container, row, text};
use iced::{Element, Length, Task};

/// Messages driving the Elm-architecture update loop.
#[derive(Debug, Clone)]
pub enum Message {
    /// Request a fresh status snapshot from `eep-service`.
    Refresh,
    /// Ask `eep-service` to trigger an upstream API heartbeat sync.
    TriggerSync,
    /// Toggle host network isolation on `eep-service`.
    ToggleIsolation,
    /// Result returned from an asynchronous `eep-service` call.
    StatusLoaded(Result<ServiceStatus, String>),
}

/// Application state for the desktop GUI.
#[derive(Debug, Clone)]
pub struct AppModel {
    service_url: String,
    status: Option<ServiceStatus>,
    last_error: Option<String>,
    loading: bool,
}

impl AppModel {
    /// Creates a new GUI model targeting the configured local service URL.
    #[must_use]
    pub fn new(service_url: impl Into<String>) -> Self {
        Self {
            service_url: service_url.into(),
            status: None,
            last_error: None,
            loading: false,
        }
    }

    /// Returns the most recently fetched [`ServiceStatus`], if available.
    #[must_use]
    pub fn status(&self) -> Option<&ServiceStatus> {
        self.status.as_ref()
    }

    /// Returns the most recent error message, if any.
    #[must_use]
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// Handles a [`Message`] and returns an optional asynchronous [`Task`].
    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Refresh => {
                self.loading = true;
                self.last_error = None;
                let url = self.service_url.clone();
                Task::perform(fetch_status(url), Message::StatusLoaded)
            }
            Message::TriggerSync => {
                self.loading = true;
                self.last_error = None;
                let url = self.service_url.clone();
                Task::perform(trigger_sync(url), Message::StatusLoaded)
            }
            Message::ToggleIsolation => {
                let target_isolated = self
                    .status
                    .as_ref()
                    .is_none_or(|s| s.protection_status != ProtectionStatus::Isolated);
                self.loading = true;
                self.last_error = None;
                let url = self.service_url.clone();
                Task::perform(set_isolation(url, target_isolated), Message::StatusLoaded)
            }
            Message::StatusLoaded(result) => {
                self.loading = false;
                match result {
                    Ok(status) => {
                        self.status = Some(status);
                        self.last_error = None;
                    }
                    Err(err) => {
                        self.last_error = Some(err);
                    }
                }
                Task::none()
            }
        }
    }

    /// Renders the desktop UI tree.
    #[must_use]
    pub fn view(&self) -> Element<'_, Message> {
        let header = text("OpenHATOS EEP — Endpoint Protection").size(24);
        let endpoint_line = text(format!("Local Service: {}", self.service_url)).size(14);

        let body = if let Some(status) = &self.status {
            let api_info = match (&status.api_url, status.api_connected) {
                (Some(url), true) => format!("Connected ({url})"),
                (Some(url), false) => format!("Disconnected ({url})"),
                (None, _) => "Standalone (no API configured)".to_owned(),
            };
            column![
                text(format!("Hostname: {}", status.hostname)),
                text(format!("OS: {}", status.os)),
                text(format!("Protection Status: {:?}", status.protection_status)),
                text(format!("Upstream API: {api_info}")),
                text(format!("Active Alerts: {}", status.active_alerts.len())),
            ]
            .spacing(6)
        } else if self.loading {
            column![text("Contacting local eep-service...")]
        } else {
            column![text(
                "No status loaded yet. Click Refresh to query eep-service."
            )]
        };

        let error_banner = self
            .last_error
            .as_deref()
            .map(|err| text(format!("Error: {err}")));

        let isolate_label = if self
            .status
            .as_ref()
            .is_some_and(|s| s.protection_status == ProtectionStatus::Isolated)
        {
            "Disable Isolation"
        } else {
            "Isolate Host"
        };

        let controls = row![
            button("Refresh").on_press(Message::Refresh),
            button("Sync API").on_press(Message::TriggerSync),
            button(isolate_label).on_press(Message::ToggleIsolation),
        ]
        .spacing(12);

        let mut content = column![header, endpoint_line, body, controls].spacing(16);
        if let Some(banner) = error_banner {
            content = content.push(banner);
        }

        container(content)
            .padding(24)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }
}

async fn fetch_status(url: String) -> Result<ServiceStatus, String> {
    let client = LocalServiceClient::new(&url).map_err(|e| e.to_string())?;
    client.status().await.map_err(|e| e.to_string())
}

async fn trigger_sync(url: String) -> Result<ServiceStatus, String> {
    let client = LocalServiceClient::new(&url).map_err(|e| e.to_string())?;
    client.trigger_sync().await.map_err(|e| e.to_string())
}

async fn set_isolation(url: String, isolated: bool) -> Result<ServiceStatus, String> {
    let client = LocalServiceClient::new(&url).map_err(|e| e.to_string())?;
    client
        .set_isolation(isolated)
        .await
        .map_err(|e| e.to_string())
}

/// Launches the Iced desktop application.
///
/// # Errors
///
/// Returns an [`iced::Error`] if the GUI runtime fails to initialize.
pub fn run() -> iced::Result {
    let service_url =
        std::env::var("EEP_SERVICE_URL").unwrap_or_else(|_| DEFAULT_LOCAL_SERVICE_URL.to_owned());

    iced::application("OpenHATOS EEP", AppModel::update, AppModel::view).run_with(move || {
        let mut model = AppModel::new(service_url);
        let initial_task = model.update(Message::Refresh);
        (model, initial_task)
    })
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    #[test]
    fn status_loaded_updates_model_and_clears_error() {
        let mut model = AppModel::new(DEFAULT_LOCAL_SERVICE_URL);
        let _ = model.update(Message::StatusLoaded(Err("offline".to_owned())));
        assert_eq!(model.last_error(), Some("offline"));
        assert!(model.status().is_none());

        let status = ServiceStatus {
            endpoint_id: Uuid::new_v4(),
            hostname: "desktop-01".to_owned(),
            os: "linux".to_owned(),
            version: "0.1.0".to_owned(),
            protection_status: ProtectionStatus::Protected,
            api_connected: true,
            api_url: Some("https://api.example.com".to_owned()),
            last_sync_at: None,
            active_alerts: Vec::new(),
        };

        let _ = model.update(Message::StatusLoaded(Ok(status.clone())));
        assert!(model.last_error().is_none());
        assert_eq!(model.status(), Some(&status));
    }
}
