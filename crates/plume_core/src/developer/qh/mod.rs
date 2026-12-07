pub mod account;
pub mod app_groups;
pub mod app_ids;
pub mod certs;
pub mod devices;
pub mod profile;
pub mod teams;

use crate::developer::DeveloperSession;
use plist::{Dictionary, Integer, Value};
use serde::Deserialize;

/// Target platform for developer-portal requests.
///
/// watchOS requests share the `ios/` endpoints but carry `DTDK_Platform=watchos`,
/// which scopes devices, App IDs and profiles to the Watch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DevicePlatform {
    #[default]
    Ios,
    Watchos,
}

impl DevicePlatform {
    pub(crate) fn apply(self, body: &mut Dictionary) {
        if self == DevicePlatform::Watchos {
            body.insert(
                "DTDK_Platform".to_string(),
                Value::String("watchos".to_string()),
            );
        }
    }
}

#[allow(dead_code)]
#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct QHResponseMeta {
    pub creation_timestamp: String,
    pub user_string: Option<String>,
    pub result_string: Option<String>,
    pub result_code: Integer,
    pub http_code: Option<Integer>,
    pub user_locale: String,
    pub protocol_version: String,
    pub request_id: Option<String>,
    pub result_url: Option<String>,
    pub response_id: String,
    pub page_number: Option<Integer>,
    pub page_size: Option<Integer>,
    pub total_records: Option<Integer>,
}

impl QHResponseMeta {
    pub fn to_error(self, url: String) -> crate::Error {
        let message = self
            .user_string
            .or(self.result_string)
            .unwrap_or_else(|| "Unknown API error".to_string());

        crate::Error::DeveloperApi {
            url,
            result_code: self.result_code.as_signed().unwrap_or(0),
            http_code: self.http_code.and_then(|c| c.as_signed().map(|v| v as u16)),
            message,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchos_sets_platform_marker() {
        let mut body = Dictionary::new();
        DevicePlatform::Watchos.apply(&mut body);
        assert_eq!(
            body.get("DTDK_Platform").and_then(Value::as_string),
            Some("watchos")
        );
    }

    #[test]
    fn ios_leaves_body_untouched() {
        let mut body = Dictionary::new();
        DevicePlatform::Ios.apply(&mut body);
        assert!(body.is_empty());
    }
}
