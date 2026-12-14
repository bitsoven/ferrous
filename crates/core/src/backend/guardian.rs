//! Guardian-mode API methods: pauses, quotas and the time-request flow.

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use ferrous_api::{
    ApiError, GuardianPatch, GuardianView, NewQuota, NewTimeRequest, QuotaPatch, QuotaView,
    TimeRequestQuery, TimeRequestView,
};

use super::{ApiBackend, api};
use crate::guardian_store::{QuotaRow, TimeRequestRow};

impl ApiBackend {
    pub(super) async fn guardian_api(&self) -> Result<GuardianView, ApiError> {
        let household_paused = self.store.household_paused().map_err(api)?;
        Ok(self.guardian_view(household_paused))
    }

    pub(super) async fn set_guardian_api(
        &self,
        patch: GuardianPatch,
    ) -> Result<GuardianView, ApiError> {
        self.store
            .set_household_paused(patch.household_paused)
            .map_err(api)?;
        self.guardian.reload().map_err(api)?;
        Ok(self.guardian_view(patch.household_paused))
    }

    pub(super) async fn add_quota_api(
        &self,
        client_id: i64,
        new: NewQuota,
    ) -> Result<QuotaView, ApiError> {
        let row = self
            .store
            .insert_quota(client_id, &new.category, new.minutes, new.days_mask)
            .map_err(api)?;
        self.guardian.reload().map_err(api)?;
        Ok(quota_view(&row))
    }

    pub(super) async fn patch_quota_api(
        &self,
        id: i64,
        patch: QuotaPatch,
    ) -> Result<QuotaView, ApiError> {
        let row = self
            .store
            .update_quota(id, patch.minutes, patch.days_mask)
            .map_err(api)?;
        self.guardian.reload().map_err(api)?;
        Ok(quota_view(&row))
    }

    pub(super) async fn delete_quota_api(&self, id: i64) -> Result<(), ApiError> {
        self.store.delete_quota(id).map_err(api)?;
        self.guardian.reload().map_err(api)?;
        Ok(())
    }

    pub(super) async fn time_requests_api(
        &self,
        query: TimeRequestQuery,
    ) -> Result<Vec<TimeRequestView>, ApiError> {
        let status = match query.status.as_deref() {
            None | Some("") | Some("pending") => Some("pending"),
            Some("all") => None,
            Some("approved") => Some("approved"),
            Some("denied") => Some("denied"),
            Some(other) => {
                return Err(ApiError::Invalid(format!(
                    "invalid status `{other}` (pending, approved, denied, all)"
                )));
            }
        };
        Ok(self
            .store
            .time_requests(status)
            .map_err(api)?
            .iter()
            .map(time_request_view)
            .collect())
    }

    pub(super) async fn decide_time_request_api(
        &self,
        id: i64,
        approve: bool,
    ) -> Result<TimeRequestView, ApiError> {
        let now = unix_now();
        let day = crate::guardian::day_info(now)
            .ok_or_else(|| ApiError::Unavailable("local time unavailable".into()))?;
        let row = self
            .store
            .decide_time_request(id, approve, now, &day.date)
            .map_err(api)?;
        self.guardian
            .notify_request(&row, "time_request_decided", Some(approve));
        Ok(time_request_view(&row))
    }

    pub(super) async fn create_time_request_api(
        &self,
        client_ip: String,
        new: NewTimeRequest,
    ) -> Result<TimeRequestView, ApiError> {
        let ip: IpAddr = client_ip
            .parse()
            .map_err(|_| ApiError::Invalid("invalid client address".into()))?;
        // A device can only ask for itself, and only if it is a configured
        // client (otherwise quotas cannot apply to it either).
        let client = self
            .store
            .client_by_ip(ip)
            .map_err(api)?
            .ok_or(ApiError::NotFound)?;
        let row = self
            .store
            .create_time_request(client.id, &new.category, new.minutes, unix_now())
            .map_err(api)?;
        self.guardian.notify_request(&row, "time_request", None);
        Ok(time_request_view(&row))
    }
}

impl ApiBackend {
    fn guardian_view(&self, household_paused: bool) -> GuardianView {
        GuardianView {
            household_paused,
            alert_categories: self.alert_categories.clone(),
            alert_webhook_configured: self.alert_webhook_configured,
        }
    }
}

fn quota_view(row: &QuotaRow) -> QuotaView {
    QuotaView {
        id: row.id,
        category: row.category.clone(),
        minutes: row.minutes,
        days_mask: row.days_mask,
    }
}

fn time_request_view(row: &TimeRequestRow) -> TimeRequestView {
    TimeRequestView {
        id: row.id,
        client_id: row.client_id,
        client_name: row.client_name.clone(),
        client_ip: row.client_ip.clone(),
        category: row.category.clone(),
        minutes: row.minutes,
        status: row.status.clone(),
        created_unix: row.created_unix,
        decided_unix: row.decided_unix,
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}
