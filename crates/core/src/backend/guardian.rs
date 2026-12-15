//! Guardian-mode API methods: pauses, quotas and the time-request flow.

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use ferrous_api::{
    ApiError, ClientView, GuardianPatch, GuardianView, NewQuota, NewTimeRequest, PauseRequest,
    QuotaPatch, QuotaView, TimeRequestQuery, TimeRequestView, validate_pause_minutes,
};

use super::{ApiBackend, api, views::client_view};
use crate::guardian::effective_pause;
use crate::guardian_store::{QuotaRow, TimeRequestRow};

impl ApiBackend {
    pub(super) async fn guardian_api(&self) -> Result<GuardianView, ApiError> {
        let paused = self.store.household_paused().map_err(api)?;
        let until = self.store.household_paused_until().map_err(api)?;
        Ok(self.guardian_view(paused, until, self.effective_alert_categories()))
    }

    pub(super) async fn set_guardian_api(
        &self,
        patch: GuardianPatch,
    ) -> Result<GuardianView, ApiError> {
        self.store
            .set_household_paused(patch.household_paused)
            .map_err(api)?;
        self.guardian.reload().map_err(api)?;
        Ok(self.guardian_view(
            patch.household_paused,
            None,
            self.effective_alert_categories(),
        ))
    }

    pub(super) async fn pause_guardian_api(
        &self,
        pause: PauseRequest,
    ) -> Result<GuardianView, ApiError> {
        validate_pause_minutes(pause.minutes)?;
        let until = unix_now().saturating_add(i64::from(pause.minutes) * 60);
        self.store.set_household_paused_until(until).map_err(api)?;
        self.guardian.reload().map_err(api)?;
        Ok(self.guardian_view(true, Some(until), self.effective_alert_categories()))
    }

    pub(super) async fn resume_guardian_api(&self) -> Result<GuardianView, ApiError> {
        self.store.set_household_paused(false).map_err(api)?;
        self.guardian.reload().map_err(api)?;
        Ok(self.guardian_view(false, None, self.effective_alert_categories()))
    }

    pub(super) async fn pause_client_api(
        &self,
        id: i64,
        pause: PauseRequest,
    ) -> Result<ClientView, ApiError> {
        validate_pause_minutes(pause.minutes)?;
        let until = unix_now().saturating_add(i64::from(pause.minutes) * 60);
        self.store.pause_client_until(id, until).map_err(api)?;
        self.guardian.reload().map_err(api)?;
        self.client_view_by_id(id).await
    }

    pub(super) async fn resume_client_api(&self, id: i64) -> Result<ClientView, ApiError> {
        self.store.resume_client(id).map_err(api)?;
        self.guardian.reload().map_err(api)?;
        self.client_view_by_id(id).await
    }

    async fn client_view_by_id(&self, id: i64) -> Result<ClientView, ApiError> {
        let row = self
            .store
            .client(id)
            .map_err(api)?
            .ok_or(ApiError::NotFound)?;
        let quotas = self.store.quotas().map_err(api)?;
        Ok(client_view(&row, &quotas, unix_now()))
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
            .time_requests_limited(status, query.limit)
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
    fn guardian_view(
        &self,
        paused: bool,
        until: Option<i64>,
        alert_categories: Vec<String>,
    ) -> GuardianView {
        let (household_paused, household_paused_until_unix) =
            effective_pause(paused, until, unix_now());
        GuardianView {
            household_paused,
            household_paused_until_unix,
            alert_categories,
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
