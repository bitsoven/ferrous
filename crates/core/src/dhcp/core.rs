//! Pure DHCPv4 state machine: DISCOVER/OFFER, REQUEST/ACK/NAK, RELEASE,
//! DECLINE and INFORM over an in-memory lease book. No sockets here, so every
//! rule is unit-testable with an injected clock.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use dhcproto::v4::{Message, MessageType};

use super::settings::{DECLINE_COOLDOWN_SECS, DhcpSettings};
use super::wire::{
    ReplyKind, client_mac, decode_request, encode_reply, flag_broadcast, requested_hostname,
    requested_ip, server_identifier,
};
use crate::state::{DhcpLeaseRow, DhcpStaticLeaseRow};

/// Upper bound on concurrently remembered decline marks; the oldest entry is
/// evicted when a hostile or large network pushes past the cap.
const MAX_DECLINED: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReplyTarget {
    /// Relay agent on port 67.
    Relay(Ipv4Addr),
    /// Client unicast address on port 68.
    Unicast(Ipv4Addr),
    /// Limited broadcast 255.255.255.255:68.
    Broadcast,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DhcpReply {
    pub bytes: Vec<u8>,
    pub target: ReplyTarget,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LeaseChange {
    Upsert(DhcpLeaseRow),
    DeleteMac(String),
    Decline { ip: Ipv4Addr, at: i64 },
}

#[derive(Debug, Default)]
pub(crate) struct HandleOutcome {
    pub reply: Option<DhcpReply>,
    pub change: Option<LeaseChange>,
}

pub(crate) struct DhcpCore {
    pub settings: DhcpSettings,
    pub server_id: Ipv4Addr,
    pub leases: Vec<DhcpLeaseRow>,
    pub static_leases: Vec<DhcpStaticLeaseRow>,
    /// Declined addresses with the time they were reported.
    pub declined: Vec<(Ipv4Addr, i64)>,
}

impl DhcpCore {
    pub(crate) fn new(
        settings: DhcpSettings,
        server_id: Ipv4Addr,
        leases: Vec<DhcpLeaseRow>,
        static_leases: Vec<DhcpStaticLeaseRow>,
        declined: Vec<(Ipv4Addr, i64)>,
    ) -> Self {
        Self {
            settings,
            server_id,
            leases,
            static_leases,
            declined,
        }
    }

    /// Drops expired dynamic leases and expired decline marks from memory.
    pub(crate) fn prune(&mut self, now: i64) {
        self.leases.retain(|lease| {
            lease.is_static || lease.expires_unix.is_none_or(|expires| expires > now)
        });
        self.declined
            .retain(|(_, at)| now.saturating_sub(*at) < DECLINE_COOLDOWN_SECS);
    }

    /// Handles one client datagram (or anything else); `None` replies mean the
    /// packet was dropped or handled silently (RELEASE/DECLINE/malformed).
    pub(crate) fn handle(&mut self, bytes: &[u8], src: SocketAddr, now: i64) -> HandleOutcome {
        let Some(request) = decode_request(bytes) else {
            return HandleOutcome::default();
        };
        let Some(mac) = client_mac(&request) else {
            return HandleOutcome::default();
        };
        let Some(message_type) = request.opts().msg_type() else {
            return HandleOutcome::default();
        };
        self.prune(now);
        match message_type {
            MessageType::Discover => self.handle_discover(&request, &mac),
            MessageType::Request => self.handle_request(&request, &mac, now),
            MessageType::Release => self.handle_release(&request, &mac),
            MessageType::Decline => self.handle_decline(&request, &mac, now),
            MessageType::Inform => self.handle_inform(&request, src),
            _ => HandleOutcome::default(),
        }
    }

    fn handle_discover(&self, request: &Message, mac: &str) -> HandleOutcome {
        let Some(ip) = self.select_offer_ip(mac, requested_ip(request)) else {
            log_no_address(mac);
            return HandleOutcome::default();
        };
        let Some(bytes) = encode_reply(
            &self.settings,
            self.server_id,
            request,
            ReplyKind::Offer,
            ip,
        ) else {
            return HandleOutcome::default();
        };
        let target = if !request.giaddr().is_unspecified() {
            ReplyTarget::Relay(request.giaddr())
        } else if !request.ciaddr().is_unspecified() {
            ReplyTarget::Unicast(request.ciaddr())
        } else if flag_broadcast(request) {
            ReplyTarget::Broadcast
        } else {
            ReplyTarget::Unicast(ip)
        };
        HandleOutcome {
            reply: Some(DhcpReply { bytes, target }),
            change: None,
        }
    }

    fn handle_request(&mut self, request: &Message, mac: &str, now: i64) -> HandleOutcome {
        if let Some(server_id) = server_identifier(request)
            && server_id != self.server_id
        {
            // The client selected another server's offer; stay silent.
            return HandleOutcome::default();
        }
        let requested = requested_ip(request)
            .or_else(|| (!request.ciaddr().is_unspecified()).then_some(request.ciaddr()));
        let Some(ip) = requested else {
            return HandleOutcome::default();
        };
        let Some(lease) = self.lease_for_request(mac, ip, requested_hostname(request), now) else {
            return self.nak(request);
        };
        let Some(bytes) = encode_reply(
            &self.settings,
            self.server_id,
            request,
            ReplyKind::AckLease,
            ip,
        ) else {
            return HandleOutcome::default();
        };
        self.leases.retain(|existing| existing.mac != mac);
        let change = LeaseChange::Upsert(lease.clone());
        self.leases.push(lease);
        let target = if !request.giaddr().is_unspecified() {
            ReplyTarget::Relay(request.giaddr())
        } else if !request.ciaddr().is_unspecified() {
            ReplyTarget::Unicast(request.ciaddr())
        } else if flag_broadcast(request) {
            ReplyTarget::Broadcast
        } else {
            ReplyTarget::Unicast(ip)
        };
        HandleOutcome {
            reply: Some(DhcpReply { bytes, target }),
            change: Some(change),
        }
    }

    fn handle_release(&mut self, request: &Message, mac: &str) -> HandleOutcome {
        let ciaddr = request.ciaddr();
        if ciaddr.is_unspecified() {
            return HandleOutcome::default();
        }
        if let Some(server_id) = server_identifier(request)
            && server_id != self.server_id
        {
            return HandleOutcome::default();
        }
        if !self
            .leases
            .iter()
            .any(|lease| lease.mac == mac && lease.ip == ciaddr)
        {
            return HandleOutcome::default();
        }
        self.leases.retain(|lease| lease.mac != mac);
        HandleOutcome {
            reply: None,
            change: Some(LeaseChange::DeleteMac(mac.to_string())),
        }
    }

    fn handle_decline(&mut self, request: &Message, mac: &str, now: i64) -> HandleOutcome {
        if let Some(server_id) = server_identifier(request)
            && server_id != self.server_id
        {
            return HandleOutcome::default();
        }
        let declined = requested_ip(request)
            .or_else(|| (!request.ciaddr().is_unspecified()).then_some(request.ciaddr()));
        let Some(ip) = declined else {
            return HandleOutcome::default();
        };
        let own_static = self
            .static_for_mac(mac)
            .is_some_and(|reservation| reservation.ip == ip);
        let own_lease = self
            .leases
            .iter()
            .any(|lease| lease.mac == mac && lease.ip == ip);
        if !(own_lease || own_static) || (!self.settings.in_range(ip) && !own_static) {
            return HandleOutcome::default();
        }
        self.declined.retain(|(existing, _)| *existing != ip);
        if self.declined.len() >= MAX_DECLINED
            && let Some(oldest) = self
                .declined
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(index, _)| index)
        {
            self.declined.swap_remove(oldest);
        }
        self.declined.push((ip, now));
        self.leases.retain(|lease| lease.ip != ip);
        HandleOutcome {
            reply: None,
            change: Some(LeaseChange::Decline { ip, at: now }),
        }
    }

    fn handle_inform(&self, request: &Message, src: SocketAddr) -> HandleOutcome {
        let fallback = match src.ip() {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
        };
        let client_ip = if request.ciaddr().is_unspecified() {
            fallback
        } else {
            request.ciaddr()
        };
        if client_ip.is_unspecified() {
            return HandleOutcome::default();
        }
        let Some(bytes) = encode_reply(
            &self.settings,
            self.server_id,
            request,
            ReplyKind::AckInform,
            Ipv4Addr::UNSPECIFIED,
        ) else {
            return HandleOutcome::default();
        };
        let target = if !request.giaddr().is_unspecified() {
            ReplyTarget::Relay(request.giaddr())
        } else {
            ReplyTarget::Unicast(client_ip)
        };
        HandleOutcome {
            reply: Some(DhcpReply { bytes, target }),
            change: None,
        }
    }

    fn nak(&self, request: &Message) -> HandleOutcome {
        let target = if !request.giaddr().is_unspecified() {
            ReplyTarget::Relay(request.giaddr())
        } else {
            ReplyTarget::Broadcast
        };
        let Some(bytes) = encode_reply(
            &self.settings,
            self.server_id,
            request,
            ReplyKind::Nak,
            Ipv4Addr::UNSPECIFIED,
        ) else {
            return HandleOutcome::default();
        };
        HandleOutcome {
            reply: Some(DhcpReply { bytes, target }),
            change: None,
        }
    }

    fn select_offer_ip(&self, mac: &str, requested: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
        if let Some(reservation) = self.static_for_mac(mac) {
            return Some(reservation.ip);
        }
        if let Some(lease) = self
            .leases
            .iter()
            .find(|lease| lease.mac == mac && !lease.is_static)
            && self.eligible_dynamic(mac, lease.ip)
        {
            return Some(lease.ip);
        }
        if let Some(ip) = requested
            && self.eligible_dynamic(mac, ip)
        {
            return Some(ip);
        }
        let (Some(start), Some(end)) = (self.settings.range_start, self.settings.range_end) else {
            return None;
        };
        (u32::from(start)..=u32::from(end))
            .map(Ipv4Addr::from)
            .find(|ip| self.eligible_dynamic(mac, *ip))
    }

    fn lease_for_request(
        &self,
        mac: &str,
        ip: Ipv4Addr,
        hostname: Option<String>,
        now: i64,
    ) -> Option<DhcpLeaseRow> {
        let existing_hostname = self
            .leases
            .iter()
            .find(|lease| lease.mac == mac)
            .and_then(|lease| lease.hostname.clone());
        if let Some(reservation) = self.static_for_mac(mac) {
            if reservation.ip != ip {
                return None;
            }
            return Some(DhcpLeaseRow {
                mac: mac.to_string(),
                ip,
                hostname: reservation
                    .hostname
                    .clone()
                    .or(hostname)
                    .or(existing_hostname),
                expires_unix: None,
                is_static: true,
                updated_unix: now,
            });
        }
        if !self.eligible_dynamic(mac, ip) {
            return None;
        }
        Some(DhcpLeaseRow {
            mac: mac.to_string(),
            ip,
            hostname: hostname.or(existing_hostname),
            expires_unix: Some(now + i64::from(self.settings.lease_time_secs)),
            is_static: false,
            updated_unix: now,
        })
    }

    fn eligible_dynamic(&self, mac: &str, ip: Ipv4Addr) -> bool {
        self.settings.in_range(ip)
            && self.settings.gateway != Some(ip)
            && !self.is_declined(ip)
            && !self.reserved_for_other(ip, mac)
            && !self.leased_to_other(ip, mac)
    }

    fn is_declined(&self, ip: Ipv4Addr) -> bool {
        self.declined.iter().any(|(declined, _)| *declined == ip)
    }

    fn reserved_for_other(&self, ip: Ipv4Addr, mac: &str) -> bool {
        self.static_leases
            .iter()
            .any(|reservation| reservation.ip == ip && reservation.mac != mac)
    }

    fn leased_to_other(&self, ip: Ipv4Addr, mac: &str) -> bool {
        self.leases
            .iter()
            .any(|lease| lease.ip == ip && lease.mac != mac)
    }

    fn static_for_mac(&self, mac: &str) -> Option<&DhcpStaticLeaseRow> {
        self.static_leases
            .iter()
            .find(|reservation| reservation.mac == mac)
    }
}

fn log_no_address(mac: &str) {
    tracing::debug!(mac, "dhcp: no available address to offer");
}
