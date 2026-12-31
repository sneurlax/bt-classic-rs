//! Shared core-driven SDP probe discovery tests.
//!
//! A profile declares one [`SdpProbeDescriptor`] (search pattern, requested
//! attributes, maximum response size, and record decoder). `SdpProbe` drives
//! the connect/search/continue/disconnect lifecycle and emits ordinary
//! `L2capAction`s, which are applied with the profile's owner through
//! `PendingActions` and the core's owner routing.

mod support;

use std::collections::VecDeque;

use bt_classic_core::{
    AttributeList, AttributeRange, HostConfig, OwnerId, PendingActions, Psm, PsmPolicy, SdpConfig,
    ServiceRecord, ServiceSet, drive_for, sdp::DiscoveryError, sdp::RecordView, sdp::SdpProbe,
    sdp::SdpProbeDescriptor, sdp::SdpProbeOutcome, sdp_services_from_records,
};
use bt_classic_spp::ServerChannel;
use bt_core::{ConnHandle, Duration, Error, PbFlag, well_known};
use support::stack::Pair;

static RECORD: ServiceRecord = bt_classic_spp::spp_record!(5);
static SERVICES: ServiceSet = sdp_services_from_records![RECORD];

static ATTRIBUTES: &[AttributeRange] = bt_classic_core::sdp_discovery_attributes![];

fn decode_spp(
    attributes: AttributeList<'_>,
    _context: &(),
) -> Result<Option<RecordInfo>, DiscoveryError> {
    let view = RecordView::new(attributes);
    if !view.has_class(well_known::SERIAL_PORT) {
        return Ok(None);
    }
    let Some(channel) = view.rfcomm_channel().and_then(ServerChannel::new) else {
        return Err(DiscoveryError::NotFound);
    };
    Ok(Some(RecordInfo { channel }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RecordInfo {
    channel: ServerChannel,
}

const DESCRIPTOR: SdpProbeDescriptor<RecordInfo> =
    SdpProbeDescriptor::new(&[well_known::SERIAL_PORT], ATTRIBUTES, 512, decode_spp);

fn server_pair() -> Pair {
    let server = HostConfig {
        sdp: SdpConfig {
            services: SERVICES,
            ..SdpConfig::default()
        },
        ..HostConfig::default()
    };
    Pair::with_configs(1024, HostConfig::default(), server)
}

#[test]
fn core_probe_drives_discovery_with_owner_routing() {
    let mut pair = server_pair();
    let handle = pair.handle;
    let now = pair.now;
    const OWNER: OwnerId = OwnerId::new(1);

    let mut probe = SdpProbe::new(DESCRIPTOR);
    probe.start(handle).unwrap();
    let mut pending = PendingActions::new();
    let mut result = None;
    let mut sdp_events = 0usize;

    for _ in 0..128 {
        drive_for(&mut probe, OWNER, &mut pair.a, now, &mut pending).unwrap();
        pair.pump();
        while let Some(routed) = pair.a.poll_routed_event() {
            if routed.event.sdp().is_some() {
                sdp_events += 1;
                assert_eq!(
                    routed.owner,
                    Some(OWNER),
                    "SDP transaction events must be routed to the probe owner"
                );
            }
            if routed.event.sdp().is_some() || probe.is_active() {
                match probe.handle_event(&routed.event).unwrap() {
                    SdpProbeOutcome::Complete { info, .. } => result = Some(info),
                    SdpProbeOutcome::Record { .. } | SdpProbeOutcome::Ignored => {}
                }
            }
        }
        if let Some(info) = result {
            assert_eq!(info.channel, ServerChannel::new(5).unwrap());
            // Let the probe's queued disconnect reach the host.
            drive_for(&mut probe, OWNER, &mut pair.a, now, &mut pending).unwrap();
            pair.pump();
            break;
        }
    }

    let info = result.expect("probe did not complete discovery");
    assert_eq!(info.channel.get(), 5);
    assert!(sdp_events > 0, "no SDP events reached the probe");
    assert!(!probe.is_active());
    assert_eq!(
        pair.a.sdp_owner(handle),
        None,
        "completed discovery must release the owned SDP client"
    );
}

#[test]
fn concurrent_core_probes_queue_one_client_per_link_without_crosstalk() {
    let mut pair = server_pair();
    let handle = pair.handle;
    let now = pair.now;
    const OWNER_A: OwnerId = OwnerId::new(1);
    const OWNER_B: OwnerId = OwnerId::new(2);

    let mut probes = [
        (OWNER_A, SdpProbe::new(DESCRIPTOR), None),
        (OWNER_B, SdpProbe::new(DESCRIPTOR), None),
    ];
    for (_, probe, _) in &mut probes {
        probe.start(handle).unwrap();
    }
    let mut pending = PendingActions::new();

    for _ in 0..256 {
        for (owner, probe, _) in &mut probes {
            drive_for(probe, *owner, &mut pair.a, now, &mut pending).unwrap();
        }
        pair.pump();
        while let Some(routed) = pair.a.poll_routed_event() {
            for (owner, probe, result) in &mut probes {
                if routed.owner.is_some() && routed.owner != Some(*owner) {
                    continue;
                }
                match probe.handle_event(&routed.event) {
                    Ok(SdpProbeOutcome::Complete { info, .. }) => *result = Some(info),
                    Ok(SdpProbeOutcome::Record { .. } | SdpProbeOutcome::Ignored) => {}
                    Err(error) => panic!("probe {owner:?} failed: {error:?}"),
                }
            }
        }
        if probes.iter().all(|(_, _, result)| result.is_some()) {
            for (owner, probe, _) in &mut probes {
                drive_for(probe, *owner, &mut pair.a, now, &mut pending).unwrap();
            }
            pair.pump();
            break;
        }
    }

    for (owner, probe, result) in &mut probes {
        assert!(
            result.is_some(),
            "probe {owner:?} did not complete discovery"
        );
        assert_eq!(result.unwrap().channel.get(), 5);
        assert!(!probe.is_active());
        assert!(pair.a.sdp_owner(handle).is_none() || pair.a.sdp_owner(handle) == Some(*owner));
    }
    assert_eq!(pair.a.sdp_owner(handle), None);
}

#[test]
fn a_probe_can_stop_while_it_waits_for_another_transaction() {
    let mut pair = server_pair();
    let handle = pair.handle;
    let now = pair.now;
    const OWNER_A: OwnerId = OwnerId::new(1);
    const OWNER_B: OwnerId = OwnerId::new(2);

    let mut first = SdpProbe::new(DESCRIPTOR);
    let mut second = SdpProbe::new(DESCRIPTOR);
    let mut pending = PendingActions::new();
    first.start(handle).unwrap();
    second.start(handle).unwrap();
    drive_for(&mut first, OWNER_A, &mut pair.a, now, &mut pending).unwrap();
    drive_for(&mut second, OWNER_B, &mut pair.a, now, &mut pending).unwrap();
    assert!(!pending.is_empty(), "the second connect must be deferred");

    second.abort(handle);
    let mut result = None;
    for _ in 0..16 {
        drive_for(&mut second, OWNER_B, &mut pair.a, now, &mut pending).unwrap();
        drive_for(&mut first, OWNER_A, &mut pair.a, now, &mut pending).unwrap();
        pair.pump();
        while let Some(routed) = pair.a.poll_routed_event() {
            if routed.is_for(OWNER_B) {
                let outcome = second.handle_event(&routed.event);
                assert!(matches!(outcome, Ok(SdpProbeOutcome::Ignored)));
            }
            if routed.is_for(OWNER_A)
                && let Ok(SdpProbeOutcome::Complete { info, .. }) =
                    first.handle_event(&routed.event)
            {
                result = Some(info);
            }
        }
    }
    assert!(result.is_some(), "the first probe must finish");
    assert_eq!(pair.a.sdp_owner(handle), None);
}

/// A packet on its way, with whether it comes from the client.
type InFlight = (bool, (ConnHandle, PbFlag, Vec<u8>));

/// Delivers one packet, hands out the events, and applies the actions.
///
/// Returns whether anything is left to deliver.
fn step(
    pair: &mut Pair,
    air: &mut VecDeque<InFlight>,
    probe: &mut SdpProbe<RecordInfo>,
    pending: &mut PendingActions,
    result: &mut Option<Result<RecordInfo, DiscoveryError>>,
) -> bool {
    if let Some((from_a, packet)) = air.pop_front() {
        pair.deliver(from_a, packet);
    }
    while let Some(routed) = pair.a.poll_routed_event() {
        match probe.handle_event(&routed.event) {
            Ok(SdpProbeOutcome::Complete { info, .. }) => *result = Some(Ok(info)),
            Ok(SdpProbeOutcome::Record { .. } | SdpProbeOutcome::Ignored) => {}
            Err(error) => *result = Some(Err(error)),
        }
    }
    drive_for(probe, OwnerId::new(1), &mut pair.a, pair.now, pending).unwrap();
    for from_a in [true, false] {
        while let Some(packet) = pair.poll_pdu(from_a) {
            air.push_back((from_a, packet));
        }
    }
    !air.is_empty()
}

const LOOP_BOUND: usize = 10_000;

fn settle_steps(
    pair: &mut Pair,
    air: &mut VecDeque<InFlight>,
    probe: &mut SdpProbe<RecordInfo>,
    pending: &mut PendingActions,
    result: &mut Option<Result<RecordInfo, DiscoveryError>>,
) {
    let mut settled = false;
    for _ in 0..LOOP_BOUND {
        if !step(pair, air, probe, pending, result) {
            settled = true;
            break;
        }
    }
    assert!(settled, "SDP probe step loop did not settle");
}

/// Starts and stops a probe four times, at any four points of the first packets.
/// A probe that was stopped has to leave the SDP client free, and the next search
/// has to work.
#[test]
fn a_probe_can_stop_and_restart_at_any_point_of_a_discovery() {
    const PACKETS: usize = 12;
    let points = (0..PACKETS).flat_map(|a| {
        (a..PACKETS).flat_map(move |b| {
            (b..PACKETS).flat_map(move |c| (c..PACKETS).map(move |d| [a, b, c, d]))
        })
    });
    for (points, stop) in points.flat_map(|points| [(points, false), (points, true)]) {
        let mut pair = server_pair();
        let handle = pair.handle;
        let mut air = VecDeque::new();
        let mut probe = SdpProbe::new(DESCRIPTOR);
        let mut pending = PendingActions::new();
        let mut result = None;

        for packet in 0..PACKETS {
            for _ in points.iter().filter(|point| **point == packet) {
                if probe.is_active() {
                    probe.abort(handle);
                } else {
                    result = None;
                    probe.start(handle).unwrap();
                }
            }
            step(&mut pair, &mut air, &mut probe, &mut pending, &mut result);
        }
        if stop {
            probe.abort(handle);
            settle_steps(&mut pair, &mut air, &mut probe, &mut pending, &mut result);
            assert_eq!(pair.a.sdp_owner(handle), None, "stopped after {points:?}");
        }
        if stop || !probe.is_active() {
            result = None;
            probe.start(handle).unwrap();
        }
        settle_steps(&mut pair, &mut air, &mut probe, &mut pending, &mut result);

        assert_eq!(
            result.map(|result| result.map(|info| info.channel.get())),
            Some(Ok(5)),
            "{points:?}, stopped: {stop}"
        );
        assert_eq!(
            pair.a.sdp_owner(handle),
            None,
            "{points:?}, stopped: {stop}"
        );
    }
}

/// A probe is started and stopped twice before the peer answers. The second
/// request waits behind the first one, which the peer refuses.
#[test]
fn a_refusal_ends_every_stopped_search() {
    let mut pair = server_pair();
    let handle = pair.handle;
    let mut air = VecDeque::new();
    let mut probe = SdpProbe::new(DESCRIPTOR);
    let mut pending = PendingActions::new();
    let mut result = None;

    probe.start(handle).unwrap();
    step(&mut pair, &mut air, &mut probe, &mut pending, &mut result);
    let (_, (link, pb, request)) = air.pop_front().unwrap();
    assert_eq!(request[2..5], [1, 0, 0x02], "an L2CAP connection request");
    probe.abort(handle);
    probe.start(handle).unwrap();
    step(&mut pair, &mut air, &mut probe, &mut pending, &mut result);
    probe.abort(handle);

    let (identifier, cid) = (request[5], [request[10], request[11]]);
    let mut refusal = vec![12, 0, 1, 0, 0x03, identifier, 8, 0, 0, 0];
    refusal.extend(cid);
    refusal.extend([0x04, 0, 0, 0]);
    air.push_back((false, (link, pb, refusal)));
    settle_steps(&mut pair, &mut air, &mut probe, &mut pending, &mut result);
    assert_eq!(pair.a.sdp_owner(handle), None);
}

/// The channel table is full, so the first search gets no channel and no event
/// that says so. The next one works once there is room again.
#[test]
fn a_probe_can_restart_after_its_connect_failed() {
    let mut pair = server_pair();
    let (handle, now) = (pair.handle, pair.now);
    let psm = Psm::new(0x1001).unwrap();
    pair.b.register_psm(psm, PsmPolicy::accepting(672)).unwrap();
    let mut channels = Vec::new();
    for _ in 0..LOOP_BOUND {
        let Ok(cid) = pair.a.l2cap_connect(now, handle, psm) else {
            break;
        };
        channels.push(cid);
        pair.pump();
    }

    let mut air = VecDeque::new();
    let mut probe = SdpProbe::new(DESCRIPTOR);
    let mut pending = PendingActions::new();
    probe.start(handle).unwrap();
    assert_eq!(
        drive_for(&mut probe, OwnerId::new(1), &mut pair.a, now, &mut pending),
        Err(Error::NoResources)
    );
    probe.abort(handle);
    for cid in channels {
        pair.a.l2cap_disconnect(cid).unwrap();
        pair.pump();
    }

    let mut result = None;
    probe.start(handle).unwrap();
    settle_steps(&mut pair, &mut air, &mut probe, &mut pending, &mut result);
    assert!(matches!(result, Some(Ok(info)) if info.channel.get() == 5));
}

#[test]
fn core_probe_reports_a_transaction_timeout_and_releases_the_channel() {
    let mut pair = server_pair();
    let handle = pair.handle;
    let now = pair.now;
    const OWNER: OwnerId = OwnerId::new(7);

    let mut probe = SdpProbe::new(DESCRIPTOR);
    probe.start(handle).unwrap();
    let mut pending = PendingActions::new();

    // Drive connect and let the peer open the SDP channel.
    drive_for(&mut probe, OWNER, &mut pair.a, now, &mut pending).unwrap();
    pair.pump();
    while let Some(routed) = pair.a.poll_routed_event() {
        let _ = probe.handle_event(&routed.event);
    }
    // The opened event queued the search; apply it without delivering it to
    // the server so the response never arrives.
    drive_for(&mut probe, OWNER, &mut pair.a, now, &mut pending).unwrap();
    assert!(probe.owns_transaction(handle));

    let timeout = Duration::from_micros(SdpConfig::default().response_timeout.as_micros() + 1_000);
    let after_timeout = now.wrapping_add(timeout);
    pair.a.handle_timeout(after_timeout);
    let mut timed_out = false;
    while let Some(routed) = pair.a.poll_routed_event() {
        if let Err(error) = probe.handle_event(&routed.event) {
            assert_eq!(
                error,
                DiscoveryError::Sdp(bt_classic_core::SdpError::Timeout)
            );
            timed_out = true;
        }
    }
    assert!(timed_out, "probe did not observe the SDP timeout");
    assert!(!probe.is_active());

    drive_for(&mut probe, OWNER, &mut pair.a, after_timeout, &mut pending).unwrap();
    pair.pump();
    while let Some(routed) = pair.a.poll_routed_event() {
        let _ = probe.handle_event(&routed.event);
    }
    assert_eq!(pair.a.sdp_owner(handle), None);
}
