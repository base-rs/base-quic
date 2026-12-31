// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! quinn's client sends on streams it opens to base-quic's server, which reads them as soon as it can, giving quinn more of its windows as it reads.

mod support;

use base_quic::endpoint::AddressValidation;
use base_quic::stream::StreamId;
use base_quic::transport_parameters::TransportParameters;
use base_quic::wire::RandomSource;
use base_quic_simulator::{
    Credentials, LinkConfiguration, MILLION, Quinn, Random, Server, StreamRecord,
};
use std::collections::BTreeMap;
use std::time::Duration;
use support::*;

const HANDSHAKE: Duration = Duration::from_secs(5);

/// Windows of 16 KiB for each stream and 64 KiB for the connection, far smaller than what quinn sends.
fn streaming() -> TransportParameters {
    TransportParameters {
        max_idle_timeout: 30_000,
        initial_max_data: 64 * 1024,
        initial_max_stream_data_bidi_remote: 16 * 1024,
        initial_max_stream_data_uni: 16 * 1024,
        initial_max_streams_bidi: 4,
        initial_max_streams_uni: 4,
        ..TransportParameters::default()
    }
}

fn streaming_server(credentials: &Credentials, random: &mut Random) -> Server {
    Server::new(
        credentials.acceptor(),
        streaming(),
        AddressValidation::Never,
        random.fork(),
    )
    .unwrap()
}

/// `size` bytes from `random`.
fn bytes(random: &mut Random, size: usize) -> Vec<u8> {
    let mut bytes = vec![0; size];
    random.fill(&mut bytes);
    bytes
}

/// Has quinn open a stream of each kind, and two more, sending 256 KiB, 100 KiB, 10 bytes and none, ending each; returns what the server should read of them.
fn send(quinn: &mut Quinn, random: &mut Random) -> BTreeMap<StreamId, Vec<u8>> {
    let mut sent = BTreeMap::new();
    for (bidirectional, size) in [
        (false, 256 * 1024),
        (true, 100 * 1024),
        (false, 10),
        (false, 0),
    ] {
        let data = bytes(random, size);
        let stream = quinn.connections[0]
            .send_on(bidirectional, data.clone())
            .unwrap();
        sent.insert(StreamId::new(u64::from(stream)).unwrap(), data);
    }
    sent
}

#[test]
fn quinn_sends_more_than_our_windows_on_the_streams_it_opens() {
    let (mut simulation, credentials, mut random) =
        simulation(11, 1, LinkConfiguration::delayed(Duration::from_millis(10)));
    let mut client = quinn_client(&credentials, &mut random);
    let mut server = streaming_server(&credentials, &mut random);
    let time = simulation
        .run(&mut [&mut server, &mut client], HANDSHAKE)
        .unwrap();
    assert!(client.connections[0].is_connected());
    let sent = send(&mut client, &mut random);
    let end = simulation
        .run(
            &mut [&mut server, &mut client],
            time + Duration::from_secs(10),
        )
        .unwrap();
    assert!(client.connections[0].has_written_everything());
    let expected: BTreeMap<_, _> = sent
        .iter()
        .map(|(&stream, data)| ((0, stream), StreamRecord::of(data)))
        .collect();
    assert_eq!(server.read, expected);
    assert!(client.connections[0].lost().is_none());
    // 356 KiB through windows of 64 KiB, over 20 ms round trips: at least five of them.
    assert!(end - time >= Duration::from_millis(100), "{:?}", end - time);
}

#[test]
fn quinn_resets_a_stream_our_window_holds_back() {
    let (mut simulation, credentials, mut random) =
        simulation(12, 1, LinkConfiguration::delayed(Duration::from_millis(10)));
    let mut client = quinn_client(&credentials, &mut random);
    let mut server = streaming_server(&credentials, &mut random);
    let time = simulation
        .run(&mut [&mut server, &mut client], HANDSHAKE)
        .unwrap();
    let data = bytes(&mut random, 100 * 1024);
    let reset = client.connections[0].send_on(false, data.clone()).unwrap();
    let ended = client.connections[0]
        .send_on(true, data[..1000].to_vec())
        .unwrap();
    // The peer's limit on streams of each kind holds back a fifth.
    for _ in 0..3 {
        client.connections[0].send_on(true, Vec::new()).unwrap();
    }
    assert_eq!(client.connections[0].send_on(true, Vec::new()), None);
    let time = simulation
        .run(
            &mut [&mut server, &mut client],
            time + Duration::from_millis(50),
        )
        .unwrap();
    client.connections[0].reset(reset, 7);
    simulation
        .run(
            &mut [&mut server, &mut client],
            time + Duration::from_secs(1),
        )
        .unwrap();
    let record = server.read[&(0, StreamId::new(u64::from(reset)).unwrap())];
    assert_eq!(record.reset, Some(7));
    assert!(!record.fin);
    assert!(
        record.size >= 16 * 1024 && record.size < data.len() as u64,
        "{record:?}"
    );
    assert_eq!(
        server.read[&(0, StreamId::new(u64::from(ended)).unwrap())],
        StreamRecord::of(&data[..1000])
    );
    assert!(client.connections[0].lost().is_none());
}

/// Whether what the server read of each stream is the start of what was sent, all of it with its end once it read the end.
fn read_well(server: &Server, sent: &BTreeMap<StreamId, Vec<u8>>) -> bool {
    server.read.iter().all(|(&(serial, stream), record)| {
        let data = &sent[&stream];
        let mut prefix = StreamRecord::of(&data[..record.size as usize]);
        prefix.fin = record.fin;
        serial == 0 && *record == prefix && (!record.fin || record.size == data.len() as u64)
    })
}

/// Runs quinn's client sending to base-quic's server from each of 32 seeds, its handshake over links of 10 ms, and its transfer over links of `configuration` from then on, returning in how many the server read every stream to its end. The handshake goes first over links that lose and reorder nothing, since nothing of the server's is sent again yet, so that these runs show the streams and their windows, not the handshake.
fn runs(configuration: LinkConfiguration) -> usize {
    let mut completed_count = 0;
    for seed in 0..32 {
        let (mut simulation, credentials, mut random) = simulation(
            seed,
            1,
            LinkConfiguration::delayed(Duration::from_millis(10)),
        );
        let mut client = quinn_client(&credentials, &mut random);
        let mut server = streaming_server(&credentials, &mut random);
        let time = simulation
            .run(&mut [&mut server, &mut client], HANDSHAKE)
            .unwrap();
        assert!(client.connections[0].is_connected(), "seed {seed}");
        simulation.network.set_link(0, 1, configuration);
        simulation.network.set_link(1, 0, configuration);
        let sent = send(&mut client, &mut random);
        simulation
            .run(
                &mut [&mut server, &mut client],
                time + Duration::from_secs(20),
            )
            .unwrap();
        assert!(read_well(&server, &sent), "seed {seed}: {:?}", server.read);
        completed_count += usize::from(
            server.read.len() == sent.len() && server.read.values().all(|record| record.fin),
        );
    }
    eprintln!("{completed_count} of 32 transfers completed over {configuration:?}");
    completed_count
}

#[test]
fn every_transfer_completes_when_datagrams_are_reordered() {
    let completed_count = runs(LinkConfiguration {
        jitter: Duration::from_millis(5),
        reordering_per_million: MILLION / 5,
        reordering_delay: Duration::from_millis(15),
        ..LinkConfiguration::delayed(Duration::from_millis(10))
    });
    assert_eq!(completed_count, 32);
}

#[test]
fn transfers_end_as_they_may_when_datagrams_are_lost() {
    // Nothing of the server's is sent again yet, its windows' limits among it: quinn sends its own data again, but waits for a limit that was lost. The seeds are fixed, so which complete is too: the counts are the figures recorded, asserted so that a change to them shows, not criteria.
    for (loss_per_million, expected) in [(MILLION / 100, 28), (MILLION / 20, 11)] {
        let completed_count = runs(LinkConfiguration {
            loss_per_million,
            ..LinkConfiguration::delayed(Duration::from_millis(10))
        });
        assert_eq!(completed_count, expected);
    }
}
