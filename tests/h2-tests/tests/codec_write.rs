use h2_support::prelude::*;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::ReadBuf;

#[tokio::test]
async fn write_continuation_frames() {
    // An invalid dependency ID results in a stream level error. The hpack
    // payload should still be decoded.
    h2_support::trace_init!();
    let (io, mut srv) = mock::new();

    let large = build_large_headers();

    // Build the large request frame
    let frame = large.iter().fold(
        frames::headers(1).request("GET", "https://http2.akamai.com/"),
        |frame, &(name, ref value)| frame.field(name, &value[..]),
    );

    let srv = async move {
        let settings = srv.assert_client_handshake().await;
        assert_default_settings!(settings);
        srv.recv_frame(frame.eos()).await;
        srv.send_frame(frames::headers(1).response(204).eos()).await;
    };

    let client = async move {
        let (mut client, mut conn) = client::handshake(io).await.expect("handshake");

        let mut request = Request::builder();
        request = request.uri("https://http2.akamai.com/");

        for &(name, ref value) in &large {
            request = request.header(name, &value[..]);
        }

        let request = request.body(()).unwrap();

        let req = async {
            let res = client
                .send_request(request, true)
                .expect("send_request1")
                .0
                .await;
            let response = res.unwrap();
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
        };

        conn.drive(req).await;
        conn.await.unwrap();
    };

    join(srv, client).await;
}

#[tokio::test]
async fn client_header_encoding_policy_selects_literal_bytes() {
    // "a", "en" and "x" tie, "feedbeef" shrinks, and "@" expands.
    // The second x value is sensitive and must keep its never-indexed prefix.
    let default = b"\x82\x87\x41\x81\x1f\x84\x5b\x82\x2d\x5f\
                    \x40\x81\xf3\x86\x94\xa5\x92\x32\x96\x5f\x1f\x2f\x82\xff\xd7\
                    \x40\x86\x94\xa5\x92\x32\x96\x5f\x00";
    let compact = b"\x82\x87\x41\x01a\x84\x5b\x02en\
                    \x40\x01x\x86\x94\xa5\x92\x32\x96\x5f\x1f\x2f\x01@\
                    \x40\x86\x94\xa5\x92\x32\x96\x5f\x00";
    let limited = b"\x82\x87\x41\x81\x1f\x04\x81\x63\x5b\x82\x2d\x5f\
                    \x40\x81\xf3\x86\x94\xa5\x92\x32\x96\x5f\x1f\x2f\x82\xff\xd7\
                    \x40\x86\x94\xa5\x92\x32\x96\x5f\x80";

    let mut compact_builder = client::Builder::new();
    compact_builder.header_encoding_policy(client::HeaderEncodingPolicy::compact());
    let mut limited_builder = client::Builder::new();
    limited_builder.header_encoding_policy(client::HeaderEncodingPolicy::limited_indexing());
    for (builder, block) in [
        (client::Builder::new(), &default[..]),
        (compact_builder, &compact[..]),
        (limited_builder, &limited[..]),
    ] {
        let io = mock_io::Builder::new()
            .handshake()
            .write(frames::SETTINGS_ACK)
            .write(&[0, 0, block.len() as u8, 1, 5, 0, 0, 0, 1])
            .write(block)
            .read(&[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88])
            .build();
        let (mut client, mut conn) = builder.handshake::<_, Bytes>(io).await.unwrap();
        let mut sensitive = http::HeaderValue::from_static("@");
        sensitive.set_sensitive(true);
        let request = Request::get("https://a/")
            .header("content-language", "en")
            .header("x", "feedbeef")
            .header("x", sensitive)
            .header("feedbeef", "")
            .body(())
            .unwrap();
        let (response, _) = client.send_request(request, true).unwrap();
        conn.drive(response).await.unwrap();
    }
}

#[tokio::test]
async fn client_settings_header_table_size() {
    // A server sets the SETTINGS_HEADER_TABLE_SIZE to 0, test that the
    // client doesn't send indexed headers.
    h2_support::trace_init!();

    let io = mock_io::Builder::new()
        // Read SETTINGS_HEADER_TABLE_SIZE = 0
        .handshake_read_settings(&[
            0, 0, 6, // len
            4, // type
            0, // flags
            0, 0, 0, 0, // stream id
            0, 0x1, // id = SETTINGS_HEADER_TABLE_SIZE
            0, 0, 0, 0, // value = 0
        ])
        .write(frames::SETTINGS_ACK)
        // Write GET / (1st, applies the new table size immediately)
        .write(&[
            0, 0, 0x11, 1, 5, 0, 0, 0, 1, 0x20, 0x82, 0x87, 0x1, 0x8B, 0x9D, 0x29, 0xAC, 0x4B,
            0x8F, 0xA8, 0xE9, 0x19, 0x97, 0x21, 0xE9, 0x84,
        ])
        // Read response
        .read(&[0, 0, 1, 1, 5, 0, 0, 0, 1, 137])
        // Write GET / (2nd, doesn't use indexed headers)
        // - Sends :authority as literal instead of indexed
        .write(&[
            0, 0, 0x10, 1, 5, 0, 0, 0, 3, 0x82, 0x87, 0x1, 0x8B, 0x9D, 0x29, 0xAC, 0x4B, 0x8F,
            0xA8, 0xE9, 0x19, 0x97, 0x21, 0xE9, 0x84,
        ])
        .read(&[0, 0, 1, 1, 5, 0, 0, 0, 3, 137])
        .build();

    let (mut client, mut conn) = client::handshake(io).await.expect("handshake");

    let req1 = client.get("https://http2.akamai.com");
    conn.drive(req1).await.expect("req1");

    let req2 = client.get("https://http2.akamai.com");
    conn.drive(req2).await.expect("req1");
}

#[tokio::test]
async fn client_settings_repeated_header_table_size() {
    // A SETTINGS frame lowers the table size to 0 and restores 4096. The next
    // header block must signal the lowest and then the final size.
    h2_support::trace_init!();

    let io = mock_io::Builder::new()
        .handshake_read_settings(&[
            0, 0, 12, // len
            4,  // type
            0,  // flags
            0, 0, 0, 0, // stream id
            0, 0x1, // id = SETTINGS_HEADER_TABLE_SIZE
            0, 0, 0, 0, // value = 0
            0, 0x1, // id = SETTINGS_HEADER_TABLE_SIZE
            0, 0, 0x10, 0, // value = 4096
        ])
        .write(frames::SETTINGS_ACK)
        // Write GET / with size updates 0 and 4096, indexing :authority
        .write(&[
            0, 0, 0x14, 1, 5, 0, 0, 0, 1, 0x20, 0x3f, 0xe1, 0x1f, 0x82, 0x87, 0x41, 0x8B, 0x9D,
            0x29, 0xAC, 0x4B, 0x8F, 0xA8, 0xE9, 0x19, 0x97, 0x21, 0xE9, 0x84,
        ])
        .read(&[0, 0, 1, 1, 5, 0, 0, 0, 1, 137])
        // Write GET / using the indexed :authority
        .write(&[0, 0, 4, 1, 5, 0, 0, 0, 3, 0x82, 0x87, 0xbe, 0x84])
        .read(&[0, 0, 1, 1, 5, 0, 0, 0, 3, 137])
        .build();

    let (mut client, mut conn) = client::handshake(io).await.expect("handshake");

    let req1 = client.get("https://http2.akamai.com");
    conn.drive(req1).await.expect("req1");

    let req2 = client.get("https://http2.akamai.com");
    conn.drive(req2).await.expect("req2");
}

#[tokio::test]
async fn unchanged_table_size_follows_both_acks_under_backpressure() {
    let (io, mut peer) = mock::new();
    let writes = Arc::new(Mutex::new(Vec::new()));
    let io = WriteLog {
        inner: io,
        writes: writes.clone(),
        vectored: false,
    };
    let policy = client::HeaderEncodingPolicy::default().signal_unchanged_table_size(true);
    let (mut client, mut conn) = client::Builder::new()
        .header_encoding_policy(policy)
        .header_table_size(4096)
        .one_frame_per_write(true)
        .handshake::<_, Bytes>(io)
        .await
        .unwrap();

    conn.drive(peer.assert_client_handshake()).await;
    writes.lock().unwrap().clear();
    let uri = "https://a/";
    let _first = client.get(uri);
    conn.drive(peer.recv_frame(frames::headers(1).request("GET", uri).eos()))
        .await;
    // The ACK of our own table setting did not trigger an update.
    assert_eq!(
        &writes.lock().unwrap().concat()[9..],
        b"\x82\x87\x41\x81\x1f\x84"
    );
    writes.lock().unwrap().clear();

    for _ in 0..2 {
        peer.send_frame(frames::settings().header_table_size(4096))
            .await;
    }
    let _second = client.get(uri);
    let _third = client.get(uri);
    // Stall partway through the first ACK, with the second still pending.
    conn.drive(peer.buffer_bytes(4)).await;
    peer.unbounded_bytes().await;
    conn.drive(async {
        peer.recv_frame(frames::settings_ack()).await;
        peer.recv_frame(frames::settings_ack()).await;
        for id in [3, 5] {
            peer.recv_frame(frames::headers(id).request("GET", uri).eos())
                .await;
        }
    })
    .await;
    let bytes = writes.lock().unwrap().concat();
    assert_eq!(
        bytes,
        [
            frames::SETTINGS_ACK,
            frames::SETTINGS_ACK,
            &[0, 0, 7, 1, 5, 0, 0, 0, 3],
            b"\x3f\xe1\x1f\x82\x87\xbe\x84",
            &[0, 0, 4, 1, 5, 0, 0, 0, 5],
            b"\x82\x87\xbe\x84",
        ]
        .concat()
    );
}

#[tokio::test]
async fn server_ignores_unchanged_table_size() {
    let io = mock_io::Builder::new()
        .read(MAGIC_PREFACE)
        .read(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 1, 0, 0, 16, 0])
        .write(frames::SETTINGS)
        .write(frames::SETTINGS_ACK)
        .read(frames::SETTINGS_ACK)
        .read(&[
            0, 0, 6, 1, 5, 0, 0, 0, 1, 0x82, 0x87, 0x41, 0x81, 0x1f, 0x84,
        ])
        .write(&[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88])
        .build();

    let mut server = server::handshake(io).await.unwrap();
    let (_, mut stream) = server.accept().await.unwrap().unwrap();
    stream.send_response(Response::new(()), true).unwrap();
    assert!(server.accept().await.is_none());
}

#[tokio::test]
async fn server_settings_header_table_size() {
    // A client sets the SETTINGS_HEADER_TABLE_SIZE to 0, test that the
    // server doesn't send indexed headers.
    h2_support::trace_init!();

    let io = mock_io::Builder::new()
        .read(MAGIC_PREFACE)
        // Read SETTINGS_HEADER_TABLE_SIZE = 0
        .read(&[
            0, 0, 6, // len
            4, // type
            0, // flags
            0, 0, 0, 0, // stream id
            0, 0x1, // id = SETTINGS_HEADER_TABLE_SIZE
            0, 0, 0, 0, // value = 0
        ])
        .write(frames::SETTINGS)
        .write(frames::SETTINGS_ACK)
        .read(frames::SETTINGS_ACK)
        // Write GET /
        .read(&[
            0, 0, 0x10, 1, 5, 0, 0, 0, 1, 0x82, 0x87, 0x41, 0x8B, 0x9D, 0x29, 0xAC, 0x4B, 0x8F,
            0xA8, 0xE9, 0x19, 0x97, 0x21, 0xE9, 0x84,
        ])
        // Read response
        //.write(&[0, 0, 6, 1, 5, 0, 0, 0, 1, 136, 64, 129, 31, 129, 143])
        .write(&[0, 0, 7, 1, 5, 0, 0, 0, 1, 32, 136, 0, 129, 31, 129, 143])
        .build();

    let mut srv = server::handshake(io).await.expect("handshake");

    let (_req, mut stream) = srv.accept().await.unwrap().unwrap();

    let rsp = http::Response::builder()
        .status(200)
        .header("a", "b")
        .body(())
        .unwrap();
    stream.send_response(rsp, true).unwrap();

    assert!(srv.accept().await.is_none());
}

/// An IO wrapper whose `poll_write` returns `Ready(Ok(0))` once the flag is set.
struct ZeroWriteIo<T> {
    inner: T,
    zero_writes: Arc<AtomicBool>,
}

impl<T: AsyncRead + Unpin> AsyncRead for ZeroWriteIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ZeroWriteIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.zero_writes.load(Ordering::SeqCst) {
            return Poll::Ready(Ok(0));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn write_zero_returns_write_zero_err() {
    use tokio::sync::oneshot;

    h2_support::trace_init!();
    let (io, mut srv) = mock::new();

    let zero_writes = Arc::new(AtomicBool::new(false));
    let io = ZeroWriteIo {
        inner: io,
        zero_writes: zero_writes.clone(),
    };

    let (done_tx, done_rx) = oneshot::channel();

    let srv = async move {
        let settings = srv.assert_client_handshake().await;
        assert_default_settings!(settings);

        // 2. Receive the request and respond.
        srv.recv_frame(
            frames::headers(1)
                .request("GET", "https://example.com/")
                .eos(),
        )
        .await;
        srv.send_frame(frames::headers(1).response(200).eos()).await;

        // 6. The client's write side is dead; it can send nothing further.
        // Wait for it to observe the connection error before dropping the
        // mock, which would close the read side too.
        let _ = done_rx.await;
    };

    let client = async move {
        let (mut client, mut conn) = client::handshake(io).await.expect("handshake");

        // 1. Send a request while the transport still accepts writes.
        let request = Request::builder()
            .uri("https://example.com/")
            .body(())
            .unwrap();
        let (response, _) = client.send_request(request, true).unwrap();

        // 3. Complete the round trip
        let response = conn.drive(response).await.expect("response");
        assert_eq!(response.status(), StatusCode::OK);

        // 4. The transport's write side dies: every write from now on
        // returns Ok(0).
        zero_writes.store(true, Ordering::SeqCst);

        // 5. Queue a second request; driving the connection must fail with
        // WriteZero rather than re-polling the zero-length write forever.
        let request = Request::builder()
            .uri("https://example.com/")
            .body(())
            .unwrap();
        let (_response, _) = client.send_request(request, true).unwrap();
        let err = conn
            .await
            .expect_err("connection must error on zero-length write");
        assert_eq!(err.get_io().unwrap().kind(), io::ErrorKind::WriteZero);

        done_tx.send(()).unwrap();
    };

    join(srv, client).await;
}

#[tokio::test]
async fn max_send_data_frame_size_coalesces_queued_data() {
    // A capped DATA frame takes the chunks queued behind it without waiting
    // for more, even when the peer allows larger frames. Each chunk has its
    // own byte value.
    h2_support::trace_init!();
    const BODY1: [usize; 5] = [16_384, 16_384, 16_384, 16_358, 4_096];
    const BODY3: [usize; 5] = [4_096, 4_096, 4_096, 4_096, 32_768];
    let (io, mut srv) = mock::new_vectored();

    let srv = async move {
        let settings = srv
            .assert_client_handshake_with_settings(frames::settings().max_frame_size(65_536))
            .await;
        assert_default_settings!(settings);

        // 16_384-byte chunks fill 16_375-byte frames. The windows end the
        // fifth frame inside the last chunk, whose rest keeps END_STREAM.
        srv.recv_frame(frames::headers(1).request("POST", "https://example.com/"))
            .await;
        let body = chunks(&BODY1).concat();
        recv_data(&mut srv, 1, &body, &[16_375, 16_375, 16_375, 16_375, 35]).await;
        srv.send_frame(frames::window_update(0, 65_535)).await;
        srv.send_frame(frames::window_update(1, 4_071)).await;
        srv.recv_frame(frames::data(1, &body[65_535..]).eos()).await;
        srv.send_frame(frames::headers(1).response(204).eos()).await;

        // 4 KiB chunks fill frames. An empty END_STREAM chunk waits behind
        // a partly sent chunk, then joins a frame with no room left.
        srv.recv_frame(frames::headers(3).request("POST", "https://example.com/"))
            .await;
        let body = chunks(&BODY3).concat();
        recv_data(&mut srv, 3, &body, &[16_375, 16_375, 16_375]).await;
        srv.recv_frame(frames::data(3, &body[49_125..]).eos()).await;
        srv.send_frame(frames::headers(3).response(204).eos()).await;

        // 1-byte chunks stop at the part limit, which empty chunks do not
        // count toward. Trailers stop coalescing and keep their place.
        srv.recv_frame(frames::headers(5).request("POST", "https://example.com/"))
            .await;
        let body = chunks(&[1, 0].repeat(100)).concat();
        recv_data(&mut srv, 5, &body, &[63, 37]).await;
        srv.recv_frame(frames::headers(5).field("zomg", "hello").eos())
            .await;
        srv.send_frame(frames::headers(5).response(204).eos()).await;

        // Coalesced frames took their full length from the connection window,
        // so coalescing stops at the 12_212 bytes left, under the stream
        // window, and 1 byte waits for WINDOW_UPDATE. Running out of queued
        // DATA does not end the stream.
        srv.recv_frame(frames::headers(7).request("POST", "https://example.com/"))
            .await;
        let body = chunks(&[12_000, 213]).concat();
        srv.recv_frame(frames::data(7, &body[..12_212])).await;
        srv.send_frame(frames::window_update(0, 1)).await;
        srv.recv_frame(frames::data(7, &body[12_212..])).await;
        srv.send_frame(frames::headers(7).response(204).eos()).await;
        srv.recv_frame(frames::data(7, b"").eos()).await;
    };

    let client = async move {
        let (mut client, mut conn) = client::Builder::new()
            .max_send_data_frame_size(16_375)
            .handshake::<_, Bytes>(io)
            .await
            .expect("handshake");

        let (resp, _stream) = post_chunks(&mut client, &BODY1, true);
        let resp = conn.drive(resp).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);

        let (resp, mut stream) = post_chunks(&mut client, &BODY3, false);
        stream.send_data(Bytes::new(), true).unwrap();
        let resp = conn.drive(resp).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);

        let (resp, mut stream) = post_chunks(&mut client, &[1, 0].repeat(100), false);
        let mut trailers = HeaderMap::new();
        trailers.insert("zomg", "hello".parse().unwrap());
        stream.send_trailers(trailers).unwrap();
        let resp = conn.drive(resp).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);

        let (resp, mut stream) = post_chunks(&mut client, &[12_000, 213], false);
        let resp = conn.drive(resp).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        stream.send_data(Bytes::new(), true).unwrap();

        conn.await.unwrap();
    };

    join(srv, client).await;
}

#[tokio::test]
async fn max_send_data_frame_size_framing() {
    // Without vectored writes, chunks are coalesced the same within a cap of
    // up to 16,384 bytes, and framed on their own within a larger one.
    // Without a cap, vectored writes keep the default framing. The
    // peer's max frame size still bounds a larger cap, and a zero cap acts as
    // one. A frame copied whole from chunks under 256 bytes still gives back
    // the rest of its last chunk.
    h2_support::trace_init!();
    const BODY: &[usize] = &[16_384, 4_096, 4_096];
    let cases: [(Option<u32>, bool, &[usize], &[usize]); 6] = [
        (Some(16_375), false, BODY, &[16_375, 8_201]),
        (Some(20_480), false, BODY, &[16_384, 4_096, 4_096]),
        (None, true, BODY, &[16_384, 4_096, 4_096]),
        (Some(32_768), true, BODY, &[20_480, 4_096]),
        (Some(0), true, &[3], &[1, 1, 1]),
        (Some(300), true, &[100, 100, 200, 100], &[300, 200]),
    ];

    for (cap, vectored, body, lens) in cases {
        let (io, mut srv) = if vectored {
            mock::new_vectored()
        } else {
            mock::new()
        };

        let srv = async move {
            let settings = srv
                .assert_client_handshake_with_settings(frames::settings().max_frame_size(20_480))
                .await;
            assert_default_settings!(settings);
            srv.codec_mut().set_max_recv_frame_size(20_480);
            srv.recv_frame(frames::headers(1).request("POST", "https://example.com/"))
                .await;
            let body = chunks(body).concat();
            let (last, lens) = lens.split_last().unwrap();
            recv_data(&mut srv, 1, &body, lens).await;
            srv.recv_frame(frames::data(1, &body[body.len() - last..]).eos())
                .await;
            srv.send_frame(frames::headers(1).response(204).eos()).await;
        };

        let client = async move {
            let mut builder = client::Builder::new();
            if let Some(cap) = cap {
                builder.max_send_data_frame_size(cap);
            }
            let (mut client, mut conn) =
                builder.handshake::<_, Bytes>(io).await.expect("handshake");

            let (resp, _stream) = post_chunks(&mut client, body, true);
            let resp = conn.drive(resp).await.unwrap();
            assert_eq!(resp.status(), StatusCode::NO_CONTENT);
            conn.await.unwrap();
        };

        join(srv, client).await;
    }
}

/// Chunks of the given lengths, filled with 1, 2, 3, ..., 255, 1, ...
fn chunks(lens: &[usize]) -> Vec<Bytes> {
    lens.iter()
        .zip((1..=u8::MAX).cycle())
        .map(|(&len, byte)| vec![byte; len].into())
        .collect()
}

/// Sends a POST whose body chunks are all queued before the connection runs.
fn post_chunks(
    client: &mut client::SendRequest<Bytes>,
    lens: &[usize],
    eos: bool,
) -> (client::ResponseFuture, SendStream<Bytes>) {
    let request = Request::post("https://example.com/").body(()).unwrap();
    let (resp, mut stream) = client.send_request(request, false).unwrap();
    for (i, chunk) in chunks(lens).into_iter().enumerate() {
        stream.send_data(chunk, eos && i + 1 == lens.len()).unwrap();
    }
    (resp, stream)
}

/// Receives the start of `body` as DATA frames of the given lengths.
async fn recv_data(srv: &mut mock::Handle, id: u32, body: &[u8], lens: &[usize]) {
    let mut start = 0;
    for &len in lens {
        srv.recv_frame(frames::data(id, &body[start..start + len]))
            .await;
        start += len;
    }
}

#[tokio::test]
async fn one_frame_per_write() {
    // After the initial write, each frame takes a write of its own, except
    // that a header block, split at the cap, shares one with its CONTINUATION
    // frames and the stream WINDOW_UPDATE after it. A preface PING, due once
    // the connection is read-idle past its threshold, goes alone ahead of the
    // DATA frame that arms it, with or without a DATA cap. Without the option,
    // the CONTINUATION frames take writes apart from the HEADERS frame.
    // Without vectored writes, DATA frames of up to 16,384 bytes are copied
    // so they take a write each too.
    use futures::StreamExt;

    h2_support::trace_init!();
    const DATA: u8 = 0x0;
    const HEADERS: u8 = 0x1;
    const SETTINGS: u8 = 0x4;
    const PING: u8 = 0x6;
    const WINDOW_UPDATE: u8 = 0x8;
    const CONTINUATION: u8 = 0x9;

    for (enabled, data_cap, vectored) in [
        (false, true, true),
        (true, true, true),
        (true, false, true),
        (true, false, false),
    ] {
        let (io, mut srv) = mock::new();
        let writes = Arc::new(Mutex::new(Vec::new()));
        let io = WriteLog {
            inner: io,
            writes: writes.clone(),
            vectored,
        };

        let srv = async move {
            srv.assert_client_handshake().await;
            while let Some(frame) = srv.next().await {
                if matches!(frame.unwrap(), frame::Frame::Data(data) if data.is_end_stream()) {
                    break;
                }
            }
            srv.send_frame(frames::headers(1).response(204).eos()).await;
        };

        let client = async move {
            let mut builder = client::Builder::new();
            builder
                .initial_connection_window_size(1 << 21)
                .initial_stream_window_size(1 << 20)
                .max_send_header_frame_size(16_374)
                .preface_ping(Duration::from_millis(100))
                .one_frame_per_write(enabled);
            if data_cap {
                builder.max_send_data_frame_size(16_375);
            }
            let (mut client, mut conn) = builder.handshake::<_, Bytes>(io).await.unwrap();

            let request = build_large_headers()
                .iter()
                .fold(
                    Request::post("https://example.com/"),
                    |request, (name, value)| request.header(*name, &value[..]),
                )
                .body(())
                .unwrap();
            let (response, mut stream) = client.send_request(request, false).unwrap();

            // Idle past the threshold once the block is out, so the DATA arms
            // the preface PING
            conn.drive(idle_ms(200)).await;
            stream.send_data(vec![0; 40_000].into(), true).unwrap();

            let response = conn.drive(response).await.unwrap();
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
        };

        join(srv, client).await;

        // Each write ends on a frame boundary
        let writes = writes.lock().unwrap();
        let mut frames = writes.iter().enumerate().map(|(i, write)| {
            let mut types = Vec::new();
            let mut buf = &write[..];
            if i == 0 {
                buf = &buf[24..];
            }
            while !buf.is_empty() {
                let len = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]) as usize;
                if buf[3] == HEADERS || buf[3] == CONTINUATION {
                    assert!(len <= 16_374, "header frame of {} bytes", len);
                }
                types.push(buf[3]);
                buf = &buf[frame::HEADER_LEN + len..];
            }
            types
        });

        // The preface, SETTINGS and WINDOW_UPDATE share the first write
        // either way
        assert_eq!(frames.next().unwrap(), [SETTINGS, WINDOW_UPDATE]);
        let rest: Vec<_> = frames.collect();
        let block = rest
            .iter()
            .find(|types| types.contains(&HEADERS))
            .expect("HEADERS write");
        if enabled {
            let (last, middle) = block[1..].split_last().unwrap();
            assert_eq!(block[0], HEADERS);
            assert!(!middle.is_empty() && middle.iter().all(|&t| t == CONTINUATION));
            assert_eq!(*last, WINDOW_UPDATE);
            assert!(rest
                .iter()
                .filter(|types| *types != block)
                .all(|types| types.len() == 1));

            let at = |kind| rest.iter().position(|types| types[0] == kind).unwrap();
            assert!(at(HEADERS) < at(PING) && at(PING) < at(DATA), "{:?}", rest);
        } else {
            assert!(!block.contains(&CONTINUATION), "{:?}", rest);
        }
    }
}

/// An IO wrapper that keeps the bytes of each write. It takes vectored
/// writes, if it reports them, as one plain write of the joined slices, so
/// the mock takes each write whole.
struct WriteLog<T> {
    inner: T,
    writes: Arc<Mutex<Vec<Vec<u8>>>>,
    vectored: bool,
}

impl<T: AsyncRead + Unpin> AsyncRead for WriteLog<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for WriteLog<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res {
            self.writes.lock().unwrap().push(buf[..n].to_vec());
        }
        res
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let buf: Vec<u8> = bufs.iter().flat_map(|buf| buf.iter().copied()).collect();
        self.poll_write(cx, &buf)
    }

    fn is_write_vectored(&self) -> bool {
        self.vectored
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
