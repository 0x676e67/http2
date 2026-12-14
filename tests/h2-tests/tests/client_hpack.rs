use h2_support::prelude::*;
use http::HeaderValue;
use std::convert::TryFrom;

const URI: &str = "https://127.0.0.1:19600/hpack";

fn sample(cookies: &[&str]) -> Request<()> {
    let mut request = Request::get(URI).header("authorization", "Bearer sample-token");
    for &value in cookies {
        request = request.header("cookie", value);
    }
    request
        .header("x-repeat", "abc")
        .header("x-empty", "")
        .header("content-language", "en")
        .body(())
        .unwrap()
}

struct Exchange {
    io: mock_io::Builder,
    requests: Vec<Request<()>>,
}

impl Exchange {
    fn new() -> Self {
        let mut io = mock_io::Builder::new();
        io.handshake().write(frames::SETTINGS_ACK);
        Self {
            io,
            requests: Vec::new(),
        }
    }

    fn expect(&mut self, request: Request<()>, fields: &[&[u8]]) {
        let id = u8::try_from(2 * self.requests.len() + 1).unwrap();
        let block = fields.concat();
        let len = u8::try_from(block.len()).unwrap();
        self.io
            .write(&[0, 0, len, 1, 5, 0, 0, 0, id])
            .write(&block)
            .read(&[0, 0, 1, 1, 5, 0, 0, 0, id, 0x88]);
        self.requests.push(request);
    }

    fn table_sizes(&mut self, sizes: &[u32]) {
        self.table_size_frames(&[sizes]);
    }

    async fn run(mut self, policy: client::HeaderEncodingPolicy) {
        let (mut client, mut conn) = client::Builder::new()
            .header_encoding_policy(policy)
            .handshake::<_, Bytes>(self.io.build())
            .await
            .unwrap();
        for request in self.requests {
            let (response, _) = client.send_request(request, true).unwrap();
            conn.drive(response).await.unwrap();
        }
    }

    fn expect_get(&mut self, fields: &[&[u8]]) {
        self.expect(Request::get("https://a/").body(()).unwrap(), fields);
    }

    fn table_size_frames(&mut self, settings: &[&[u32]]) {
        // Deliver all settings before the next request can be written.
        for &sizes in settings {
            let len = u8::try_from(6 * sizes.len()).unwrap();
            self.io.read(&[0, 0, len, 4, 0, 0, 0, 0, 0]);
            for size in sizes {
                self.io.read(&[0, 1]).read(&size.to_be_bytes());
            }
        }
        for _ in settings {
            self.io.write(frames::SETTINGS_ACK);
        }
    }
}

#[tokio::test]
async fn compact_fields_after_table_size_changes() {
    let mut script = Exchange::new();
    let split = || sample(&["a=one", "b=two"]);

    // Chrome 159's per-field bytes after a reset, in this request's order.
    let pseudo = b"\x82\x87\x41\x8b\x08\x9d\x5c\x0b\x81\x70\xdc\x0b\xee\x00\x1f\
                   \x04\x85\x62\x7a\xc6\x4e\xbf";
    let authorization = b"\x57\x8e\xba\x51\xd8\x5b\x14\x40\xe9\xae\x82\xac\x93\xf5\x2d\x5f";
    let cookies = b"\x60\x84\x1c\x07\xa8\xbf\x60\x84\x8e\x04\xf8\x3f";
    let repeat = b"\x40\x86\xf2\xb5\x85\xac\xa3\x4f\x82\x1c\x64";
    let tail = b"\x40\x86\xf2\xb1\x69\xad\x3e\xbf\x00\x5b\x02en"; // x-empty, content-language

    // Prime the table with a single Cookie field.
    let whole = b"\x60\x89\x1c\x07\xa8\xbf\x6a\x47\x02\x7c\x1f";
    script.expect(
        sample(&["a=one; b=two"]),
        &[pseudo, authorization, whole, repeat, tail],
    );

    script.table_sizes(&[0]);
    script.table_sizes(&[4096]);
    let reset = b"\x20\x3f\xe1\x1f";
    script.expect(
        split(),
        &[reset, pseudo, authorization, cookies, repeat, tail],
    );

    // The seven insertions put :authority at index 68 and the two cookies at 66 and 65.
    let reused = b"\x82\x87\xc4\x04\x85\x62\x7a\xc6\x4e\xbf\xc3\xc2";
    let warm: &[&[u8]] = &[reused, b"\xc1\xc0\xbf\xbe"];
    script.expect(split(), warm);

    let mut marked = sample(&["a=one"]);
    let mut second = HeaderValue::from_static("b=two");
    second.set_sensitive(true);
    marked.headers_mut().append("cookie", second);
    script.expect(
        marked,
        &[reused, b"\x1f\x11\x84\x8e\x04\xf8\x3f\xc0\xbf\xbe"],
    );
    script.expect(split(), warm);

    // One SETTINGS frame reduces the table to 128 then restores 4096.
    // Only x-empty and content-language survive (89 bytes, 132 with x-repeat).
    script.table_sizes(&[128, 4096]);
    let resized = b"\x3f\x61\x3f\xe1\x1f";
    script.expect(
        split(),
        &[resized, pseudo, authorization, cookies, repeat, b"\xc4\xc3"],
    );
    script.expect(
        split(),
        &[b"\x82\x87\xc2\x04\x85\x62\x7a\xc6\x4e\xbf\xc1\xc0\xbf\xbe\xc4\xc3"],
    );
    script.run(client::HeaderEncodingPolicy::compact()).await;
}

#[tokio::test]
async fn compact_trailers_reuse_request_headers() {
    let io = mock_io::Builder::new()
        .handshake()
        .write(frames::SETTINGS_ACK)
        .write(&[0, 0, 16, 1, 4, 0, 0, 0, 1])
        .write(b"\x82\x87\x41\x01a\x84\x40\x01x\x86\x94\xa5\x92\x32\x96\x5f")
        // Reuse x: feedbeef at index 62, then reuse its name and send @ uncompressed.
        .write(&[0, 0, 4, 1, 5, 0, 0, 0, 1])
        .write(b"\xbe\x7e\x01@")
        .read(&[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88])
        .build();
    let (mut client, mut conn) = client::Builder::new()
        .header_encoding_policy(client::HeaderEncodingPolicy::compact())
        .handshake::<_, Bytes>(io)
        .await
        .unwrap();

    let request = Request::get("https://a/")
        .header("x", "feedbeef")
        .body(())
        .unwrap();
    let (response, mut stream) = client.send_request(request, false).unwrap();
    let mut trailers = HeaderMap::new();
    trailers.append("x", HeaderValue::from_static("feedbeef"));
    trailers.append("x", HeaderValue::from_static("@"));
    stream.send_trailers(trailers).unwrap();
    conn.drive(response).await.unwrap();
}

#[tokio::test]
async fn limited_indexing_fields_after_table_reset() {
    let mut script = Exchange::new();
    let split = || sample(&["a=one", "b=two"]);

    // Firefox 161's per-field bytes after a reset, in this request's order.
    let pseudo = b"\x82\x87\x41\x8b\x08\x9d\x5c\x0b\x81\x70\xdc\x0b\xee\x00\x1f\
                   \x05\x85\x62\x7a\xc6\x4e\xbf";
    let authorization = b"\x1f\x08\x8e\xba\x51\xd8\x5b\x14\x40\xe9\xae\x82\xac\x93\xf5\x2d\x5f";
    let first = b"\x1f\x11\x84\x1c\x07\xa8\xbf";
    let second = b"\x1f\x11\x84\x8e\x04\xf8\x3f";
    let repeat = b"\x40\x86\xf2\xb5\x85\xac\xa3\x4f\x82\x1c\x64";
    let tail = b"\x40\x86\xf2\xb1\x69\xad\x3e\xbf\x80\x5b\x82\x2d\x5f";

    // The two spaces count toward the 20 bytes of this single Cookie value.
    let whole = "a=one;  b=0123456789";
    let literal = b"\x8f\x1c\x07\xa8\xbf\x6a\x29\x1c\x00\x08\x99\x69\xb7\x1d\x79\xff";
    script.expect(
        sample(&[whole]),
        &[pseudo, authorization, b"\x60", literal, repeat, tail],
    );

    script.table_sizes(&[0]);
    script.table_sizes(&[4096]);
    let reset = b"\x20\x3f\xe1\x1f";
    script.expect(
        split(),
        &[reset, pseudo, authorization, first, second, repeat, tail],
    );

    // Only :authority, x-repeat, x-empty and content-language entered the table.
    let reused = b"\x82\x87\xc1\x05\x85\x62\x7a\xc6\x4e\xbf";
    let indexed = b"\xc0\xbf\xbe";
    script.expect(split(), &[reused, authorization, first, second, indexed]);

    let mut marked = sample(&["a=one"]);
    let mut sensitive = HeaderValue::from_static(whole);
    sensitive.set_sensitive(true);
    marked.headers_mut().append("cookie", sensitive);
    script.expect(
        marked,
        &[reused, authorization, first, b"\x1f\x11", literal, indexed],
    );

    // The marked value left no entry. The next request inserts it at 62.
    script.expect(
        sample(&[whole]),
        &[reused, authorization, b"\x60", literal, b"\xc1\xc0\xbf"],
    );
    script.expect(
        sample(&[whole]),
        &[
            b"\x82\x87\xc2\x05\x85\x62\x7a\xc6\x4e\xbf",
            authorization,
            b"\xbe\xc1\xc0\xbf",
        ],
    );
    script
        .run(client::HeaderEncodingPolicy::limited_indexing())
        .await;
}

#[tokio::test]
async fn limited_indexing_prefers_dynamic_names_for_literals() {
    let mut script = Exchange::new();
    let cookies = |request: http::request::Builder| {
        request
            .header("cookie", "a=xxxxxxxxxxxxxxxxx")
            .header("cookie", "b=xxxxxxxxxxxxxxxxxx")
            .header("cookie", "c=xxxxxxxxxxxxxxxxxxx")
            .header("cookie", "d=xx")
    };

    // Only the 20- and 21-byte values enter the table. The four literals
    // use name indices 32, 32, 62 and 63 in order.
    let first = Request::get("https://a/")
        .header("accept", "text/html")
        .header("accept-language", "en")
        .header("accept-encoding", "gzip")
        .header("content-language", "en");
    let first = cookies(first)
        .header("user-agent", "a")
        .header("referer", "https://a/")
        .header("cache-control", "no-cache")
        .header("content-type", "text/html")
        .body(())
        .unwrap();
    let cookie_a = b"\x91\x1c\x1e\x7c\xf9\xf3\xe7\xcf\x9f\x3e\x7c\xf9\xf3\xe7\xcf\x9f\x3e\x7f";
    let cookie_b = b"\x92\x8e\x0f\x3e\x7c\xf9\xf3\xe7\xcf\x9f\x3e\x7c\xf9\xf3\xe7\xcf\x9f\x3e\x7f";
    let cookie_c = b"\x92\x24\x1e\x7c\xf9\xf3\xe7\xcf\x9f\x3e\x7c\xf9\xf3\xe7\xcf\x9f\x3e\x7c\xf9";
    let cookie_d = b"\x84\x92\x0f\x3e\x7f";
    script.expect(
        first,
        &[
            b"\x82\x87\x41\x81\x1f\x04\x81\x63",
            b"\x53\x87\x49\x7c\xa5\x89\xd3\x4d\x1f",
            b"\x51\x82\x2d\x5f\x50\x83\x9b\xd9\xab\x5b\x82\x2d\x5f",
            b"\x1f\x11",
            cookie_a,
            b"\x60",
            cookie_b,
            b"\x7e",
            cookie_c,
            b"\x1f\x30",
            cookie_d,
            b"\x7a\x81\x1f\x73\x88\x9d\x29\xad\x17\x18\x60\x6c\x7f",
            b"\x58\x86\xa8\xeb\x10\x64\x9c\xbf\x5f\x87\x49\x7c\xa5\x89\xd3\x4d\x1f",
        ],
    );

    // Four more insertions put the cookies at 67 and 66. Both short
    // values refer to 67. Accept now uses the name at 71 instead of 19.
    let warm = cookies(Request::get("https://a/warm"))
        .header("accept", "*/*")
        .body(())
        .unwrap();
    script.expect(
        warm,
        &[
            b"\x82\x87\xc8\x05\x84\x63\xc0\xec\xa7",
            b"\x1f\x34",
            cookie_a,
            b"\xc3\xc2\x1f\x34",
            cookie_d,
            b"\x7f\x08\x83\xf9\x63\xe7",
        ],
    );
    script
        .run(client::HeaderEncodingPolicy::limited_indexing())
        .await;
}

#[tokio::test]
async fn unchanged_table_size_is_opt_in_for_each_policy() {
    use client::HeaderEncodingPolicy;

    let update = b"\x3f\xe1\x1f";
    for (policy, first, indexed) in [
        (
            HeaderEncodingPolicy::default(),
            &b"\x82\x87\x41\x81\x1f\x84"[..],
            &b"\x82\x87\xbe\x84"[..],
        ),
        (
            HeaderEncodingPolicy::compact(),
            b"\x82\x87\x41\x01a\x84",
            b"\x82\x87\xbe\x84",
        ),
        (
            HeaderEncodingPolicy::limited_indexing(),
            b"\x82\x87\x41\x81\x1f\x04\x81\x63",
            b"\x82\x87\xbe\x04\x81\x63",
        ),
    ] {
        let enabled = policy.signal_unchanged_table_size(true);
        for (policy, prefix) in [
            (policy, &b""[..]),
            (enabled, update),
            (enabled.signal_unchanged_table_size(false), b""),
        ] {
            let mut script = Exchange::new();
            script.expect_get(&[first]);
            script.table_sizes(&[4096]);
            script.expect_get(&[prefix, indexed]);
            script.expect_get(&[indexed]);

            script.table_size_frames(&[&[4096], &[4096]]);
            script.expect_get(&[prefix, indexed]);

            script.run(policy).await;
        }
    }
}

#[tokio::test]
async fn unchanged_table_size_preserves_shrink_and_growth() {
    let mut script = Exchange::new();
    let first = b"\x82\x87\x41\x81\x1f\x84";
    let indexed = b"\x82\x87\xbe\x84";
    let small = b"\x3f\x61"; // 128
    let full = b"\x3f\xe1\x1f"; // 4096

    script.expect_get(&[first]);

    // MAX_CONCURRENT_STREAMS alone does not change the encoder.
    script
        .io
        .read(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 10]);
    script.io.write(frames::SETTINGS_ACK);
    script.expect_get(&[indexed]);

    // A capped setting neither triggers nor cancels an explicit repeat.
    script.table_sizes(&[8192]);
    script.expect_get(&[indexed]);
    script.table_size_frames(&[&[4096], &[8192]]);
    script.expect_get(&[full, indexed]);

    script.table_sizes(&[128, 4096]);
    script.expect_get(&[small, full, indexed]);
    script.table_size_frames(&[&[0], &[4096]]);
    script.expect_get(&[b"\x20", full, first]);

    script.table_size_frames(&[&[128], &[256], &[512]]);
    script.expect_get(&[small, b"\x3f\xe1\x03", indexed]);

    script.table_sizes(&[128]);
    script.expect_get(&[small, indexed]);
    // 128 is already in effect. Only the increase needs to be signaled.
    script.table_sizes(&[128, 4096]);
    script.expect_get(&[full, indexed]);
    script.expect_get(&[indexed]);
    let policy = client::HeaderEncodingPolicy::default().signal_unchanged_table_size(true);
    script.run(policy).await;
}

#[tokio::test]
async fn unchanged_table_size_coalesces_a_return_to_the_minimum() {
    let empty = b"\x82\x87\x01\x81\x1f\x84";
    // Separate frames leave both the minimum and final size pending.
    // Preserve the original pair when the option is off.
    for (enabled, small, zero, repeat) in [
        (false, &b"\x3f\x61\x3f\x61"[..], &b"\x20\x20"[..], &b""[..]),
        (true, b"\x3f\x61", b"\x20", b"\x20"),
    ] {
        let mut script = Exchange::new();
        script.expect_get(&[b"\x82\x87\x41\x81\x1f\x84"]);

        script.table_size_frames(&[&[128], &[4096], &[128]]);
        script.expect_get(&[small, b"\x82\x87\xbe\x84"]);

        script.table_size_frames(&[&[0], &[128], &[0]]);
        script.expect_get(&[zero, empty]);
        script.table_size_frames(&[&[0], &[0]]);
        script.expect_get(&[repeat, empty]);
        script.expect_get(&[empty]);

        // The local cap still permits a real increase from zero.
        script.table_sizes(&[8192]);
        script.expect_get(&[b"\x3f\xe1\x1f\x82\x87\x41\x81\x1f\x84"]);
        let policy = client::HeaderEncodingPolicy::default().signal_unchanged_table_size(enabled);
        script.run(policy).await;
    }
}

#[tokio::test]
async fn compact_large_field_under_write_backpressure() {
    let (io, mut peer) = mock::new();
    let (mut client, mut conn) = client::Builder::new()
        .header_encoding_policy(client::HeaderEncodingPolicy::compact())
        .max_send_header_frame_size(16_384)
        .initial_stream_window_size(65_536)
        .handshake::<_, Bytes>(io)
        .await
        .unwrap();

    // Advertise more than the local cap but keep the peer decoder at 16 KiB.
    conn.drive(
        peer.assert_client_handshake_with_settings(frames::settings().max_frame_size(32_768)),
    )
    .await;
    let value = "abcdef0123456789".repeat(3_750);
    let request = Request::get(URI).header("x-long", &value).body(()).unwrap();
    let _large = client.send_request(request, true).unwrap();
    let _next = client.get(URI);

    // Stop partway through the first CONTINUATION with another stream queued.
    conn.drive(peer.buffer_bytes(17_000)).await;
    peer.unbounded_bytes().await;
    conn.drive(async {
        peer.recv_frame(
            frames::headers(1)
                .request("GET", URI)
                .field("x-long", value)
                .eos(),
        )
        .await;
        peer.recv_frame(frames::window_update(1, 1)).await;
        peer.recv_frame(frames::headers(3).request("GET", URI).eos())
            .await;
        peer.recv_frame(frames::window_update(3, 1)).await;
    })
    .await;
}
