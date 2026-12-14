use super::table::{Index, Table};
use super::{Header, huffman};
use crate::tracing;

use bytes::{BufMut, BytesMut};
use http::header::{HeaderName, HeaderValue};

const DEFAULT_MAX_ALLOWED_SIZE: usize = 4 * 1024;

#[derive(Debug)]
pub struct Encoder {
    table: Table,
    max_allowed_size: usize,
    size_update: Option<SizeUpdate>,
    /// Reusable buffer for the encoded header block of a single frame.
    ///
    /// A header block only has to live until it is copied into the
    /// connection write buffer, so the buffer that holds it can be reused
    /// across frames instead of being allocated and freed per frame. See
    /// `take_scratch` / `return_scratch`.
    scratch: BytesMut,
    policy: HeaderEncodingPolicy,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum SizeUpdate {
    One(usize),
    Two(usize, usize), // min, max
}

/// Controls how the client encodes outgoing HPACK field blocks.
/// See [`Builder::header_encoding_policy`](crate::client::Builder::header_encoding_policy).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct HeaderEncodingPolicy {
    mode: EncodingMode,
    signal_unchanged_table_size: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub(super) enum EncodingMode {
    #[default]
    Default,
    Compact,
    LimitedIndexing,
}

impl HeaderEncodingPolicy {
    /// Uses Huffman coding only when it shortens a literal name or value.
    /// Empty strings and ties such as `en` use the original bytes.
    ///
    /// Each value gets its own lookup. Cookie fields keep the boundaries
    /// supplied by the caller. Of the pseudo-headers, only `:authority` can
    /// enter the dynamic table.
    ///
    /// Ordinary fields, including unmarked `Authorization` and `Cookie` values,
    /// use incremental indexing on a miss. Inserting an entry larger than the
    /// table's capacity [clears the table](https://www.rfc-editor.org/rfc/rfc7541.html#section-4.4).
    ///
    /// Call [`HeaderValue::set_sensitive(true)`](http::HeaderValue::set_sensitive)
    /// on each sensitive value to force a never-indexed literal, even on an
    /// exact match.
    ///
    /// ```
    /// use http::{HeaderMap, HeaderValue, header};
    ///
    /// let mut headers = HeaderMap::new();
    /// let mut cookie = HeaderValue::from_static("example=one");
    /// cookie.set_sensitive(true);
    /// headers.append(header::COOKIE, cookie);
    /// ```
    pub fn compact() -> Self {
        Self {
            mode: EncodingMode::Compact,
            ..Self::default()
        }
    }

    /// Uses Huffman coding for every literal name and value.
    /// This includes empty strings, ties such as `en`, and strings that grow
    /// when encoded.
    ///
    /// Always sends `:path` as a literal without indexing, even for `/` and
    /// `/index.html`. The name uses static index 4 for `/` and 5 for all
    /// other paths.
    ///
    /// Each value gets its own lookup. Literals, including never-indexed
    /// ones, use the oldest matching name still in the dynamic table.
    /// If none remains, they use the static name when available.
    ///
    /// On a miss, ordinary fields and `:authority` use literals without indexing
    /// if the table capacity is below 128 bytes or the entry exceeds half that
    /// capacity. [Entry size](https://www.rfc-editor.org/rfc/rfc7541.html#section-4.1)
    /// counts the uncompressed name and value plus 32 bytes. These limits
    /// still allow reuse of entries that survive a table size reduction.
    ///
    /// `Authorization` is always sent as a never-indexed literal, even for
    /// empty or repeated values.
    ///
    /// `Cookie` fields keep their original order and boundaries. Each value
    /// shorter than 20 bytes is sent as a never-indexed literal. The length
    /// includes the cookie name, `=`, and value before Huffman coding.
    /// Values of 20 bytes or more can enter the dynamic table. Use
    /// [`HeaderValue::set_sensitive(true)`](http::HeaderValue::set_sensitive)
    /// to force a never-indexed literal for any field value.
    ///
    /// ```
    /// use http2::client::{Builder, HeaderEncodingPolicy};
    ///
    /// let mut builder = Builder::new();
    /// builder.header_encoding_policy(HeaderEncodingPolicy::limited_indexing());
    /// ```
    pub fn limited_indexing() -> Self {
        Self {
            mode: EncodingMode::LimitedIndexing,
            ..Self::default()
        }
    }

    /// Signals the current HPACK table size when the peer explicitly sets it again.
    ///
    /// Disabled by default for all policies. When enabled, repeated
    /// `SETTINGS_HEADER_TABLE_SIZE` values matching the encoder's capacity
    /// produce one update at the start of the next field block after the ACK.
    /// A larger value capped locally does not count as a match.
    ///
    /// If the capacity changes before that block, the usual
    /// [minimum and final sizes](https://www.rfc-editor.org/rfc/rfc7541.html#section-4.2)
    /// take precedence. If both are equal, the encoder signals that size once.
    ///
    /// ```
    /// use http2::client::{Builder, HeaderEncodingPolicy};
    ///
    /// let policy = HeaderEncodingPolicy::limited_indexing().signal_unchanged_table_size(true);
    /// let mut builder = Builder::new();
    /// builder.header_encoding_policy(policy);
    /// ```
    #[must_use]
    pub fn signal_unchanged_table_size(mut self, enabled: bool) -> Self {
        self.signal_unchanged_table_size = enabled;
        self
    }
}

impl Encoder {
    pub fn new(max_size: usize, capacity: usize) -> Encoder {
        let max_size = max_size.min(DEFAULT_MAX_ALLOWED_SIZE);

        Encoder {
            table: Table::new(max_size, capacity),
            max_allowed_size: DEFAULT_MAX_ALLOWED_SIZE,
            size_update: None,
            scratch: BytesMut::new(),
            policy: HeaderEncodingPolicy::default(),
        }
    }

    #[cfg(test)]
    fn set_max_allowed_size(&mut self, max: usize) {
        self.max_allowed_size = max;

        if self.table.max_size() > max {
            self.update_max_size(max);
        }
    }

    /// Takes the reusable buffer for one header-block encode.
    ///
    /// The buffer is returned by `return_scratch` once the encoded block has
    /// been copied into the write buffer. If it is not returned - the
    /// CONTINUATION path keeps it, since the remainder is still needed - the
    /// next call simply starts from a fresh buffer.
    pub(crate) fn take_scratch(&mut self) -> BytesMut {
        std::mem::take(&mut self.scratch)
    }

    /// Returns a fully-written header block buffer for reuse.
    pub(crate) fn return_scratch(&mut self, scratch: BytesMut) {
        self.scratch = scratch;
    }

    /// Merges the peer's setting into the next field block's size updates.
    /// Keep the smallest reduction and the final capacity in that order.
    /// <https://www.rfc-editor.org/rfc/rfc7541.html#section-4.2>
    pub fn update_max_size(&mut self, requested: usize) {
        let val = requested.min(self.max_allowed_size);
        let current = self.table.max_size();
        let signal_unchanged = self.policy.signal_unchanged_table_size;

        match self.size_update {
            Some(SizeUpdate::One(old)) => {
                if val > old {
                    // An explicit repeat is superseded by a real increase.
                    if old > current || (signal_unchanged && old == current) {
                        self.size_update = Some(SizeUpdate::One(val));
                    } else {
                        self.size_update = Some(SizeUpdate::Two(old, val));
                    }
                } else {
                    self.size_update = Some(SizeUpdate::One(val));
                }
            }
            Some(SizeUpdate::Two(min, _)) => {
                if val < min || (signal_unchanged && val == min) {
                    self.size_update = Some(SizeUpdate::One(val));
                } else {
                    self.size_update = Some(SizeUpdate::Two(min, val));
                }
            }
            None => {
                // Compare the peer's original value before applying our cap.
                if val != current || (signal_unchanged && requested == current) {
                    self.size_update = Some(SizeUpdate::One(val));
                }
            }
        }
    }

    /// Encode a set of headers into the provide buffer
    pub fn encode<I>(&mut self, headers: I, dst: &mut BytesMut)
    where
        I: IntoIterator<Item = Header<Option<HeaderName>>>,
    {
        let _span = tracing::trace_span!("hpack::encode");

        self.encode_size_updates(dst);

        let mut last_index = None;

        for header in headers {
            let header = match header.reify() {
                Ok(header) => header,
                Err(value) => {
                    let Some(last) = last_index.as_ref() else {
                        tracing::debug!("header value is missing its preceding name");
                        continue;
                    };

                    if self.policy.mode == EncodingMode::Default {
                        self.encode_header_without_name(last, &value, dst);
                        continue;
                    }

                    // HeaderMap omits the name on subsequent values. Resolve it
                    // before the next lookup can change the dynamic table.
                    let Header::Field { name, .. } = self.table.resolve(last) else {
                        tracing::debug!("header value cannot reuse a pseudo-header name");
                        continue;
                    };
                    Header::Field {
                        name: name.clone(),
                        value,
                    }
                }
            };

            let index = match self.policy.mode {
                EncodingMode::Default => self.table.index(header),
                EncodingMode::Compact | EncodingMode::LimitedIndexing => {
                    self.table.index_per_value(header, self.policy.mode)
                }
            };
            self.encode_header(&index, dst);
            last_index = Some(index);
        }
    }

    fn encode_size_updates(&mut self, dst: &mut BytesMut) {
        match self.size_update.take() {
            Some(SizeUpdate::One(val)) => {
                self.table.resize(val);
                encode_size_update(val, dst);
            }
            Some(SizeUpdate::Two(min, max)) => {
                self.table.resize(min);
                self.table.resize(max);
                encode_size_update(min, dst);
                encode_size_update(max, dst);
            }
            None => {}
        }
    }

    fn encode_header(&mut self, index: &Index, dst: &mut BytesMut) {
        match *index {
            Index::Indexed(idx, _) => encode_int(idx, 7, 0x80, dst),
            Index::Name(idx, _) => {
                let header = self.table.resolve(index);

                encode_not_indexed(
                    idx,
                    header.value_slice(),
                    header.is_sensitive(),
                    self.policy,
                    dst,
                );
            }
            Index::Inserted(_) | Index::Oversized(None, _) => {
                let header = self.table.resolve(index);

                assert!(!header.is_sensitive());

                dst.put_u8(0b0100_0000);

                encode_str(header.name().as_slice(), self.policy, dst);
                encode_str(header.value_slice(), self.policy, dst);
            }
            Index::InsertedValue(idx, _) | Index::Oversized(Some(idx), _) => {
                let header = self.table.resolve(index);

                assert!(!header.is_sensitive());

                encode_int(idx, 6, 0b0100_0000, dst);
                encode_str(header.value_slice(), self.policy, dst);
            }
            Index::NotIndexed(_) => {
                let header = self.table.resolve(index);

                encode_not_indexed2(
                    header.name().as_slice(),
                    header.value_slice(),
                    header.is_sensitive(),
                    self.policy,
                    dst,
                );
            }
        }
    }

    fn encode_header_without_name(
        &mut self,
        last: &Index,
        value: &HeaderValue,
        dst: &mut BytesMut,
    ) {
        if let Some(idx) = self.table.resolve_idx(last) {
            encode_not_indexed(idx, value.as_ref(), value.is_sensitive(), self.policy, dst);
        } else {
            let last = self.table.resolve(last);

            encode_not_indexed2(
                last.name().as_slice(),
                value.as_ref(),
                value.is_sensitive(),
                self.policy,
                dst,
            );
        }
    }

    pub(crate) fn set_policy(&mut self, policy: HeaderEncodingPolicy) {
        self.policy = policy;
    }
}

impl Default for Encoder {
    fn default() -> Encoder {
        Encoder::new(4096, 0)
    }
}

fn encode_size_update(val: usize, dst: &mut BytesMut) {
    encode_int(val, 5, 0b0010_0000, dst)
}

fn encode_not_indexed(
    name: usize,
    value: &[u8],
    sensitive: bool,
    policy: HeaderEncodingPolicy,
    dst: &mut BytesMut,
) {
    if sensitive {
        encode_int(name, 4, 0b10000, dst);
    } else {
        encode_int(name, 4, 0, dst);
    }

    encode_str(value, policy, dst);
}

fn encode_not_indexed2(
    name: &[u8],
    value: &[u8],
    sensitive: bool,
    policy: HeaderEncodingPolicy,
    dst: &mut BytesMut,
) {
    if sensitive {
        dst.put_u8(0b10000);
    } else {
        dst.put_u8(0);
    }

    encode_str(name, policy, dst);
    encode_str(value, policy, dst);
}

fn encode_str(val: &[u8], policy: HeaderEncodingPolicy, dst: &mut BytesMut) {
    if policy.mode == EncodingMode::Compact {
        // Compare padded byte lengths, the unit used for HPACK string literals.
        // https://www.rfc-editor.org/rfc/rfc7541.html#section-5.2
        if let Some(len) = huffman::encoded_len(val).filter(|&len| len < val.len()) {
            encode_int(len, 7, 0x80, dst);
            huffman::encode(val, dst);
        } else {
            encode_int(val.len(), 7, 0, dst);
            dst.put_slice(val);
        }
    } else if !val.is_empty() || policy.mode == EncodingMode::LimitedIndexing {
        let idx = position(dst);

        // Push a placeholder byte for the length header
        dst.put_u8(0);

        // Encode with huffman
        huffman::encode(val, dst);

        let huff_len = position(dst) - (idx + 1);

        if encode_int_one_byte(huff_len, 7) {
            // Write the string head
            dst[idx] = 0x80 | huff_len as u8;
        } else {
            // Write the head to a placeholder
            const PLACEHOLDER_LEN: usize = 8;
            let mut buf = [0u8; PLACEHOLDER_LEN];

            let head_len = {
                let mut head_dst = &mut buf[..];
                encode_int(huff_len, 7, 0x80, &mut head_dst);
                PLACEHOLDER_LEN - head_dst.remaining_mut()
            };

            // This is just done to reserve space in the destination
            dst.put_slice(&buf[1..head_len]);

            // Shift the header forward
            for i in 0..huff_len {
                let src_i = idx + 1 + (huff_len - (i + 1));
                let dst_i = idx + head_len + (huff_len - (i + 1));
                dst[dst_i] = dst[src_i];
            }

            // Copy in the head
            for i in 0..head_len {
                dst[idx + i] = buf[i];
            }
        }
    } else {
        // Write an empty string
        dst.put_u8(0);
    }
}

/// Encode an integer into the given destination buffer
fn encode_int<B: BufMut>(
    mut value: usize,   // The integer to encode
    prefix_bits: usize, // The number of bits in the prefix
    first_byte: u8,     // The base upon which to start encoding the int
    dst: &mut B,
) {
    if encode_int_one_byte(value, prefix_bits) {
        dst.put_u8(first_byte | value as u8);
        return;
    }

    let low = (1 << prefix_bits) - 1;

    value -= low;

    dst.put_u8(first_byte | low as u8);

    while value >= 128 {
        dst.put_u8(0b1000_0000 | value as u8);

        value >>= 7;
    }

    dst.put_u8(value as u8);
}

/// Returns true if the in the int can be fully encoded in the first byte.
fn encode_int_one_byte(value: usize, prefix_bits: usize) -> bool {
    value < (1 << prefix_bits) - 1
}

fn position(buf: &BytesMut) -> usize {
    buf.len()
}

#[cfg(test)]
mod test {
    use super::*;
    use http::*;

    #[test]
    fn compact_literals_use_the_encoded_length_at_the_prefix_limit() {
        let policy = HeaderEncodingPolicy::compact();
        let mut dst = BytesMut::new();
        encode_str(&[b'@'; 127], policy, &mut dst);
        assert_eq!(&dst[..2], &[0x7f, 0]);
        assert_eq!(&dst[2..], &[b'@'; 127]);

        // Each '0' takes five bits. Padding brings the length to 127 bytes.
        dst.clear();
        encode_str(&[b'0'; 202], policy, &mut dst);
        assert_eq!(&dst[..2], &[0xff, 0]);
        assert_eq!(huff_decode(&dst[2..]), &[b'0'; 202][..]);
    }

    #[test]
    fn test_encode_method_get() {
        let mut encoder = Encoder::default();
        let res = encode(&mut encoder, vec![method("GET")]);
        assert_eq!(*res, [0x80 | 2]);
        assert_eq!(encoder.table.len(), 0);
    }

    #[test]
    fn test_encode_method_post() {
        let mut encoder = Encoder::default();
        let res = encode(&mut encoder, vec![method("POST")]);
        assert_eq!(*res, [0x80 | 3]);
        assert_eq!(encoder.table.len(), 0);
    }

    #[test]
    fn test_encode_method_patch() {
        let mut encoder = Encoder::default();
        let res = encode(&mut encoder, vec![method("PATCH")]);

        assert_eq!(res[0], 0b01000000 | 2); // Incremental indexing w/ name pulled from table
        assert_eq!(res[1], 0x80 | 5); // header value w/ huffman coding

        assert_eq!("PATCH", huff_decode(&res[2..7]));
        assert_eq!(encoder.table.len(), 1);

        let res = encode(&mut encoder, vec![method("PATCH")]);

        assert_eq!(1 << 7 | 62, res[0]);
        assert_eq!(1, res.len());
    }

    #[test]
    fn test_encode_indexed_name_literal_value() {
        let mut encoder = Encoder::default();
        let res = encode(&mut encoder, vec![header("content-language", "foo")]);

        assert_eq!(res[0], 0b01000000 | 27); // Indexed name
        assert_eq!(res[1], 0x80 | 2); // header value w/ huffman coding

        assert_eq!("foo", huff_decode(&res[2..4]));

        // Same name, new value should still use incremental
        let res = encode(&mut encoder, vec![header("content-language", "bar")]);
        assert_eq!(res[0], 0b01000000 | 27); // Indexed name
        assert_eq!(res[1], 0x80 | 3); // header value w/ huffman coding
        assert_eq!("bar", huff_decode(&res[2..5]));
    }

    #[test]
    fn test_repeated_headers_are_indexed() {
        let mut encoder = Encoder::default();
        let res = encode(&mut encoder, vec![header("foo", "hello")]);

        assert_eq!(&[0b01000000, 0x80 | 2], &res[0..2]);
        assert_eq!("foo", huff_decode(&res[2..4]));
        assert_eq!(0x80 | 4, res[4]);
        assert_eq!("hello", huff_decode(&res[5..]));
        assert_eq!(9, res.len());

        assert_eq!(1, encoder.table.len());

        let res = encode(&mut encoder, vec![header("foo", "hello")]);
        assert_eq!([0x80 | 62], *res);

        assert_eq!(encoder.table.len(), 1);
    }

    #[test]
    fn test_evicting_headers() {
        let mut encoder = Encoder::default();

        // Fill the table
        for i in 0..64 {
            let key = format!("x-hello-world-{:02}", i);
            let res = encode(&mut encoder, vec![header(&key, &key)]);

            assert_eq!(&[0b01000000, 0x80 | 12], &res[0..2]);
            assert_eq!(key, huff_decode(&res[2..14]));
            assert_eq!(0x80 | 12, res[14]);
            assert_eq!(key, huff_decode(&res[15..]));
            assert_eq!(27, res.len());

            // Make sure the header can be found...
            let res = encode(&mut encoder, vec![header(&key, &key)]);

            // Only check that it is found
            assert_eq!(0x80, res[0] & 0x80);
        }

        assert_eq!(4096, encoder.table.size());
        assert_eq!(64, encoder.table.len());

        // Find existing headers
        for i in 0..64 {
            let key = format!("x-hello-world-{:02}", i);
            let res = encode(&mut encoder, vec![header(&key, &key)]);
            assert_eq!(0x80, res[0] & 0x80);
        }

        // Insert a new header
        let key = "x-hello-world-64";
        let res = encode(&mut encoder, vec![header(key, key)]);

        assert_eq!(&[0b01000000, 0x80 | 12], &res[0..2]);
        assert_eq!(key, huff_decode(&res[2..14]));
        assert_eq!(0x80 | 12, res[14]);
        assert_eq!(key, huff_decode(&res[15..]));
        assert_eq!(27, res.len());

        assert_eq!(64, encoder.table.len());

        // Now try encoding entries that should exist in the table
        for i in 1..65 {
            let key = format!("x-hello-world-{:02}", i);
            let res = encode(&mut encoder, vec![header(&key, &key)]);
            assert_eq!(0x80 | (61 + (65 - i)), res[0]);
        }
    }

    #[test]
    fn test_large_headers_are_not_indexed() {
        let mut encoder = Encoder::new(128, 0);
        let key = "hello-world-hello-world-HELLO-zzz";

        let res = encode(&mut encoder, vec![header(key, key)]);

        assert_eq!(&[0, 0x80 | 25], &res[..2]);

        assert_eq!(0, encoder.table.len());
        assert_eq!(0, encoder.table.size());
    }

    #[test]
    fn test_sensitive_headers_are_never_indexed() {
        use http::header::HeaderValue;

        let name = "my-password".parse().unwrap();
        let mut value = HeaderValue::from_bytes(b"12345").unwrap();
        value.set_sensitive(true);

        let header = Header::Field {
            name: Some(name),
            value,
        };

        // Now, try to encode the sensitive header

        let mut encoder = Encoder::default();
        let res = encode(&mut encoder, vec![header]);

        assert_eq!(&[0b10000, 0x80 | 8], &res[..2]);
        assert_eq!("my-password", huff_decode(&res[2..10]));
        assert_eq!(0x80 | 4, res[10]);
        assert_eq!("12345", huff_decode(&res[11..]));

        // Now, try to encode a sensitive header w/ a name in the static table
        let name = "authorization".parse().unwrap();
        let mut value = HeaderValue::from_bytes(b"12345").unwrap();
        value.set_sensitive(true);

        let header = Header::Field {
            name: Some(name),
            value,
        };

        let mut encoder = Encoder::default();
        let res = encode(&mut encoder, vec![header]);

        assert_eq!(&[0b11111, 8], &res[..2]);
        assert_eq!(0x80 | 4, res[2]);
        assert_eq!("12345", huff_decode(&res[3..]));

        // Using the name component of a previously indexed header (without
        // sensitive flag set)

        let _ = encode(
            &mut encoder,
            vec![self::header("my-password", "not-so-secret")],
        );

        let name = "my-password".parse().unwrap();
        let mut value = HeaderValue::from_bytes(b"12345").unwrap();
        value.set_sensitive(true);

        let header = Header::Field {
            name: Some(name),
            value,
        };
        let res = encode(&mut encoder, vec![header]);

        assert_eq!(&[0b11111, 47], &res[..2]);
        assert_eq!(0x80 | 4, res[2]);
        assert_eq!("12345", huff_decode(&res[3..]));
    }

    #[test]
    fn test_sensitive_exact_dynamic_match_is_never_indexed() {
        let mut encoder = Encoder::default();
        let public = || header("my-password", "same-value");
        let inserted = encode(&mut encoder, vec![public()]);
        assert_eq!(inserted[0], 0b0100_0000);
        assert_eq!(encoder.table.len(), 1);

        let mut value = http::HeaderValue::from_static("same-value");
        value.set_sensitive(true);
        let sensitive = Header::Field {
            name: Some("my-password".parse().unwrap()),
            value,
        };
        let res = encode(&mut encoder, vec![sensitive]);
        assert!(
            res.starts_with(&[0b0001_1111, 47]),
            "sensitive dynamic match must be a never-indexed literal: {res:?}"
        );
        assert_eq!(&encode(&mut encoder, vec![public()])[..], &[0xbe]);
        assert_eq!(encoder.table.len(), 1);
    }

    #[test]
    fn test_content_length_value_not_indexed() {
        let mut encoder = Encoder::default();
        let res = encode(&mut encoder, vec![header("content-length", "1234")]);

        assert_eq!(&[15, 13, 0x80 | 3], &res[0..3]);
        assert_eq!("1234", huff_decode(&res[3..]));
        assert_eq!(6, res.len());
    }

    #[test]
    fn test_encoding_headers_with_same_name() {
        let mut encoder = Encoder::default();
        let name = "hello";

        // Encode first one
        let _ = encode(&mut encoder, vec![header(name, "one")]);

        // Encode second one
        let res = encode(&mut encoder, vec![header(name, "two")]);
        assert_eq!(&[0x40 | 62, 0x80 | 3], &res[0..2]);
        assert_eq!("two", huff_decode(&res[2..]));
        assert_eq!(5, res.len());

        // Encode the first one again
        let res = encode(&mut encoder, vec![header(name, "one")]);
        assert_eq!(&[0x80 | 63], &res[..]);

        // Now the second one
        let res = encode(&mut encoder, vec![header(name, "two")]);
        assert_eq!(&[0x80 | 62], &res[..]);
    }

    #[test]
    fn test_evicting_headers_when_multiple_of_same_name_are_in_table() {
        // The encoder only has space for 2 headers
        let mut encoder = Encoder::new(76, 0);

        let _ = encode(&mut encoder, vec![header("foo", "bar")]);
        assert_eq!(1, encoder.table.len());

        let _ = encode(&mut encoder, vec![header("bar", "foo")]);
        assert_eq!(2, encoder.table.len());

        // This will evict the first header, while still referencing the header
        // name
        let res = encode(&mut encoder, vec![header("foo", "baz")]);
        assert_eq!(&[0x40 | 63, 0, 0x80 | 3], &res[..3]);
        assert_eq!(2, encoder.table.len());

        // Try adding the same header again
        let res = encode(&mut encoder, vec![header("foo", "baz")]);
        assert_eq!(&[0x80 | 62], &res[..]);
        assert_eq!(2, encoder.table.len());
    }

    #[test]
    fn test_max_size_zero() {
        // Static table only
        let mut encoder = Encoder::new(0, 0);
        let res = encode(&mut encoder, vec![method("GET")]);
        assert_eq!(*res, [0x80 | 2]);
        assert_eq!(encoder.table.len(), 0);

        let res = encode(&mut encoder, vec![header("foo", "bar")]);
        assert_eq!(&[0, 0x80 | 2], &res[..2]);
        assert_eq!("foo", huff_decode(&res[2..4]));
        assert_eq!(0x80 | 3, res[4]);
        assert_eq!("bar", huff_decode(&res[5..8]));
        assert_eq!(0, encoder.table.len());

        // Encode a custom value
        let res = encode(&mut encoder, vec![header("transfer-encoding", "chunked")]);
        assert_eq!(&[15, 42, 0x80 | 6], &res[..3]);
        assert_eq!("chunked", huff_decode(&res[3..]));
    }

    #[test]
    fn test_update_max_size_combos() {
        let mut encoder = Encoder::default();
        assert!(encoder.size_update.is_none());
        assert_eq!(4096, encoder.table.max_size());

        encoder.update_max_size(4096); // Default size
        assert!(encoder.size_update.is_none());

        encoder.update_max_size(0);
        assert_eq!(Some(SizeUpdate::One(0)), encoder.size_update);

        encoder.update_max_size(100);
        assert_eq!(Some(SizeUpdate::Two(0, 100)), encoder.size_update);

        let mut encoder = Encoder::default();
        encoder.set_max_allowed_size(8000);
        encoder.update_max_size(8000);
        assert_eq!(Some(SizeUpdate::One(8000)), encoder.size_update);

        encoder.update_max_size(100);
        assert_eq!(Some(SizeUpdate::One(100)), encoder.size_update);

        encoder.update_max_size(8000);
        assert_eq!(Some(SizeUpdate::Two(100, 8000)), encoder.size_update);

        encoder.update_max_size(4000);
        assert_eq!(Some(SizeUpdate::Two(100, 4000)), encoder.size_update);

        encoder.update_max_size(50);
        assert_eq!(Some(SizeUpdate::One(50)), encoder.size_update);
    }

    #[test]
    fn test_resizing_table() {
        let mut encoder = Encoder::default();

        // Add a header
        let _ = encode(&mut encoder, vec![header("foo", "bar")]);

        encoder.update_max_size(1);
        assert_eq!(1, encoder.table.len());

        let res = encode(&mut encoder, vec![method("GET")]);
        assert_eq!(&[32 | 1, 0x80 | 2], &res[..]);
        assert_eq!(0, encoder.table.len());

        let res = encode(&mut encoder, vec![header("foo", "bar")]);
        assert_eq!(0, res[0]);

        encoder.update_max_size(100);
        let res = encode(&mut encoder, vec![header("foo", "bar")]);
        assert_eq!(&[32 | 31, 69, 64], &res[..3]);

        encoder.update_max_size(0);
        let res = encode(&mut encoder, vec![header("foo", "bar")]);
        assert_eq!(&[32, 0], &res[..2]);
    }

    #[test]
    fn test_decreasing_table_size_without_eviction() {
        let mut encoder = Encoder::default();

        // Add a header
        let _ = encode(&mut encoder, vec![header("foo", "bar")]);

        encoder.update_max_size(100);
        assert_eq!(1, encoder.table.len());

        let res = encode(&mut encoder, vec![header("foo", "bar")]);
        assert_eq!(&[32 | 31, 69, 0x80 | 62], &res[..]);
    }

    #[test]
    fn test_nameless_header() {
        let mut encoder = Encoder::default();

        let res = encode(
            &mut encoder,
            vec![
                Header::Field {
                    name: Some("hello".parse().unwrap()),
                    value: HeaderValue::from_bytes(b"world").unwrap(),
                },
                Header::Field {
                    name: None,
                    value: HeaderValue::from_bytes(b"zomg").unwrap(),
                },
            ],
        );

        assert_eq!(&[0x40, 0x80 | 4], &res[0..2]);
        assert_eq!("hello", huff_decode(&res[2..6]));
        assert_eq!(0x80 | 4, res[6]);
        assert_eq!("world", huff_decode(&res[7..11]));

        // Next is not indexed
        assert_eq!(&[15, 47, 0x80 | 3], &res[11..14]);
        assert_eq!("zomg", huff_decode(&res[14..]));
    }

    #[test]
    fn compact_rechecks_repeated_values() {
        let mut encoder = Encoder::default();
        encoder.set_policy(HeaderEncodingPolicy::compact());
        let values = [
            ("a", false),
            ("a", true),
            ("", false),
            ("b", false),
            ("a", false),
        ];

        // The public values "a", "" and "b" end up at indices 64, 63 and 62.
        let first = encode_values(&mut encoder, "x", &values);
        assert_eq!(
            &first[..],
            b"\x40\x01x\x01a\x1f\x2f\x01a\x7e\x00\x7e\x01b\xc0"
        );
        let second = encode_values(&mut encoder, "x", &values);
        // Sensitive values use the newest name (62), even if the value
        // matches an older entry (64) or is absent from the table.
        assert_eq!(&second[..], b"\xc0\x1f\x2f\x01a\xbf\xbe\xc0");
        let absent = encode_values(&mut encoder, "x", &[("c", true)]);
        assert_eq!(&absent[..], b"\x1f\x2f\x01c");
        assert_eq!(encoder.table.len(), 3);
    }

    #[test]
    fn limited_indexing_preserves_sensitive_empty_literals_on_exact_matches() {
        let mut encoder = Encoder::default();
        encoder.set_policy(HeaderEncodingPolicy::limited_indexing());
        let mut decoder = crate::hpack::Decoder::default();
        let values = [("", false), ("", true), ("", false)];

        // A static match and a dynamic match both yield a literal for the marked value.
        for (name, expected) in [
            ("accept", &b"\x93\x1f\x04\x80\x93"[..]),
            ("x", &b"\x40\x81\xf3\x80\x1f\x2f\x80\xbe"[..]),
        ] {
            let mut block = encode_values(&mut encoder, name, &values);
            assert_eq!(&block[..], expected, "{name}");
            check_values(&mut decoder, &mut block, name, &values);
        }
    }

    #[test]
    fn compact_preserves_field_boundaries_and_sensitivity() {
        let mut encoder = Encoder::default();
        encoder.set_policy(HeaderEncodingPolicy::compact());
        let mut decoder = crate::hpack::Decoder::default();

        for (name, values) in [
            ("cookie", &[("b=two;  a=one", false)][..]),
            ("cookie", &[("b=two", false), ("a=one", false)]),
            ("cookie", &[("b=two", false), ("a=one", true)]),
            (
                "accept-encoding",
                &[("gzip, deflate", false), ("gzip, deflate", true)],
            ),
        ] {
            let mut block = encode_values(&mut encoder, name, values);
            check_values(&mut decoder, &mut block, name, values);
        }
    }

    #[test]
    fn compact_only_inserts_authority_among_pseudo_headers() {
        use crate::hpack::BytesStr;

        let mut encoder = Encoder::default();
        encoder.set_policy(HeaderEncodingPolicy::compact());
        let fields = || {
            vec![
                method("PATCH"),
                Header::Authority(BytesStr::from_static("a")),
                Header::Path(BytesStr::from_static("/@")),
            ]
        };
        assert_eq!(
            &encode(&mut encoder, fields())[..],
            b"\x02\x05PATCH\x41\x01a\x04\x02/@"
        );
        assert_eq!(
            &encode(&mut encoder, fields())[..],
            b"\x02\x05PATCH\xbe\x04\x02/@"
        );
        assert_eq!(encoder.table.len(), 1);
    }

    #[test]
    fn path_representation_by_policy() {
        use crate::hpack::BytesStr;

        for (policy, prefixes) in [
            (HeaderEncodingPolicy::default(), [0x84, 0x85, 0x04]),
            (HeaderEncodingPolicy::compact(), [0x84, 0x85, 0x04]),
            (HeaderEncodingPolicy::limited_indexing(), [0x04, 0x05, 0x05]),
        ] {
            let mut encoder = Encoder::default();
            encoder.set_policy(policy);
            let mut decoder = crate::hpack::Decoder::default();
            for (path, prefix) in ["/", "/index.html", "/path"].into_iter().zip(prefixes) {
                for _ in 0..2 {
                    let mut block = encode(
                        &mut encoder,
                        vec![Header::Path(BytesStr::from_static(path))],
                    );
                    assert_eq!(block[0], prefix, "{policy:?} {path}");
                    check_values(&mut decoder, &mut block, ":path", &[(path, false)]);
                }
            }
            assert_eq!(encoder.table.len(), 0, "{policy:?}");
        }
    }

    #[test]
    fn limited_indexing_never_indexes_authorization() {
        let mut encoder = Encoder::default();
        encoder.set_policy(HeaderEncodingPolicy::limited_indexing());
        let mut decoder = crate::hpack::Decoder::default();

        // Proxy-Authorization keeps its dynamic index (62) across field blocks.
        for expected in [&b"\x71\x81\x1f"[..], &b"\xbe"[..]] {
            let other = [("a", false)];
            let mut block = encode_values(&mut encoder, "proxy-authorization", &other);
            assert_eq!(&block[..], expected);
            check_values(&mut decoder, &mut block, "proxy-authorization", &other);

            let values = [("en", false), ("", false), ("en", true)];
            let mut block = encode_values(&mut encoder, "authorization", &values);
            assert_eq!(
                &block[..],
                b"\x1f\x08\x82\x2d\x5f\x1f\x08\x80\x1f\x08\x82\x2d\x5f"
            );
            let decoded = [("en", true), ("", true), ("en", true)];
            check_values(&mut decoder, &mut block, "authorization", &decoded);
        }
        assert_eq!(encoder.table.len(), 1);
    }

    #[test]
    fn cookie_indexing_by_value_length() {
        let cookies = [
            ("a=xxxxxxxxxxxxxxxxx", false),
            ("b=xxxxxxxxxxxxxxxxxx", false),
            ("c=xxxxxxxxxxxxxxxxxxx", false),
            ("d=xx", false),
        ];
        assert_eq!(cookies.map(|(value, _)| value.len()), [19, 20, 21, 4]);

        for (policy, expected) in [
            (HeaderEncodingPolicy::default(), ["WWWW", "WWWW"]),
            (HeaderEncodingPolicy::compact(), ["AAAA", "IIII"]),
            (HeaderEncodingPolicy::limited_indexing(), ["NAAN", "NIIN"]),
        ] {
            let mut encoder = Encoder::default();
            encoder.set_policy(policy);
            let mut decoder = crate::hpack::Decoder::default();

            for kinds in expected {
                let mut block = encode_values(&mut encoder, "cookie", &cookies);
                for ((value, _), kind) in cookies.iter().zip(kinds.chars()) {
                    // Check the representation independently of the name index.
                    // https://www.rfc-editor.org/rfc/rfc7541.html#section-6
                    let actual = match block[0] {
                        0x00..=0x0f => 'W',
                        0x10..=0x1f => 'N',
                        0x40..=0x7f => 'A',
                        0x80..=0xff => 'I',
                        byte => panic!("unexpected size update {byte:#x}"),
                    };
                    assert_eq!(actual, kind, "{policy:?} {value}");
                    decoder
                        .decode(&mut std::io::Cursor::new(&mut block), |field| {
                            assert_eq!(field.name().as_slice(), b"cookie");
                            assert_eq!(field.value_slice(), value.as_bytes());
                            assert_eq!(field.is_sensitive(), kind == 'N');
                            std::ops::ControlFlow::Break(())
                        })
                        .unwrap();
                }
                assert!(block.is_empty());
            }
        }
    }

    #[test]
    fn limited_indexing_never_indexes_empty_or_marked_cookies() {
        let mut encoder = Encoder::default();
        encoder.set_policy(HeaderEncodingPolicy::limited_indexing());
        let mut decoder = crate::hpack::Decoder::default();

        // The empty value matches static entry 32, and the marked value
        // matches the preceding dynamic entry.
        let long = "c=xxxxxxxxxxxxxxxxxxx";
        let cookies = [("", false), (long, false), (long, true)];
        let mut block = encode_values(&mut encoder, "cookie", &cookies);
        let decoded = [("", true), (long, false), (long, true)];
        check_values(&mut decoder, &mut block, "cookie", &decoded);
        assert_eq!(encoder.table.len(), 1);
    }

    #[test]
    fn dynamic_name_index_by_policy() {
        let apple: &[u8] = b"\x40\x84\xf2\xb4\x9e\xaa\x84\x1d\x75\xd0\x5f";
        let newest = &b"\x7e\x84\x8c\xb6\x59\xeb"[..];
        let oldest = &b"\x7f\x00\x84\x8c\xb6\x59\xeb"[..];
        for (policy, berry) in [
            (HeaderEncodingPolicy::default(), newest),
            (HeaderEncodingPolicy::compact(), newest),
            (HeaderEncodingPolicy::limited_indexing(), oldest),
        ] {
            let mut encoder = Encoder::default();
            encoder.set_policy(policy);
            let mut decoder = crate::hpack::Decoder::default();

            // With the same history, apple is at 63 and lemon at 62 before berry.
            for (value, expected) in [
                ("apple", apple),
                ("lemon", b"\x7e\x84\xa0\xb4\x9e\xaf"),
                ("berry", berry),
                ("apple", b"\xc0"),
                ("lemon", b"\xbf"),
            ] {
                let values = [(value, false)];
                let mut block = encode_values(&mut encoder, "x-dyn", &values);
                assert_eq!(&block[..], expected, "{policy:?} {value}");
                check_values(&mut decoder, &mut block, "x-dyn", &values);
            }
        }
    }

    #[test]
    fn limited_indexing_dynamic_name_after_eviction() {
        // Three 42-byte entries fit. The second Accept references the
        // first at 63, before lemon evicts it.
        let mut encoder = Encoder::new(128, 0);
        encoder.set_policy(HeaderEncodingPolicy::limited_indexing());
        let mut decoder = crate::hpack::Decoder::new(128);
        for (name, value, sensitive, prefix) in [
            ("accept", "json", false, &b"\x53"[..]),
            ("x-dyn", "apple", false, b"\x40"),
            ("accept", "text", false, b"\x7f\x00"),
            // The marked value uses the name at 64 despite matching 62.
            ("accept", "text", true, b"\x1f\x31"),
            ("accept", "", false, b"\x93"),
            ("x-dyn", "lemon", false, b"\x7f\x00"),
            // Berry references apple (64) as it evicts it. Lemon (63)
            // becomes the oldest name, even for a marked copy of berry.
            ("x-dyn", "berry", false, b"\x7f\x01"),
            ("x-dyn", "berry", true, b"\x1f\x30"),
            ("x-dyn", "apple", false, b"\x7f\x00"),
        ] {
            let values = [(value, sensitive)];
            let mut block = encode_values(&mut encoder, name, &values);
            assert_eq!(
                &block[..prefix.len()],
                prefix,
                "{name} {value} sensitive={sensitive}"
            );
            check_values(&mut decoder, &mut block, name, &values);
        }

        let values = [("lemon", false), ("berry", false), ("apple", false)];
        let mut block = encode_values(&mut encoder, "x-dyn", &values);
        assert_eq!(&block[..], b"\xc0\xbf\xbe");
        check_values(&mut decoder, &mut block, "x-dyn", &values);

        // Both Accept entries have been evicted. Fall back to static name 19.
        let values = [("text", false)];
        let mut block = encode_values(&mut encoder, "accept", &values);
        assert_eq!(block[0], 0x53);
        check_values(&mut decoder, &mut block, "accept", &values);
    }

    #[test]
    fn limited_indexing_half_table_boundary() {
        let mut encoder = Encoder::default();
        encoder.set_policy(HeaderEncodingPolicy::limited_indexing());
        let mut decoder = crate::hpack::Decoder::default();

        // The first two entries occupy 4095 bytes. Larger literals can still
        // use the oldest name (63) without displacing either value.
        let name = "accept";
        for (entry_size, prefix, table_size) in [
            (2047, &b"\x53"[..], 2047),
            (2048, b"\x7e", 4095),
            (2049, b"\x0f\x30", 4095),
            (4097, b"\x0f\x30", 4095),
            (2047, b"\xbf", 4095),
            (2048, b"\xbe", 4095),
        ] {
            let value = "z".repeat(entry_size - 32 - name.len());
            let mut block = encode(&mut encoder, vec![header(name, &value)]);
            assert_eq!(&block[..prefix.len()], prefix, "entry size {entry_size}");
            assert_eq!(encoder.table.size(), table_size);
            check_values(&mut decoder, &mut block, name, &[(&value, false)]);
        }
    }

    #[test]
    fn limited_indexing_minimum_table_capacity() {
        let mut encoder = Encoder::default();
        encoder.set_policy(HeaderEncodingPolicy::limited_indexing());
        let mut decoder = crate::hpack::Decoder::default();
        let values = [("ok", false)];

        for (capacity, expected, table_size) in [
            (127, &b"\x3f\x60\x00\x83\xf2\xb7\x6f\x82\x3f\x5f"[..], 0),
            (128, b"\x3f\x61\x40\x83\xf2\xb7\x6f\x82\x3f\x5f", 37),
            (0, b"\x20\x00\x83\xf2\xb7\x6f\x82\x3f\x5f", 0),
        ] {
            encoder.update_max_size(capacity);
            decoder.queue_size_update(capacity);
            let mut block = encode_values(&mut encoder, "x-q", &values);
            assert_eq!(&block[..], expected, "capacity {capacity}");
            assert_eq!(encoder.table.size(), table_size);
            check_values(&mut decoder, &mut block, "x-q", &values);
        }

        // With indexing disabled, static matches and never-indexed values
        // still take precedence over ordinary literals.
        for (name, value, marked, prefix) in [
            ("accept", "", false, 0x93),
            ("authorization", "a", false, 0x1f),
            ("cookie", "a=b", false, 0x1f),
            ("x-q", "ok", true, 0x10),
        ] {
            let block = encode_values(&mut encoder, name, &[(value, marked)]);
            assert_eq!(block[0], prefix, "{name}");
        }
        assert_eq!(encoder.table.len(), 0);
    }

    #[test]
    fn limited_indexing_keeps_matches_after_table_shrink() {
        let mut encoder = Encoder::default();
        encoder.set_policy(HeaderEncodingPolicy::limited_indexing());
        let mut decoder = crate::hpack::Decoder::default();

        // Both entries fit after shrinking. The 65-byte entry at index 62
        // exceeds half of 128, and a 127-byte table allows no new entries.
        let long = "0123456789012345678901234567";
        let initial = [("a", false), (long, false)];
        let mut block = encode_values(&mut encoder, "x-dyn", &initial);
        check_values(&mut decoder, &mut block, "x-dyn", &initial);
        assert_eq!(encoder.table.size(), 103);

        for (capacity, miss) in [(128, "1123456789012345678901234567"), (127, "b")] {
            encoder.update_max_size(capacity);
            decoder.queue_size_update(capacity);
            let values = [(long, false), (miss, false), ("a", false)];
            let mut block = encode_values(&mut encoder, "x-dyn", &values);
            // After the size update, reuse 62, then name 63, then value 63.
            assert_eq!(&block[2..5], b"\xbe\x0f\x30", "capacity {capacity}");
            assert_eq!(block.last(), Some(&0xbf));
            assert_eq!(encoder.table.size(), 103);
            check_values(&mut decoder, &mut block, "x-dyn", &values);
        }
    }

    #[test]
    fn compact_checks_sensitivity_before_static_and_dynamic_matches() {
        let mut encoder = Encoder::default();
        encoder.set_policy(HeaderEncodingPolicy::compact());
        let mut decoder = crate::hpack::Decoder::default();
        for (name, text, expected) in [
            ("accept", "", &b"\x93\x1f\x04\x00\x93"[..]),
            ("authorization", "@", &b"\x57\x01@\x1f\x08\x01@\xbe"[..]),
        ] {
            let values = [(text, false), (text, true), (text, false)];
            let mut block = encode_values(&mut encoder, name, &values);
            assert_eq!(&block[..], expected);
            check_values(&mut decoder, &mut block, name, &values);
        }
        assert_eq!(encoder.table.len(), 1);
        let empty = encode(
            &mut encoder,
            vec![
                Header::Authority(crate::hpack::BytesStr::from_static("")),
                header("cookie", ""),
                header("accept-encoding", ""),
            ],
        );
        assert_eq!(&empty[..], b"\x81\xa0\x50\x00");
    }

    #[test]
    fn compact_reuses_each_cookie_independently() {
        let mut encoder = Encoder::default();
        encoder.set_policy(HeaderEncodingPolicy::compact());
        let mut decoder = crate::hpack::Decoder::default();
        let cookies = [("b=@", false), ("a=@", false)];
        for expected in [&b"\x60\x03b=@\x60\x03a=@"[..], &b"\xbf\xbe"[..]] {
            let mut block = encode_values(&mut encoder, "cookie", &cookies);
            assert_eq!(&block[..], expected);
            check_values(&mut decoder, &mut block, "cookie", &cookies);
        }
        assert_eq!(encoder.table.len(), 2);
    }

    #[test]
    fn compact_uses_the_name_before_eviction_and_reinserts_after_clearing() {
        // "x" plus one byte fits exactly. A two-byte value exceeds the limit.
        let mut encoder = Encoder::new(34, 0);
        encoder.set_policy(HeaderEncodingPolicy::compact());
        let mut decoder = crate::hpack::Decoder::new(34);
        let initial = [("a", false), ("b", false), ("@@", true), ("b", false)];
        let mut block = encode_values(&mut encoder, "x", &initial);
        assert_eq!(&block[..], b"\x40\x01x\x01a\x7e\x01b\x1f\x2f\x02@@\xbe");
        check_values(&mut decoder, &mut block, "x", &initial);

        // The second value has no name in HeaderMap. Its predecessor
        // evicted the entry whose name it used, so spell out "x" again.
        let oversized = [("@@", false), ("@@", false)];
        let mut block = encode_values(&mut encoder, "x", &oversized);
        assert_eq!(&block[..], b"\x7e\x02@@\x40\x01x\x02@@");
        check_values(&mut decoder, &mut block, "x", &oversized);
        assert_eq!(encoder.table.len(), 0);
        assert_eq!(encoder.table.size(), 0);

        let next = [("b", false), ("b", false)];
        let mut block = encode_values(&mut encoder, "x", &next);
        assert_eq!(&block[..], b"\x40\x01x\x01b\xbe");
        check_values(&mut decoder, &mut block, "x", &next);
        assert_eq!(encoder.table.size(), 34);
    }

    #[test]
    fn compact_zero_capacity_still_writes_incremental_literals() {
        let mut encoder = Encoder::default();
        encoder.set_policy(HeaderEncodingPolicy::compact());
        encoder.update_max_size(0);
        let mut decoder = crate::hpack::Decoder::default();
        let values = [("@", false), ("@", false)];
        for (name, expected) in [
            ("cookie", &b"\x20\x60\x01@\x60\x01@"[..]),
            ("x", &b"\x40\x01x\x01@\x40\x01x\x01@"[..]),
        ] {
            let mut block = encode_values(&mut encoder, name, &values);
            assert_eq!(&block[..], expected);
            check_values(&mut decoder, &mut block, name, &values);
        }
        assert_eq!(encoder.table.len(), 0);
        assert_eq!(encoder.table.size(), 0);
    }

    #[test]
    fn test_large_size_update() {
        let mut encoder = Encoder::default();
        encoder.set_max_allowed_size(usize::MAX);

        encoder.update_max_size(1912930560);
        assert_eq!(Some(SizeUpdate::One(1912930560)), encoder.size_update);

        let mut dst = BytesMut::with_capacity(6);
        encoder.encode_size_updates(&mut dst);
        assert_eq!([63, 225, 129, 148, 144, 7], &dst[..]);
    }

    #[test]
    fn test_large_size_update_is_capped() {
        let mut encoder = Encoder::new(0, 0);

        encoder.update_max_size(1912930560);
        assert_eq!(
            Some(SizeUpdate::One(DEFAULT_MAX_ALLOWED_SIZE)),
            encoder.size_update
        );

        let mut dst = BytesMut::with_capacity(3);
        encoder.encode_size_updates(&mut dst);
        assert_eq!([63, 225, 31], &dst[..]);
        assert_eq!(DEFAULT_MAX_ALLOWED_SIZE, encoder.table.max_size());
    }

    #[test]
    #[ignore]
    fn test_evicted_overflow() {
        // Not sure what the best way to do this is.
    }

    fn encode(e: &mut Encoder, hdrs: Vec<Header<Option<HeaderName>>>) -> BytesMut {
        let mut dst = BytesMut::with_capacity(1024);
        e.encode(hdrs, &mut dst);
        dst
    }

    fn encode_values(
        encoder: &mut Encoder,
        name: &'static str,
        values: &[(&'static str, bool)],
    ) -> BytesMut {
        let mut fields = HeaderMap::new();
        for &(text, sensitive) in values {
            let mut value = HeaderValue::from_static(text);
            value.set_sensitive(sensitive);
            fields.append(name, value);
        }
        let mut block = BytesMut::new();
        encoder.encode(
            fields
                .into_iter()
                .map(|(name, value)| Header::Field { name, value }),
            &mut block,
        );
        block
    }

    fn check_values(
        decoder: &mut crate::hpack::Decoder,
        block: &mut BytesMut,
        name: &str,
        values: &[(&str, bool)],
    ) {
        let mut expected = values.iter();
        decoder
            .decode(&mut std::io::Cursor::new(block), |field| {
                let &(text, sensitive) = expected.next().expect("unexpected extra field");
                assert_eq!(field.name().as_slice(), name.as_bytes());
                assert_eq!(field.value_slice(), text.as_bytes());
                assert_eq!(field.is_sensitive(), sensitive, "{name} = {text}");
                std::ops::ControlFlow::Continue(())
            })
            .unwrap();
        assert!(expected.next().is_none());
    }

    fn method(s: &str) -> Header<Option<HeaderName>> {
        Header::Method(Method::from_bytes(s.as_bytes()).unwrap())
    }

    fn header(name: &str, val: &str) -> Header<Option<HeaderName>> {
        let name = HeaderName::from_bytes(name.as_bytes()).unwrap();
        let value = HeaderValue::from_bytes(val.as_bytes()).unwrap();

        Header::Field {
            name: Some(name),
            value,
        }
    }

    fn huff_decode(src: &[u8]) -> BytesMut {
        let mut buf = BytesMut::new();
        huffman::decode(src, &mut buf).unwrap()
    }
}
