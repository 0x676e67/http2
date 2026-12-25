use crate::codec::UserError;
use crate::frame::{Priorities, Priority, PseudoOrder, Reason, StreamId};
use crate::{client, server, tracing};

use crate::frame::DEFAULT_INITIAL_WINDOW_SIZE;
use crate::proto::*;

use bytes::Bytes;
use futures_core::Stream;
use std::io;
use std::marker::PhantomData;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use std::vec::IntoIter;
use tokio::io::{AsyncRead, ReadBuf};

/// An H2 connection
#[derive(Debug)]
pub(crate) struct Connection<T, P, B: Buf = Bytes>
where
    P: Peer,
{
    /// Read / write frame values
    codec: Codec<T, Prioritized<B>>,

    inner: ConnectionInner<P, B>,
}

// Extracted part of `Connection` which does not depend on `T`. Reduces the amount of duplicated
// method instantiations.
#[derive(Debug)]
struct ConnectionInner<P, B: Buf = Bytes>
where
    P: Peer,
{
    /// Tracks the connection level state transitions.
    state: State,

    /// An error to report back once complete.
    ///
    /// This exists separately from State in order to support
    /// graceful shutdown.
    error: Option<frame::GoAway>,

    /// Pending GOAWAY frames to write.
    go_away: GoAway,

    /// A refused stream to reset before receiving another frame.
    pending_refusal: Option<StreamId>,

    /// Ping/pong handler
    ping_pong: PingPong,

    /// Whether bytes were read since `take_read_activity` was last called.
    read_activity: bool,

    /// Connection settings
    settings: Settings,

    /// Stream state handler
    streams: Streams<B, P>,

    /// A `tracing` span tracking the lifetime of the connection.
    #[cfg(feature = "tracing")]
    span: ::tracing::Span,

    /// Client or server
    _phantom: PhantomData<P>,
}

struct DynConnection<'a, B: Buf = Bytes> {
    state: &'a mut State,

    go_away: &'a mut GoAway,

    streams: DynStreams<'a, B>,

    error: &'a mut Option<frame::GoAway>,

    ping_pong: &'a mut PingPong,
}

#[derive(Debug, Clone)]
pub(crate) struct Config {
    pub next_stream_id: StreamId,
    pub initial_max_send_streams: usize,
    pub max_send_buffer_size: usize,
    pub reset_stream_duration: Duration,
    pub reset_stream_max: Option<usize>,
    pub remote_reset_stream_max: usize,
    pub local_error_reset_streams_max: Option<usize>,
    pub settings: frame::Settings,
    pub data_frame_budget: DataFrameBudget,
    pub headers_pseudo_order: Option<PseudoOrder>,
    pub headers_priority_policy: HeadersPriorityPolicy,
    pub priorities: Option<Priorities>,
    pub preface_ping: Option<Duration>,
    pub preface_ping_timeout: Option<Duration>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum DataFrameBudget {
    Auto,
    Configured(usize),
}

impl DataFrameBudget {
    pub(crate) fn resolve(self, connection_window: Option<WindowSize>) -> usize {
        match self {
            Self::Configured(budget) => budget,
            Self::Auto => {
                let window = connection_window.unwrap_or(DEFAULT_INITIAL_WINDOW_SIZE);
                let budget = window as usize / 2;

                budget.max(DEFAULT_DATA_FRAME_BUDGET)
            }
        }
    }

    pub(crate) fn is_auto(self) -> bool {
        matches!(self, Self::Auto)
    }
}

#[derive(Debug)]
enum State {
    /// The client connection item still needs its optional WINDOW_UPDATE and
    /// configured PRIORITY frames.
    ClientInitialSend {
        /// Configured PRIORITY frames to encode after the optional connection
        /// WINDOW_UPDATE. RFC 9113 deprecates this signal but retains its frame
        /// definition for RFC 7540 interoperability; see sections 5.3.2 and 6.3:
        /// https://www.rfc-editor.org/rfc/rfc9113.html#section-5.3.2
        /// https://www.rfc-editor.org/rfc/rfc9113.html#section-6.3
        pending_priorities: Option<IntoIter<Priority>>,
    },

    /// The client connection item is being encoded or written.
    ///
    /// Request frames remain queued until this item is fully written. The codec
    /// can still contain unwritten bytes after `pending_priorities` becomes
    /// `None`.
    ClientInitialWrite {
        /// PRIORITY frames not yet encoded into the connection item.
        pending_priorities: Option<IntoIter<Priority>>,
    },

    /// Currently open in a sane state
    Open,

    /// The codec must be flushed
    Closing(Reason, Initiator),

    /// In a closed state
    Closed(Reason, Initiator),
}

impl<T, P, B> Connection<T, P, B>
where
    T: AsyncRead + AsyncWrite + Unpin,
    P: Peer,
    B: Buf,
{
    pub fn new(codec: Codec<T, Prioritized<B>>, mut config: Config) -> Connection<T, P, B> {
        fn streams_config(config: &mut Config) -> streams::Config {
            let remote_max_initiated = config
                .settings
                .max_concurrent_streams()
                .map(|max| max as usize);
            streams::Config {
                initial_max_send_streams: config.initial_max_send_streams,
                local_max_buffer_size: config.max_send_buffer_size,
                max_header_list_size: config.settings.max_header_list_size(),
                local_next_stream_id: config.next_stream_id,
                local_push_enabled: config.settings.is_push_enabled().unwrap_or(true),
                extended_connect_protocol_enabled: config
                    .settings
                    .is_extended_connect_protocol_enabled()
                    .unwrap_or(false),
                local_reset_duration: config.reset_stream_duration,
                local_reset_max: config.reset_stream_max.unwrap_or_else(|| {
                    remote_max_initiated
                        .map(|max| {
                            max.saturating_mul(RESET_STREAM_LIMIT_MULTIPLIER)
                                .max(MIN_DEFAULT_RESET_STREAM_MAX)
                        })
                        .unwrap_or(DEFAULT_RESET_STREAM_MAX)
                }),
                remote_reset_max: config.remote_reset_stream_max,
                remote_init_window_sz: DEFAULT_INITIAL_WINDOW_SIZE,
                remote_max_initiated,
                local_max_error_reset_streams: config.local_error_reset_streams_max,
                data_frame_budget: config.data_frame_budget,
                headers_priority_policy: std::mem::take(&mut config.headers_priority_policy),
                headers_pseudo_order: config.headers_pseudo_order.clone(),
            }
        }
        let state = if P::r#dyn().is_server() {
            State::Open
        } else {
            let pending_priorities = config
                .priorities
                .take()
                .filter(|priorities| !priorities.is_empty())
                .map(IntoIterator::into_iter);
            State::ClientInitialSend { pending_priorities }
        };
        let streams = Streams::new(streams_config(&mut config));
        #[cfg(feature = "tracing")]
        let span = ::tracing::debug_span!(parent: None, "Connection", peer = %P::NAME);
        #[cfg(feature = "tracing")]
        span.follows_from(::tracing::Span::current());

        Connection {
            codec,
            inner: ConnectionInner {
                state,
                error: None,
                go_away: GoAway::new(),
                pending_refusal: None,
                ping_pong: PingPong::new(config.preface_ping, config.preface_ping_timeout),
                read_activity: false,
                settings: Settings::new(config.settings),
                streams,
                #[cfg(feature = "tracing")]
                span,
                _phantom: PhantomData,
            },
        }
    }

    /// connection flow control
    pub(crate) fn set_target_window_size(&mut self, size: WindowSize) {
        let _res = self.inner.streams.set_target_connection_window_size(size);
        // TODO: proper error handling
        debug_assert!(_res.is_ok());
    }

    /// Send a new SETTINGS frame with an updated initial window size.
    pub(crate) fn set_initial_window_size(&mut self, size: WindowSize) -> Result<(), UserError> {
        let mut settings = frame::Settings::default();
        settings.set_initial_window_size(Some(size));
        self.inner.settings.send_settings(settings)
    }

    /// Send a new SETTINGS frame with extended CONNECT protocol enabled.
    pub(crate) fn set_enable_connect_protocol(&mut self) -> Result<(), UserError> {
        let mut settings = frame::Settings::default();
        settings.set_enable_connect_protocol(Some(1));
        self.inner.settings.send_settings(settings)
    }

    /// Returns the maximum number of concurrent streams that may be initiated
    /// by this peer.
    pub(crate) fn max_send_streams(&self) -> usize {
        self.inner.streams.max_send_streams()
    }

    /// Returns the maximum number of concurrent streams that may be initiated
    /// by the remote peer.
    pub(crate) fn max_recv_streams(&self) -> usize {
        self.inner.streams.max_recv_streams()
    }

    #[cfg(feature = "unstable")]
    pub fn num_wired_streams(&self) -> usize {
        self.inner.streams.num_wired_streams()
    }

    /// Returns `Ready` when the connection is ready to receive a frame.
    ///
    /// Returns `Error` as this may raise errors that are caused by delayed
    /// processing of received frames.
    fn poll_ready(&mut self, cx: &mut Context) -> Poll<Result<(), Error>> {
        #[cfg(feature = "tracing")]
        let _e = self.inner.span.enter();
        let _span = tracing::trace_span!("poll_ready");
        // A preface PING armed by an already buffered frame goes first.
        self.inner
            .ping_pong
            .send_pending_preface_ping(cx, &mut self.codec)?;
        // The order of these calls don't really matter too much
        ready!(self.inner.ping_pong.send_pending_pong(cx, &mut self.codec))?;
        // A shutdown PING follows its GOAWAY.
        if !self.inner.go_away.has_pending() {
            self.inner
                .ping_pong
                .send_pending_ping(cx, &mut self.codec)?;
        }
        ready!(
            self.inner
                .settings
                .poll_send(cx, &mut self.codec, &mut self.inner.streams)
        )?;
        if let Some(id) = self.inner.pending_refusal {
            // Keep the refusal pending if making room requires socket progress.
            ready!(self.codec.poll_send_capacity(cx))?;
            self.inner.streams.count_pending_refusal()?;
            self.codec
                .buffer(frame::Reset::new(id, Reason::REFUSED_STREAM).into())
                .expect("invalid RST_STREAM frame");
            self.inner.pending_refusal = None;
        }

        Poll::Ready(Ok(()))
    }

    /// Send any pending GOAWAY frames.
    ///
    /// This will return `Some(reason)` if the connection should be closed
    /// afterwards. If this is a graceful shutdown, this returns `None`.
    fn poll_go_away(&mut self, cx: &mut Context) -> Poll<Option<io::Result<Reason>>> {
        self.inner.go_away.send_pending_go_away(cx, &mut self.codec)
    }

    /// Drops incoming bytes while our last frames wait to be written: the peer
    /// may wait for us to read before it reads them.
    ///
    /// The bytes skip the codec, as no frame is read after this, but still
    /// count as reads, for read activity and the preface PING timeout.
    // Out of line, so the scratch buffer stays off the stack of `poll`.
    #[cold]
    #[inline(never)]
    fn discard_input(&mut self, cx: &mut Context) {
        let mut scratch = [0; 8 * 1024];
        loop {
            let mut buf = ReadBuf::new(&mut scratch);
            match Pin::new(self.codec.get_mut()).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) if !buf.filled().is_empty() => {
                    self.inner.read_activity = true;
                    self.inner.ping_pong.record_read();
                }
                // Stop on EOF or an error, and wait for the write side.
                _ => return,
            }
        }
    }

    pub fn go_away_from_user(&mut self, e: Reason) {
        self.inner.as_dyn().go_away_from_user(e)
    }

    fn take_error(&mut self, ours: Reason, initiator: Initiator) -> Result<(), Error> {
        let (debug_data, theirs) = self
            .inner
            .error
            .take()
            .as_ref()
            .map_or((Bytes::new(), Reason::NO_ERROR), |frame| {
                (frame.debug_data().clone(), frame.reason())
            });

        match (ours, theirs) {
            (Reason::NO_ERROR, Reason::NO_ERROR) => Ok(()),
            (ours, Reason::NO_ERROR) => Err(Error::GoAway(Bytes::new(), ours, initiator)),
            // If both sides reported an error, give their
            // error back to th user. We assume our error
            // was a consequence of their error, and less
            // important.
            (_, theirs) => Err(Error::remote_go_away(debug_data, theirs)),
        }
    }

    /// Closes the connection by transitioning to a GOAWAY state
    /// iff there are no streams or references
    pub fn maybe_close_connection_if_no_streams(&mut self) {
        // If we poll() and realize that there are no streams or references
        // then we can close the connection by transitioning to GOAWAY. The
        // client initial state performs this check once its connection item
        // has been written.
        if matches!(self.inner.state, State::Open)
            && !self.inner.streams.has_streams_or_other_references()
        {
            self.inner.as_dyn().go_away_now(Reason::NO_ERROR);
        }
    }

    /// Checks if there are any streams
    pub fn has_streams(&self) -> bool {
        self.inner.streams.has_streams()
    }

    /// Checks if there are any streams or references left
    pub fn has_streams_or_other_references(&self) -> bool {
        // If we poll() and realize that there are no streams or references
        // then we can close the connection by transitioning to GOAWAY
        self.inner.streams.has_streams_or_other_references()
    }

    pub(crate) fn take_user_pings(&mut self) -> Option<UserPings> {
        self.inner.ping_pong.take_user_pings()
    }

    /// Writes the client connection-level item before draining request frames.
    ///
    /// This method is called only by `Connection::poll`. Like the upstream
    /// handshake write, it waits for write progress instead of introducing a
    /// separate receive loop while the connection-level item is pending.
    fn advance_client_initial_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        if matches!(&self.inner.state, State::ClientInitialSend { .. }) {
            if let Err(err) = self
                .inner
                .streams
                .buffer_client_initial_window_update(&mut self.codec)
            {
                return Poll::Ready(self.inner.as_dyn().handle_poll2_result(Err(err.into())));
            }

            let pending_priorities = match &mut self.inner.state {
                State::ClientInitialSend { pending_priorities } => pending_priorities.take(),
                _ => None,
            };
            self.inner.state = State::ClientInitialWrite { pending_priorities };
            tracing::debug!(
                "client connection preface, settings, and optional window update ready"
            );
        } else if !matches!(&self.inner.state, State::ClientInitialWrite { .. }) {
            return Poll::Ready(Ok(()));
        }

        // Append configured legacy RFC 7540 PRIORITY nodes after the optional
        // WINDOW_UPDATE. Keeping them in the connection item sends them once
        // and prevents them from entering a request stream queue.
        loop {
            if !self.codec.has_send_capacity() {
                match self.codec.poll_write_buffered(cx) {
                    Poll::Ready(Ok(())) => continue,
                    Poll::Ready(Err(err)) => {
                        return Poll::Ready(
                            self.inner.as_dyn().handle_poll2_result(Err(err.into())),
                        );
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }

            let priority = match &mut self.inner.state {
                State::ClientInitialWrite { pending_priorities } => {
                    let priority = pending_priorities.as_mut().and_then(Iterator::next);
                    if priority.is_none() {
                        *pending_priorities = None;
                    }
                    priority
                }
                _ => None,
            };

            match priority {
                Some(priority) => {
                    tracing::trace!(?priority, "buffering client initial PRIORITY");
                    if let Err(err) = self.codec.buffer(priority.into()) {
                        let err = io::Error::new(io::ErrorKind::InvalidInput, err);
                        return Poll::Ready(
                            self.inner.as_dyn().handle_poll2_result(Err(err.into())),
                        );
                    }
                }
                None => break,
            }
        }

        #[cfg(feature = "tracing")]
        let _span1 = self.inner.span.clone().entered();
        #[cfg(feature = "tracing")]
        let _span2 = tracing::trace_span!("advance_client_initial_send");

        match self.codec.poll_write_buffered(cx) {
            Poll::Ready(Ok(())) => {
                tracing::debug!(
                    "client initial connection write complete; entering normal polling"
                );
                self.inner.state = State::Open;
                self.codec.start_one_frame_per_write();
                self.maybe_close_connection_if_no_streams();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => {
                Poll::Ready(self.inner.as_dyn().handle_poll2_result(Err(err.into())))
            }
            Poll::Pending => {
                tracing::debug!("client initial connection write blocked");
                Poll::Pending
            }
        }
    }

    /// Advances the internal state of the connection.
    pub fn poll(&mut self, cx: &mut Context) -> Poll<Result<(), Error>> {
        // XXX(eliza): cloning the span is unfortunately necessary here in
        // order to placate the borrow checker — `self` is mutably borrowed by
        // `poll2`, which means that we can't borrow `self.span` to enter it.
        // The clone is just an atomic ref bump.
        #[cfg(feature = "tracing")]
        let _span1 = self.inner.span.clone().entered();
        let _span2 = tracing::trace_span!("poll");

        loop {
            tracing::trace!(connection.state = ?self.inner.state);
            // TODO: probably clean up this glob of code
            match self.inner.state {
                State::ClientInitialSend { .. } | State::ClientInitialWrite { .. } => {
                    ready!(self.advance_client_initial_send(cx))?;
                    continue;
                }
                // When open, continue to poll a frame
                State::Open => {
                    let polled = self.poll2(cx);
                    // Reads reset the idle time before a preface PING can be
                    // armed below, and move its timeout, even if they close
                    // the connection.
                    if self.codec.take_read_activity() {
                        self.inner.ping_pong.record_read();
                        self.inner.read_activity = true;
                    }

                    let result = match polled {
                        Poll::Ready(result) => result,
                        // The connection is not ready to make progress
                        Poll::Pending => {
                            // A preface PING left unanswered with no reads for
                            // its timeout fails the connection. A GOAWAY still
                            // waiting for room when it expires, this one
                            // included, moves to closing without being written
                            // and keeps its reason.
                            if self.preface_ping_expired() {
                                let reason = self
                                    .inner
                                    .go_away
                                    .going_away()
                                    .map_or(Reason::PROTOCOL_ERROR, |going_away| {
                                        going_away.reason()
                                    });
                                self.inner.as_dyn().handle_go_away(
                                    reason,
                                    Bytes::from_static(b"Failed ping."),
                                    Initiator::Library,
                                );
                                continue;
                            }

                            // Frames that may rely on received SETTINGS
                            // follow their ACK.
                            ready!(self.inner.settings.poll_send_acks(cx, &mut self.codec))
                                .map_err(|err| {
                                    self.remote_go_away_if_idle().unwrap_or_else(|| err.into())
                                })?;

                            // Ensure all window updates have been sent.
                            //
                            // This will also handle flushing `self.codec`
                            ready!(self.inner.streams.poll_complete(
                                cx,
                                &mut self.codec,
                                self.inner.ping_pong.preface_ping_mut()
                            ))
                            .map_err(|err| {
                                self.remote_go_away_if_idle().unwrap_or_else(|| err.into())
                            })?;

                            if (self.inner.error.is_some()
                                || self.inner.go_away.should_close_on_idle())
                                && !self.inner.streams.has_streams()
                            {
                                self.inner.as_dyn().go_away_now(Reason::NO_ERROR);
                                continue;
                            }

                            // An idle connection keeps no grown write buffer.
                            self.codec
                                .release_write_buffer(|| !self.inner.streams.has_streams());

                            return Poll::Pending;
                        }
                    };

                    if matches!(&result, Err(Error::Io(..)))
                        && let Some(err) = self.remote_go_away_if_idle()
                    {
                        return Poll::Ready(Err(err));
                    }

                    self.inner.as_dyn().handle_poll2_result(result)?
                }
                State::Closing(reason, initiator) => {
                    tracing::trace!("connection closing after flush");
                    // Flush/shutdown the codec, without waiting for a peer
                    // that timed out a preface PING.
                    let shutdown = self.codec.shutdown(cx).map_err(|err| {
                        self.remote_go_away_if_idle().unwrap_or_else(|| err.into())
                    })?;
                    if shutdown.is_pending() && !self.preface_ping_expired() {
                        self.discard_input(cx);
                        return Poll::Pending;
                    }

                    // Transition the state to error
                    self.inner.state = State::Closed(reason, initiator);
                }
                State::Closed(reason, initiator) => {
                    return Poll::Ready(self.take_error(reason, initiator));
                }
            }
        }
    }

    fn poll2(&mut self, cx: &mut Context) -> Poll<Result<(), Error>> {
        // This happens outside of the loop to prevent needing to do a clock
        // check and then comparison of the queue possibly multiple times a
        // second (and thus, the clock wouldn't have changed enough to matter).
        self.clear_expired_reset_streams();

        loop {
            // First, ensure that the `Connection` is able to receive a frame
            //
            // The order here matters:
            // - poll_go_away may buffer a graceful shutdown GOAWAY frame
            // - If it has, we've also added a PING to be sent in poll_ready
            let go_away = self.poll_go_away(cx);
            if go_away.is_pending() {
                // Only a GOAWAY that closes the connection waits for room.
                self.discard_input(cx);
            }
            if let Some(reason) = ready!(go_away?) {
                if self.inner.go_away.should_close_now() {
                    if self.inner.go_away.is_user_initiated() {
                        // A user initiated abrupt shutdown shouldn't return
                        // the same error back to the user.
                        return Poll::Ready(Ok(()));
                    } else {
                        return Poll::Ready(Err(Error::library_go_away(reason)));
                    }
                }
                // Only NO_ERROR should be waiting for idle
                debug_assert_eq!(
                    reason,
                    Reason::NO_ERROR,
                    "graceful GOAWAY should be NO_ERROR"
                );
            }
            ready!(self.poll_ready(cx))?;

            match self
                .inner
                .as_dyn()
                .recv_frame(ready!(Pin::new(&mut self.codec).poll_next(cx)?))?
            {
                ReceivedFrame::Settings(frame) => {
                    self.inner.settings.recv_settings(
                        frame,
                        &mut self.codec,
                        &mut self.inner.streams,
                    )?;
                }
                ReceivedFrame::Refused(id) => {
                    debug_assert!(self.inner.pending_refusal.is_none());
                    self.inner.pending_refusal = Some(id);
                }
                ReceivedFrame::Continue => (),
                ReceivedFrame::Done => {
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }

    fn clear_expired_reset_streams(&mut self) {
        self.inner.streams.clear_expired_reset_streams();
    }

    /// Returns whether bytes were read since the last call.
    pub(crate) fn take_read_activity(&mut self) -> bool {
        // Reads not yet moved here by `poll` stay in the codec.
        std::mem::take(&mut self.inner.read_activity) | self.codec.take_read_activity()
    }

    /// Returns when the unanswered preface PING times out, unless a GOAWAY of
    /// the user's own waits to be written.
    pub(crate) fn preface_ping_deadline(&self) -> Option<Instant> {
        let checked = match self.inner.state {
            State::Open => !self.inner.go_away.is_user_initiated(),
            State::Closing(..) => !self.inner.go_away.is_user_buffered(),
            _ => false,
        };
        checked.then(|| self.inner.ping_pong.preface_ping_deadline())?
    }

    fn preface_ping_expired(&self) -> bool {
        self.preface_ping_deadline()
            .is_some_and(|deadline| deadline <= Instant::now())
    }

    /// Returns the remote extended CONNECT setting, or `None` before its initial SETTINGS.
    pub(crate) fn remote_extended_connect(&self) -> Option<bool> {
        self.inner.settings.remote_extended_connect()
    }

    fn remote_go_away_if_idle(&self) -> Option<Error> {
        let frame = self.inner.error.as_ref()?;
        if frame.reason() == Reason::NO_ERROR || self.inner.streams.has_streams() {
            return None;
        }

        // Preserve the peer's shutdown reason if transport I/O fails after
        // all streams have finished or been rejected.
        Some(Error::remote_go_away(
            frame.debug_data().clone(),
            frame.reason(),
        ))
    }
}

impl<P, B> ConnectionInner<P, B>
where
    P: Peer,
    B: Buf,
{
    fn as_dyn(&mut self) -> DynConnection<'_, B> {
        let ConnectionInner {
            state,
            go_away,
            streams,
            error,
            ping_pong,
            ..
        } = self;
        let streams = streams.as_dyn();
        DynConnection {
            state,
            go_away,
            streams,
            error,
            ping_pong,
        }
    }
}

impl<B> DynConnection<'_, B>
where
    B: Buf,
{
    fn go_away(&mut self, id: StreamId, e: Reason) {
        let frame = frame::GoAway::new(id, e);
        self.streams.send_go_away(id);
        self.go_away.go_away(frame);
    }

    /// Closes the connection with a GOAWAY of `e`, unless an error GOAWAY
    /// already closes it: that one keeps its reason, even while it waits for
    /// room.
    fn go_away_now(&mut self, e: Reason) {
        if self
            .go_away
            .going_away()
            .is_some_and(|going_away| going_away.reason() != Reason::NO_ERROR)
        {
            return;
        }
        let last_processed_id = self.streams.last_processed_id();
        let frame = frame::GoAway::new(last_processed_id, e);
        self.go_away.go_away_now(frame);
    }

    fn go_away_now_data(&mut self, e: Reason, data: Bytes) {
        let last_processed_id = self.streams.last_processed_id();
        let frame = frame::GoAway::with_debug_data(last_processed_id, e, data);
        self.go_away.go_away_now(frame);
    }

    fn go_away_from_user(&mut self, e: Reason) {
        let last_processed_id = self.streams.last_processed_id();
        let frame = frame::GoAway::new(last_processed_id, e);
        self.go_away.go_away_from_user(frame);

        // Notify all streams of reason we're abruptly closing.
        self.streams.handle_error(Error::user_go_away(e));
    }

    fn handle_poll2_result(&mut self, result: Result<(), Error>) -> Result<(), Error> {
        match result {
            // The connection has shutdown normally
            Ok(()) => {
                *self.state = State::Closing(Reason::NO_ERROR, Initiator::Library);
                Ok(())
            }
            // Attempting to read a frame resulted in a connection level
            // error. This is handled by setting a GOAWAY frame followed by
            // terminating the connection.
            Err(Error::GoAway(debug_data, reason, initiator)) => {
                self.handle_go_away(reason, debug_data, initiator);
                Ok(())
            }
            // Attempting to read a frame resulted in a stream level error.
            // Locally detected stream errors are reported to the peer with
            // RST_STREAM. Remotely initiated resets have already been applied
            // by the streams state machine and must not be echoed back.
            Err(Error::Reset(id, reason, initiator)) => {
                if initiator == Initiator::Remote {
                    tracing::trace!(?id, ?reason, ?initiator, "stream reset");
                    return Ok(());
                }

                debug_assert_eq!(initiator, Initiator::Library);
                tracing::trace!(?id, ?reason, ?initiator, "stream error");
                match self.streams.send_reset(id, reason) {
                    Ok(()) => (),
                    Err(crate::proto::error::GoAway { debug_data, reason }) => {
                        self.handle_go_away(reason, debug_data, Initiator::Library);
                    }
                }
                Ok(())
            }
            // Attempting to read a frame resulted in an I/O error. All
            // active streams must be reset.
            //
            // TODO: Are I/O errors recoverable?
            Err(Error::Io(kind, inner)) => {
                tracing::debug!(error = ?kind, "Connection::poll; IO error");
                let e = Error::Io(kind, inner);

                // Reset all active streams
                self.streams.handle_error(e.clone());

                // Some client implementations drop the connections without notifying its peer
                // Attempting to read after the client dropped the connection results in UnexpectedEof
                // If as a server, we don't have anything more to send, just close the connection
                // without error
                //
                // See https://github.com/hyperium/hyper/issues/3427
                if self.streams.is_buffer_empty()
                    && matches!(kind, io::ErrorKind::UnexpectedEof)
                    && (self.streams.is_server()
                        || self.error.as_ref().map(|f| f.reason() == Reason::NO_ERROR)
                            == Some(true))
                {
                    *self.state = State::Closed(Reason::NO_ERROR, Initiator::Library);
                    return Ok(());
                }

                // Return the error
                Err(e)
            }
        }
    }

    fn handle_go_away(&mut self, reason: Reason, debug_data: Bytes, initiator: Initiator) {
        let e = Error::GoAway(debug_data.clone(), reason, initiator);
        tracing::debug!(error = ?e, "Connection::poll; connection error");

        // We may have already sent a GOAWAY for this error,
        // if so, don't send another, just flush and close up.
        if self
            .go_away
            .going_away()
            .is_some_and(|frame| frame.reason() == reason)
        {
            tracing::trace!("    -> already going away");
            *self.state = State::Closing(reason, initiator);
            return;
        }

        // Reset all active streams
        self.streams.handle_error(e);
        self.go_away_now_data(reason, debug_data);
    }

    fn recv_frame(&mut self, frame: Option<Frame>) -> Result<ReceivedFrame, Error> {
        use crate::frame::Frame::*;
        match frame {
            Some(Headers(frame)) => {
                tracing::trace!(?frame, "recv HEADERS");
                match self.streams.recv_headers(frame)? {
                    streams::RecvOutcome::Processed => (),
                    streams::RecvOutcome::Refused(id) => return Ok(ReceivedFrame::Refused(id)),
                }
            }
            Some(Data(frame)) => {
                tracing::trace!(?frame, "recv DATA");
                self.streams.recv_data(frame)?;
            }
            Some(Reset(frame)) => {
                tracing::trace!(?frame, "recv RST_STREAM");
                self.streams.recv_reset(frame)?;
            }
            Some(PushPromise(frame)) => {
                tracing::trace!(?frame, "recv PUSH_PROMISE");
                match self.streams.recv_push_promise(frame)? {
                    streams::RecvOutcome::Processed => (),
                    streams::RecvOutcome::Refused(id) => return Ok(ReceivedFrame::Refused(id)),
                }
            }
            Some(Settings(frame)) => {
                tracing::trace!(?frame, "recv SETTINGS");
                return Ok(ReceivedFrame::Settings(frame));
            }
            Some(GoAway(frame)) => {
                tracing::trace!(?frame, "recv GOAWAY");
                // This should prevent starting new streams,
                // but should allow continuing to process current streams
                // until they are all EOS. Once they are, State should
                // transition to GoAway.
                self.streams.recv_go_away(&frame)?;
                *self.error = Some(frame);
            }
            Some(Ping(frame)) => {
                tracing::trace!(?frame, "recv PING");
                let status = self.ping_pong.recv_ping(frame);
                if status.is_shutdown() {
                    assert!(
                        self.go_away.is_going_away(),
                        "received unexpected shutdown ping"
                    );

                    let last_processed_id = self.streams.last_processed_id();
                    self.go_away(last_processed_id, Reason::NO_ERROR);
                }
            }
            Some(WindowUpdate(frame)) => {
                tracing::trace!(?frame, "recv WINDOW_UPDATE");
                self.streams.recv_window_update(frame)?;
            }
            Some(Priority(_frame)) => {
                tracing::trace!(?_frame, "recv PRIORITY");
                // TODO: handle
            }
            None => {
                tracing::trace!("codec closed");
                self.streams.recv_eof(false).expect("mutex poisoned");
                return Ok(ReceivedFrame::Done);
            }
        }
        Ok(ReceivedFrame::Continue)
    }
}

#[allow(
    clippy::large_enum_variant,
    reason = "Pass received SETTINGS by value instead of allocating before queueing the ACK"
)]
enum ReceivedFrame {
    Refused(StreamId),
    Settings(frame::Settings),
    Continue,
    Done,
}

impl<T, B> Connection<T, client::Peer, B>
where
    T: AsyncRead + AsyncWrite,
    B: Buf,
{
    pub(crate) fn streams(&self) -> &Streams<B, client::Peer> {
        &self.inner.streams
    }

    pub(crate) fn set_client_initial_window_size(
        &mut self,
        size: WindowSize,
    ) -> Result<(), UserError>
    where
        T: Unpin,
    {
        self.inner
            .streams
            .validate_initial_stream_window_size_update(size)?;
        self.set_initial_window_size(size)
    }

    pub(crate) fn set_initial_stream_window_size(
        &mut self,
        target: WindowSize,
        advertised: WindowSize,
    ) where
        T: Unpin,
    {
        self.inner
            .streams
            .set_initial_stream_window_size(target, advertised);
    }
}

impl<T, B> Connection<T, server::Peer, B>
where
    T: AsyncRead + AsyncWrite + Unpin,
    B: Buf,
{
    pub fn next_incoming(&mut self) -> Option<StreamRef<B>> {
        self.inner.streams.next_incoming()
    }

    // Graceful shutdown only makes sense for server peers.
    pub fn go_away_gracefully(&mut self) {
        if self.inner.go_away.is_going_away() {
            // No reason to start a new one.
            return;
        }

        // According to http://httpwg.org/specs/rfc7540.html#GOAWAY:
        //
        // > A server that is attempting to gracefully shut down a connection
        // > SHOULD send an initial GOAWAY frame with the last stream
        // > identifier set to 2^31-1 and a NO_ERROR code. This signals to the
        // > client that a shutdown is imminent and that initiating further
        // > requests is prohibited. After allowing time for any in-flight
        // > stream creation (at least one round-trip time), the server can
        // > send another GOAWAY frame with an updated last stream identifier.
        // > This ensures that a connection can be cleanly shut down without
        // > losing requests.
        self.inner.as_dyn().go_away(StreamId::MAX, Reason::NO_ERROR);

        // We take the advice of waiting 1 RTT literally, and wait
        // for a pong before proceeding.
        self.inner.ping_pong.ping_shutdown();
    }
}

impl<T, P, B> Drop for Connection<T, P, B>
where
    P: Peer,
    B: Buf,
{
    fn drop(&mut self) {
        // Ignore errors as this indicates that the mutex is poisoned.
        let _ = self.inner.streams.recv_eof(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_data_frame_budget_scales_with_connection_window() {
        assert_eq!(
            DataFrameBudget::Auto.resolve(None),
            DEFAULT_INITIAL_WINDOW_SIZE as usize / 2
        );
        assert_eq!(
            DataFrameBudget::Auto.resolve(Some(DEFAULT_INITIAL_WINDOW_SIZE)),
            DEFAULT_INITIAL_WINDOW_SIZE as usize / 2
        );
        assert_eq!(DataFrameBudget::Auto.resolve(Some(1024 * 1024)), 512 * 1024);
    }

    #[test]
    fn auto_data_frame_budget_has_minimum() {
        assert_eq!(
            DataFrameBudget::Auto.resolve(Some(1)),
            DEFAULT_DATA_FRAME_BUDGET
        );
        assert_eq!(
            DataFrameBudget::Auto.resolve(Some(MAX_WINDOW_SIZE)),
            MAX_WINDOW_SIZE as usize / 2
        );
    }

    #[test]
    fn configured_data_frame_budget_is_unchanged() {
        assert_eq!(
            DataFrameBudget::Configured(123).resolve(Some(MAX_WINDOW_SIZE)),
            123
        );
    }
}
