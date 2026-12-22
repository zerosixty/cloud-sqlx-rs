//! The stream that the dialer gives to a driver.

use std::{
    fmt,
    future::{Future, pending},
    io,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::watch,
};
use tokio_rustls::client::TlsStream;

/// An open connection to the instance. The driver of the database reads from it and writes to it, and
/// the TLS is inside.
///
/// A connection by a DNS name fails with [`io::ErrorKind::ConnectionAborted`] when the name points to
/// another instance, so the driver opens a new one to the right instance.
pub struct Connection {
    stream: TlsStream<TcpStream>,
    /// Only a connection by a DNS name has it.
    end: Option<End>,
}

/// The end of the connections to an instance that the DNS name has left.
struct End {
    is_over: watch::Receiver<bool>,
    /// Wakes up a connection that waits for the database.
    over: Pin<Box<dyn Future<Output = ()> + Send + Sync>>,
}

impl Connection {
    pub(crate) fn new(
        stream: TlsStream<TcpStream>,
        is_over: Option<watch::Receiver<bool>>,
    ) -> Self {
        let end = is_over.map(|is_over| {
            let mut changes = is_over.clone();
            End {
                is_over,
                over: Box::pin(async move {
                    // Without its dialer, the connection stays open.
                    if changes.wait_for(|is_over| *is_over).await.is_err() {
                        pending::<()>().await;
                    }
                }),
            }
        });
        Self { stream, end }
    }

    fn check(&self) -> io::Result<()> {
        match &self.end {
            Some(end) if *end.is_over.borrow() => Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "the DNS name points to another instance now",
            )),
            _ => Ok(()),
        }
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.check()?;
        if let Some(end) = &mut self.end
            && end.over.as_mut().poll(context).is_ready()
        {
            self.check()?;
        }
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

// A writer can be in another task than the reader, so it only looks and doesn't wait for the end.
impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check()?;
        Pin::new(&mut self.stream).poll_write(context, data)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.check()?;
        Pin::new(&mut self.stream).poll_write_vectored(context, data)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection").finish_non_exhaustive()
    }
}
