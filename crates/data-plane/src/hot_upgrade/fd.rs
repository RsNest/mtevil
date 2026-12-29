//! One byte on the private control stream carries the proxy listener followed
//! by the optional metrics listener. Never inherit accepted connections.
use anyhow::{ensure, Context, Result};
use rustix::{
    fs::{fcntl_getfl, OFlags},
    io::retry_on_intr,
    net::{
        ipproto, recvmsg, sendmsg, sockopt, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags,
        ReturnFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketType,
    },
};
use std::{
    io::{IoSlice, IoSliceMut},
    mem::MaybeUninit,
    net::SocketAddr,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};
use tokio::{
    io::Interest,
    net::{TcpListener, UnixStream},
};

const LISTENERS: u8 = b'L';

pub(super) async fn send(
    channel: &UnixStream,
    proxy: &TcpListener,
    metrics: Option<&TcpListener>,
) -> Result<()> {
    let mut fds = vec![proxy.as_fd()];
    fds.extend(metrics.map(AsFd::as_fd));
    send_rights(channel, LISTENERS, &fds).await
}

pub(super) async fn send_guard(channel: &UnixStream, guard: &UnixStream) -> Result<()> {
    send_rights(channel, b'G', &[guard.as_fd()]).await
}

async fn send_rights(channel: &UnixStream, tag: u8, fds: &[BorrowedFd<'_>]) -> Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    ensure!(
        control.push(SendAncillaryMessage::ScmRights(fds)),
        "listener control buffer too small"
    );
    let sent = channel
        .async_io(Interest::WRITABLE, || {
            retry_on_intr(|| {
                sendmsg(
                    channel,
                    &[IoSlice::new(&[tag])],
                    &mut control,
                    SendFlags::NOSIGNAL,
                )
            })
            .map_err(Into::into)
        })
        .await?;
    ensure!(sent == 1, "failed to send listeners");
    Ok(())
}

pub(super) async fn receive(
    channel: &UnixStream,
    proxy_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
) -> Result<(TcpListener, Option<TcpListener>)> {
    let mut fds = receive_rights(channel, LISTENERS, 1 + usize::from(metrics_addr.is_some()))
        .await?
        .into_iter();
    let proxy = listener(fds.next().context("missing proxy listener")?, proxy_addr)?;
    let metrics = match metrics_addr {
        Some(addr) => {
            let metrics = listener(fds.next().context("missing metrics listener")?, addr)?;
            ensure!(
                metrics.local_addr()? != proxy.local_addr()?,
                "duplicate listener"
            );
            Some(metrics)
        }
        None => None,
    };
    Ok((proxy, metrics))
}

pub(super) async fn receive_guard(channel: &UnixStream) -> Result<UnixStream> {
    let guard = receive_rights(channel, b'G', 1)
        .await?
        .pop()
        .context("missing guard")?;
    super::private_stream(guard.into())
}

async fn receive_rights(
    channel: &UnixStream,
    expected_tag: u8,
    count: usize,
) -> Result<Vec<OwnedFd>> {
    let mut tag = [0];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = channel
        .async_io(Interest::READABLE, || {
            retry_on_intr(|| {
                recvmsg(
                    channel,
                    &mut [IoSliceMut::new(&mut tag)],
                    &mut control,
                    RecvFlags::CMSG_CLOEXEC,
                )
            })
            .map_err(Into::into)
        })
        .await?;
    ensure!(
        msg.bytes == 1
            && tag == [expected_tag]
            && !msg
                .flags
                .intersects(ReturnFlags::CTRUNC | ReturnFlags::TRUNC),
        "invalid or truncated listener message"
    );
    // Both the ancillary buffer and its iterators close unconsumed FDs on error.
    let mut messages = control.drain();
    let Some(RecvAncillaryMessage::ScmRights(fds)) = messages.next() else {
        anyhow::bail!("missing listener descriptors")
    };
    ensure!(
        messages.next().is_none() && fds.len() == count,
        "unexpected listener count"
    );
    Ok(fds.collect())
}

fn listener(fd: OwnedFd, mut expected: SocketAddr) -> Result<TcpListener> {
    // File status flags are shared with the sender. Validate without mutating.
    ensure!(
        sockopt::socket_type(&fd)? == SocketType::STREAM
            && matches!(
                sockopt::socket_protocol(&fd)?,
                Some(ipproto::TCP | ipproto::MPTCP)
            )
            && sockopt::socket_acceptconn(&fd)?
            && fcntl_getfl(&fd)?.contains(OFlags::NONBLOCK),
        "expected a nonblocking TCP listener"
    );
    let socket = std::net::TcpListener::from(fd);
    let actual = socket.local_addr()?;
    if expected.port() == 0 {
        expected.set_port(actual.port());
    }
    ensure!(actual == expected, "listener address changed");
    Ok(TcpListener::from_std(socket)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::io::{fcntl_getfd, FdFlags};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    #[tokio::test]
    async fn repairs_guard_without_consuming_a_concurrent_retirement() -> Result<()> {
        let (mut parent, mut child) = UnixStream::pair()?;
        let (mut guard, worker) = UnixStream::pair()?;
        send_guard(&parent, &worker).await?;
        drop(worker);
        parent.write_u8(super::super::RETIRE).await?;
        let mut replacement = receive_guard(&child).await?;
        replacement.write_u8(42).await?;
        assert_eq!(guard.read_u8().await?, 42);
        assert_eq!(child.read_u8().await?, super::super::RETIRE);
        Ok(())
    }

    #[tokio::test]
    async fn transfers_listeners_with_backlog_and_preserves_next_control_byte() -> Result<()> {
        let addr = "127.0.0.1:0".parse::<SocketAddr>()?;
        let (mut parent, mut child) = UnixStream::pair()?;
        let proxy = TcpListener::bind(addr).await?;
        let metrics = TcpListener::bind(addr).await?;
        let queued = TcpStream::connect(proxy.local_addr()?).await?;
        let metrics_addr = metrics.local_addr()?;
        send(&parent, &proxy, Some(&metrics)).await?;
        parent.write_u8(42).await?;
        drop((proxy, metrics));
        let (new, stats) = receive(&child, addr, Some(metrics_addr)).await?;
        let stats = stats.context("missing metrics")?;
        assert_eq!(child.read_u8().await?, 42);
        assert_eq!(new.local_addr()?, queued.peer_addr()?);
        assert_eq!(stats.local_addr()?, metrics_addr);
        for socket in [&new, &stats] {
            assert!(fcntl_getfd(socket)?.contains(FdFlags::CLOEXEC));
        }
        let accepted =
            tokio::time::timeout(std::time::Duration::from_secs(2), new.accept()).await??;
        assert_eq!(accepted.1, queued.local_addr()?);
        Ok(())
    }

    #[tokio::test]
    async fn rejects_changed_bindings_and_missing_or_extra_descriptors() -> Result<()> {
        let (mut parent, child) = UnixStream::pair()?;
        let proxy = TcpListener::bind("127.0.0.1:0").await?;
        let metrics = TcpListener::bind("127.0.0.1:0").await?;
        let addr = proxy.local_addr()?;
        let stats = metrics.local_addr()?;
        send(&parent, &proxy, Some(&metrics)).await?;
        assert!(receive(&child, stats, Some(addr)).await.is_err());
        send(&parent, &proxy, Some(&metrics)).await?;
        assert!(receive(&child, addr, None).await.is_err());
        send(&parent, &proxy, None).await?;
        assert!(receive(&child, addr, Some(stats)).await.is_err());
        send(&parent, &proxy, Some(&proxy)).await?;
        assert!(receive(&child, addr, Some(addr)).await.is_err());
        parent.write_u8(LISTENERS).await?;
        assert!(receive(&child, addr, None).await.is_err());
        send(&parent, &proxy, None).await?;
        assert!(receive(&child, addr, None).await?.1.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn rejects_truncated_rights_even_with_valid_leading_listeners() -> Result<()> {
        let (parent, child) = UnixStream::pair()?;
        let proxy = TcpListener::bind("127.0.0.1:0").await?;
        let metrics = TcpListener::bind("127.0.0.1:0").await?;
        let mut fds = [metrics.as_fd(); 8];
        fds[0] = proxy.as_fd();
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
        sendmsg(
            &parent,
            &[IoSlice::new(&[LISTENERS])],
            &mut control,
            SendFlags::NOSIGNAL,
        )?;
        assert!(
            receive(&child, proxy.local_addr()?, Some(metrics.local_addr()?))
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn rejects_connected_or_blocking_sockets() -> Result<()> {
        let proxy = TcpListener::bind("127.0.0.1:0").await?;
        let client = TcpStream::connect(proxy.local_addr()?).await?;
        assert!(listener(client.as_fd().try_clone_to_owned()?, client.local_addr()?).is_err());
        let blocking = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = blocking.local_addr()?;
        assert!(listener(blocking.into(), addr).is_err());
        Ok(())
    }
}
