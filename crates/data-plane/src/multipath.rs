//! Optional native Linux multipath for the TCP hop between edge and egress.
//! The kernel owns ordering, retransmission and TCP peer compatibility.
use socket2::{Domain, Protocol, Socket, Type};
use std::{io, net::SocketAddr};
use tokio::net::{TcpSocket, TcpStream};

pub(crate) fn socket(addr: SocketAddr, multipath: bool) -> io::Result<Socket> {
    let proto = if multipath {
        #[cfg(target_os = "linux")]
        {
            Protocol::MPTCP
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "egress_mptcp requires Linux",
            ));
        }
    } else {
        Protocol::TCP
    };
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(proto))?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

pub(crate) async fn dial(addr: SocketAddr, multipath: bool) -> io::Result<TcpStream> {
    if !multipath {
        return TcpStream::connect(addr).await;
    }
    let tcp = TcpSocket::from_std_stream(socket(addr, true)?.into());
    tcp.connect(addr).await
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn native_and_legacy_peers_preserve_stream() -> anyhow::Result<()> {
        let addr = "127.0.0.1:0".parse()?;
        if let Err(e) = socket(addr, true) {
            if matches!(e.raw_os_error(), Some(93 | 92 | 1 | 13)) {
                eprintln!("MPTCP unavailable on this kernel: {e}");
                return Ok(());
            }
            return Err(e.into());
        }
        for (server, client) in [(true, true), (true, false), (false, true)] {
            let l = crate::serve::bind_transport(addr, None, server)?;
            let (mut c, (mut s, _)) = tokio::try_join!(dial(l.local_addr()?, client), l.accept())?;
            crate::serve::configure_tcp_socket(&c)?;
            crate::serve::configure_tcp_socket(&s)?;
            c.write_all(b"edge").await?;
            c.shutdown().await?;
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await?;
            assert_eq!(buf, b"edge");
            s.write_all(b"ack").await?;
            s.shutdown().await?;
            buf.clear();
            c.read_to_end(&mut buf).await?;
            assert_eq!(buf, b"ack");
        }
        Ok(())
    }
}
