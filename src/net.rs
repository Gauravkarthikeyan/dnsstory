//! Talking to name servers. The resolver only sees the `Transport` trait, so tests can
//! swap the real network for a fake one.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

pub trait Transport {
    /// Sends one DNS message to `server` port 53 and returns the reply.
    fn exchange(&mut self, server: IpAddr, query: &[u8]) -> Result<Vec<u8>, String>;
}

pub struct Network {
    pub timeout: Duration,
}

impl Transport for Network {
    fn exchange(&mut self, server: IpAddr, query: &[u8]) -> Result<Vec<u8>, String> {
        let reply = self.udp(server, query)?;
        // TC bit: the answer didn't fit in UDP, ask again over TCP.
        if reply.len() > 2 && reply[2] & 0x02 != 0 {
            return self.tcp(server, query);
        }
        Ok(reply)
    }
}

impl Network {
    fn udp(&self, server: IpAddr, query: &[u8]) -> Result<Vec<u8>, String> {
        let local: SocketAddr = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse().unwrap();
        let sock = UdpSocket::bind(local).map_err(|e| e.to_string())?;
        sock.connect((server, 53)).map_err(|e| e.to_string())?;
        sock.send(query).map_err(|e| e.to_string())?;
        let deadline = Instant::now() + self.timeout;
        let mut buf = vec![0u8; 4096];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(format!("no reply within {} ms", self.timeout.as_millis()));
            }
            sock.set_read_timeout(Some(left)).map_err(|e| e.to_string())?;
            let n = match sock.recv(&mut buf) {
                Ok(n) => n,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
                Err(e) => return Err(e.to_string()),
            };
            // Ignore stray datagrams that don't carry our query ID.
            if n >= 2 && buf[..2] == query[..2] {
                buf.truncate(n);
                return Ok(buf);
            }
        }
    }

    fn tcp(&self, server: IpAddr, query: &[u8]) -> Result<Vec<u8>, String> {
        let mut s = TcpStream::connect_timeout(&(server, 53).into(), self.timeout).map_err(|e| format!("TCP: {e}"))?;
        s.set_read_timeout(Some(self.timeout)).map_err(|e| e.to_string())?;
        let mut framed = (query.len() as u16).to_be_bytes().to_vec();
        framed.extend(query);
        s.write_all(&framed).map_err(|e| format!("TCP: {e}"))?;
        let mut len = [0u8; 2];
        s.read_exact(&mut len).map_err(|e| format!("TCP: {e}"))?;
        let mut reply = vec![0u8; u16::from_be_bytes(len) as usize];
        s.read_exact(&mut reply).map_err(|e| format!("TCP: {e}"))?;
        Ok(reply)
    }
}
