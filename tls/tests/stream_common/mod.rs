//! Transports for the stream's tests: a pipe between two threads, and one within a thread
//! that would block.
#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io::{self, ErrorKind, Read, Write};
use std::rc::Rc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::Duration;

/// One end of a pipe between two threads. Dropping it is the end of the transport for the
/// other end. No call reads or writes more than `chunk` octets, and what is written goes
/// when it is flushed: an end that waits ten seconds for what was not is timed out.
pub struct Pipe {
    to: Sender<Vec<u8>>,
    from: Receiver<Vec<u8>>,
    read: VecDeque<u8>,
    unsent: Vec<u8>,
    chunk: usize,
}

/// The two ends of a pipe whose ends move `chunks` octets a call at most.
pub fn pipe(chunks: [usize; 2]) -> (Pipe, Pipe) {
    let (to_two, from_one) = channel();
    let (to_one, from_two) = channel();
    let end = |to, from, chunk| Pipe { to, from, read: VecDeque::new(), unsent: Vec::new(), chunk };
    (end(to_two, from_two, chunks[0]), end(to_one, from_one, chunks[1]))
}

impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.read.is_empty() {
            match self.from.recv_timeout(Duration::from_secs(10)) {
                Ok(octets) => self.read.extend(octets),
                Err(RecvTimeoutError::Disconnected) => return Ok(0),
                Err(RecvTimeoutError::Timeout) => return Err(ErrorKind::TimedOut.into()),
            }
        }
        let n = buf.len().min(self.chunk).min(self.read.len());
        for (to, from) in buf.iter_mut().zip(self.read.drain(..n)) {
            *to = from;
        }
        Ok(n)
    }
}

impl Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = buf.len().min(self.chunk);
        self.unsent.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.unsent.is_empty() {
            return Ok(());
        }
        self.to.send(core::mem::take(&mut self.unsent)).map_err(|_| ErrorKind::BrokenPipe.into())
    }
}

type Lane = Rc<RefCell<VecDeque<u8>>>;

/// One end of a transport within a thread that never waits: a read with nothing to read
/// would block, and so does every other call of each kind, whatever there is, and a write while
/// `capacity` octets are waiting to be read at the other end. It moves seven octets a
/// call at most.
pub struct WouldBlock {
    to: Lane,
    from: Lane,
    reads: Cell<u32>,
    writes: Cell<u32>,
    capacity: usize,
}

pub fn would_block() -> (WouldBlock, WouldBlock) {
    would_block_holding(usize::MAX)
}

/// The same, each direction holding `capacity` octets at most.
pub fn would_block_holding(capacity: usize) -> (WouldBlock, WouldBlock) {
    let (one, two) = (Lane::default(), Lane::default());
    let end = |to: &Lane, from: &Lane| WouldBlock {
        to: to.clone(),
        from: from.clone(),
        reads: Cell::new(0),
        writes: Cell::new(0),
        capacity,
    };
    (end(&one, &two), end(&two, &one))
}

/// Whether this call of its kind is one that would block: every other one.
fn blocks(calls: &Cell<u32>) -> bool {
    calls.set(calls.get() + 1);
    calls.get() % 2 == 1
}

impl Read for WouldBlock {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut from = self.from.borrow_mut();
        if blocks(&self.reads) || from.is_empty() {
            return Err(ErrorKind::WouldBlock.into());
        }
        let n = buf.len().min(7).min(from.len());
        for (to, from) in buf.iter_mut().zip(from.drain(..n)) {
            *to = from;
        }
        Ok(n)
    }
}

impl Write for WouldBlock {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let room = self.capacity.saturating_sub(self.to.borrow().len());
        if blocks(&self.writes) || room == 0 {
            return Err(ErrorKind::WouldBlock.into());
        }
        let n = buf.len().min(7).min(room);
        self.to.borrow_mut().extend(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A transport whose calls fail as the test says: each call takes the next of its kind's
/// errors, if there is one, in place of reaching `inner`.
pub struct Faulty<T> {
    pub inner: T,
    pub read_errors: VecDeque<ErrorKind>,
    pub write_errors: VecDeque<ErrorKind>,
    pub flush_errors: VecDeque<ErrorKind>,
    /// Every write takes nothing.
    pub writes_nothing: bool,
    /// Every write is a broken pipe once a read has returned octets.
    pub breaks_after_reading: bool,
    /// The calls made, of any kind.
    pub calls: usize,
    has_read: bool,
}

impl<T> Faulty<T> {
    pub fn new(inner: T) -> Self {
        Faulty {
            inner,
            read_errors: VecDeque::new(),
            write_errors: VecDeque::new(),
            flush_errors: VecDeque::new(),
            writes_nothing: false,
            breaks_after_reading: false,
            calls: 0,
            has_read: false,
        }
    }
}

impl<T: Read> Read for Faulty<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        if let Some(kind) = self.read_errors.pop_front() {
            return Err(kind.into());
        }
        let n = self.inner.read(buf)?;
        self.has_read |= n > 0;
        Ok(n)
    }
}

impl<T: Write> Write for Faulty<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.breaks_after_reading && self.has_read {
            return Err(ErrorKind::BrokenPipe.into());
        }
        if let Some(kind) = self.write_errors.pop_front() {
            return Err(kind.into());
        }
        if self.writes_nothing {
            return Ok(0);
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.calls += 1;
        match self.flush_errors.pop_front() {
            Some(kind) => Err(kind.into()),
            None => self.inner.flush(),
        }
    }
}
