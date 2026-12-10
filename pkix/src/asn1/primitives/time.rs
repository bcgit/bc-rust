use super::{ContentCodec, fixed_tag};
use crate::asn1::util::write_slice;
use crate::asn1::{Error, Rules, Tag, ValueError};

/// The number of days in `month` (1–12) of the Gregorian `year`, or 0 for any other month.
pub const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) => {
            29
        }
        2 => 28,
        _ => 0,
    }
}

fn check_fields(
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Result<(), ValueError> {
    let valid = year <= 9999
        && (1..=12).contains(&month)
        && day >= 1
        && day <= days_in_month(year, month)
        && hour <= 23
        && minute <= 59
        && second <= 59;
    if valid { Ok(()) } else { Err(ValueError::InvalidTime) }
}

struct Cursor<'x> {
    bytes: &'x [u8],
    at: usize,
}

impl<'x> Cursor<'x> {
    fn new(bytes: &'x [u8]) -> Self {
        Cursor { bytes, at: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn peek_digit(&self) -> bool {
        self.peek().is_some_and(|b| b.is_ascii_digit())
    }

    fn take(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.at += 1;
        Some(b)
    }

    fn digits(&mut self, n: usize) -> Result<u32, ValueError> {
        let mut value = 0u32;
        for _ in 0..n {
            let b = self.take().filter(u8::is_ascii_digit).ok_or(ValueError::InvalidTime)?;
            value = value * 10 + u32::from(b - b'0');
        }
        Ok(value)
    }

    fn two(&mut self) -> Result<u8, ValueError> {
        self.digits(2).map(|v| v as u8)
    }

    fn finish(&self) -> Result<(), ValueError> {
        if self.at == self.bytes.len() { Ok(()) } else { Err(ValueError::InvalidTime) }
    }
}

/// The capacity of [`Render`]'s buffer.
const RENDER_CAP: usize = 32;

// `Render::push` relies on every rendering fitting.
const _: () = assert!(
    <UtcTime as ContentCodec<'static>>::MAX_COPY_LEN <= RENDER_CAP
        && <GeneralizedTime as ContentCodec<'static>>::MAX_COPY_LEN <= RENDER_CAP
);

struct Render {
    buf: [u8; RENDER_CAP],
    len: usize,
}

impl Render {
    fn new() -> Self {
        Render { buf: [0; RENDER_CAP], len: 0 }
    }

    fn push(&mut self, b: u8) {
        if let Some(slot) = self.buf.get_mut(self.len) {
            *slot = b;
            self.len += 1;
        }
    }

    fn digits(&mut self, value: u32, n: u32) {
        for i in (0..n).rev() {
            self.push(b'0' + (value / 10u32.pow(i) % 10) as u8);
        }
    }

    fn bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    fn write_to(&self, out: &mut [u8]) -> Result<usize, Error> {
        write_slice(out, self.bytes())
    }
}

/// A UTCTime with four-digit years: two-digit years of 50 or more are 19YY, below 50 are
/// 20YY (RFC 5280 §4.1.2.5.1).
///
/// Decoding checks the month, the day against the month's length (using the four-digit year,
/// so `000229` is valid and `970229` is not), hour 0–23, minute 0–59 and second 0–59.
/// Only `YYMMDDHHMMSSZ` is accepted, under BER as well as DER.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct UtcTime {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
}

impl UtcTime {
    /// The four-digit year, 1950 through 2049.
    pub const fn year(&self) -> u16 {
        self.year
    }

    /// The month, 1–12.
    pub const fn month(&self) -> u8 {
        self.month
    }

    /// The day of the month.
    pub const fn day(&self) -> u8 {
        self.day
    }

    /// The hour, 0–23.
    pub const fn hour(&self) -> u8 {
        self.hour
    }

    /// The minute, 0–59.
    pub const fn minute(&self) -> u8 {
        self.minute
    }

    /// The second, 0–59.
    pub const fn second(&self) -> u8 {
        self.second
    }

    /// A UTCTime from calendar fields.
    ///
    /// # Errors
    ///
    /// [`ValueError::InvalidTime`] if `year` isn't 1950–2049 or a field is out of range.
    pub fn new(
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> Result<Self, ValueError> {
        if !(1950..=2049).contains(&year) {
            return Err(ValueError::InvalidTime);
        }
        check_fields(year, month, day, hour, minute, second)?;
        Ok(UtcTime { year, month, day, hour, minute, second })
    }

    /// Parses `YYMMDDHHMMSSZ`, the only form accepted under BER as well as DER.
    fn parse(content: &[u8]) -> Result<Self, ValueError> {
        let mut cur = Cursor::new(content);
        let yy = u16::from(cur.two()?);
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        let month = cur.two()?;
        let day = cur.two()?;
        let hour = cur.two()?;
        let minute = cur.two()?;
        let second = cur.two()?;
        if cur.take() != Some(b'Z') {
            return Err(ValueError::InvalidTime);
        }
        cur.finish()?;
        check_fields(year, month, day, hour, minute, second)?;
        Ok(UtcTime { year, month, day, hour, minute, second })
    }

    /// `YYMMDDHHMMSSZ`.
    fn render(&self) -> Render {
        let mut r = Render::new();
        r.digits(u32::from(self.year % 100), 2);
        for v in [self.month, self.day, self.hour, self.minute, self.second] {
            r.digits(u32::from(v), 2);
        }
        r.push(b'Z');
        r
    }
}

fixed_tag!(UtcTime, Tag::UTC_TIME);

impl<'a> ContentCodec<'a> for UtcTime {
    /// `YYMMDDHHMMSSZ`.
    const MAX_COPY_LEN: usize = 13;

    fn decode_content(content: &'a [u8], _: Rules) -> Result<Self, ValueError> {
        UtcTime::parse(content)
    }

    fn decode_from_copy(content: &[u8], _: Rules) -> Result<Self, ValueError> {
        UtcTime::parse(content)
    }

    fn content_len(&self) -> usize {
        self.render().len
    }

    fn encode_content(&self, out: &mut [u8]) -> Result<usize, Error> {
        self.render().write_to(out)
    }
}

/// A GeneralizedTime with calendar fields.
///
/// The day check uses the Gregorian leap-year rule for every year from 0000 to 9999. More
/// than nine fraction digits is invalid. Only `YYYYMMDDHHMMSS[.f]Z` is accepted, under BER
/// as well as DER.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct GeneralizedTime {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    nanos: u32,
}

impl GeneralizedTime {
    /// The four-digit year, 0 through 9999.
    pub const fn year(&self) -> u16 {
        self.year
    }

    /// The month, 1–12.
    pub const fn month(&self) -> u8 {
        self.month
    }

    /// The day of the month.
    pub const fn day(&self) -> u8 {
        self.day
    }

    /// The hour, 0–23.
    pub const fn hour(&self) -> u8 {
        self.hour
    }

    /// The minute, 0–59.
    pub const fn minute(&self) -> u8 {
        self.minute
    }

    /// The second, 0–59.
    pub const fn second(&self) -> u8 {
        self.second
    }

    /// The fraction of a second in nanoseconds, 0 through 999 999 999.
    pub const fn nanos(&self) -> u32 {
        self.nanos
    }

    /// A GeneralizedTime from calendar fields and nanoseconds.
    ///
    /// # Errors
    ///
    /// [`ValueError::InvalidTime`] if `year` exceeds 9999 or a field is out of range.
    pub fn new(
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        nanos: u32,
    ) -> Result<Self, ValueError> {
        check_fields(year, month, day, hour, minute, second)?;
        if nanos > 999_999_999 {
            return Err(ValueError::InvalidTime);
        }
        Ok(GeneralizedTime { year, month, day, hour, minute, second, nanos })
    }

    /// Parses `YYYYMMDDHHMMSS[.f]Z`, the only form accepted under BER as well as DER.
    fn parse(content: &[u8], rules: Rules) -> Result<Self, ValueError> {
        let mut cur = Cursor::new(content);
        let year = cur.digits(4)? as u16;
        let (month, day, hour, minute, second) =
            (cur.two()?, cur.two()?, cur.two()?, cur.two()?, cur.two()?);
        let mut nanos = 0u32;
        if cur.peek() == Some(b'.') {
            cur.take();
            let mut digits = 0u32;
            let mut last = b'0';
            while cur.peek_digit() {
                digits += 1;
                if digits > 9 {
                    return Err(ValueError::InvalidTime);
                }
                last = cur.take().unwrap_or(b'0');
                nanos += u32::from(last - b'0') * 10u32.pow(9 - digits);
            }
            if digits == 0 || (rules == Rules::Der && last == b'0') {
                return Err(ValueError::InvalidTime);
            }
        }
        if cur.take() != Some(b'Z') {
            return Err(ValueError::InvalidTime);
        }
        cur.finish()?;
        check_fields(year, month, day, hour, minute, second)?;
        Ok(GeneralizedTime { year, month, day, hour, minute, second, nanos })
    }

    /// `YYYYMMDDHHMMSS[.f]Z`, the fraction without trailing zeros (X.690 11.7.3).
    fn render(&self) -> Render {
        let mut r = Render::new();
        r.digits(u32::from(self.year), 4);
        for v in [self.month, self.day, self.hour, self.minute, self.second] {
            r.digits(u32::from(v), 2);
        }
        if self.nanos != 0 {
            r.push(b'.');
            let mut shown = 9;
            let mut n = self.nanos;
            while n.is_multiple_of(10) {
                n /= 10;
                shown -= 1;
            }
            r.digits(n, shown);
        }
        r.push(b'Z');
        r
    }
}

fixed_tag!(GeneralizedTime, Tag::GENERALIZED_TIME);

impl<'a> ContentCodec<'a> for GeneralizedTime {
    /// `YYYYMMDDHHMMSS.fffffffffZ`.
    const MAX_COPY_LEN: usize = 25;

    fn decode_content(content: &'a [u8], rules: Rules) -> Result<Self, ValueError> {
        GeneralizedTime::parse(content, rules)
    }

    fn decode_from_copy(content: &[u8], rules: Rules) -> Result<Self, ValueError> {
        GeneralizedTime::parse(content, rules)
    }

    fn content_len(&self) -> usize {
        self.render().len
    }

    fn encode_content(&self, out: &mut [u8]) -> Result<usize, Error> {
        self.render().write_to(out)
    }
}
