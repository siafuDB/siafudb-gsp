//! Allocation-free admission checks shared by relay transports.

use crate::config::Config;
use crate::relay::{MAX_FRAGMENT_ID, Reject};

/// A Pull frame is under 100 bytes; no reason to accept more than 1 KiB.
pub(crate) const MAX_PULL_BODY: usize = 1024;

pub(crate) const MALFORMED: Reject = Reject::new(400, "malformed frame");

/// Allocation-free walk over CBOR item heads, used to turn away bodies of
/// the wrong shape before paying for a full decode. It is a filter, not a
/// parser: everything it lets through is still decoded strictly by
/// `gsp-wire`, and it lets through every frame `gsp-wire` accepts.
struct Scan<'a> {
    body: &'a [u8],
    pos: usize,
}

impl<'a> Scan<'a> {
    /// Next item head: `(major type, argument)`.
    fn head(&mut self) -> Option<(u8, u64)> {
        let first = *self.body.get(self.pos)?;
        self.pos += 1;
        let width = match first & 0x1f {
            n @ 0..=23 => return Some((first >> 5, u64::from(n))),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => return None,
        };
        let raw = self.body.get(self.pos..self.pos.checked_add(width)?)?;
        self.pos += width;
        let arg = raw.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b));
        Some((first >> 5, arg))
    }
    fn expect(&mut self, major: u8, arg: u64) -> Option<()> {
        (self.head()? == (major, arg)).then_some(())
    }
    fn uint(&mut self) -> Option<u64> {
        match self.head()? {
            (0, v) => Some(v),
            _ => None,
        }
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let (2, len) = self.head()? else {
            return None;
        };
        let end = self.pos.checked_add(usize::try_from(len).ok()?)?;
        let out = self.body.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }
    fn fragment_id(&mut self) -> Option<&'a [u8]> {
        self.bytes()
            .filter(|id| !id.is_empty() && id.len() <= MAX_FRAGMENT_ID)
    }
}

/// Shape check of a `Push` body: `[3, bstr, [* [uint, uint, bstr, bstr,
/// bstr]]]` and nothing else, with the item count and item sizes inside the
/// limits. Returns the fragment id. Cost: a few head reads per item, no
/// allocation, whatever the body contains.
pub(crate) fn precheck_push<'a>(body: &'a [u8], cfg: &Config) -> Result<&'a [u8], Reject> {
    let mut s = Scan { body, pos: 0 };
    s.expect(4, 3).ok_or(MALFORMED)?;
    s.expect(0, 3)
        .ok_or(Reject::new(400, "expected a Push frame"))?;
    let id = s.fragment_id().ok_or(MALFORMED)?;
    let count = match s.head() {
        Some((4, n)) => n,
        _ => return Err(MALFORMED),
    };
    if count > cfg.max_push_items as u64 {
        return Err(Reject::new(413, "too many items in one push"));
    }
    for _ in 0..count {
        let start = s.pos;
        let item = (|| {
            s.expect(4, 5)?;
            s.uint()?;
            s.uint()?;
            s.bytes()?;
            s.bytes()?;
            s.bytes()
        })();
        item.ok_or(MALFORMED)?;
        if s.pos - start > cfg.max_item_bytes {
            return Err(Reject::new(413, "item too large"));
        }
    }
    if s.pos != body.len() {
        return Err(MALFORMED);
    }
    Ok(id)
}

/// Shape check of a `Pull` body: `[4, bstr, uint, uint]`.
pub(crate) fn precheck_pull(body: &[u8]) -> Result<(), Reject> {
    let mut s = Scan { body, pos: 0 };
    s.expect(4, 4).ok_or(MALFORMED)?;
    s.expect(0, 4)
        .ok_or(Reject::new(400, "expected a Pull frame"))?;
    s.fragment_id().ok_or(MALFORMED)?;
    s.uint().ok_or(MALFORMED)?;
    s.uint().ok_or(MALFORMED)?;
    if s.pos != body.len() {
        return Err(MALFORMED);
    }
    Ok(())
}
