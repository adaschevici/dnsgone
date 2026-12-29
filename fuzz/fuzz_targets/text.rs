//! The small text parsers: dates and address blocks. Whatever parses must
//! print back to something that parses to the same value.
#![no_main]

use std::net::IpAddr;

use dnsgone_core::{Date, Prefix};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(date) = text.parse::<Date>() {
        let again: Date = date.to_string().parse().expect("a printed date parses");
        assert_eq!(date, again);
        let days = date.days_since_epoch();
        assert_eq!(Date::from_days_since_epoch(days).ok(), Some(date));
    }
    if let Ok(prefix) = text.parse::<Prefix>() {
        let again: Prefix = prefix.to_string().parse().expect("a printed block parses");
        assert_eq!(prefix, again);
        // Matching any address must not panic, whatever the block.
        for address in ["0.0.0.0", "255.255.255.255", "::", "::ffff:1.2.3.4"] {
            if let Ok(address) = address.parse::<IpAddr>() {
                let _ = prefix.contains(address);
            }
        }
    }
});
