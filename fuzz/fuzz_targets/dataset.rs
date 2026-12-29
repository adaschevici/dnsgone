//! The dataset parser must reject bad input with an error, never a panic,
//! and whatever it accepts must be usable.
#![no_main]

use dnsgone_core::{Dataset, Date};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(dataset) = Dataset::from_toml(text) else {
        return;
    };
    // Exercise everything that reads an accepted dataset.
    let today = dataset.updated;
    for withdrawal in &dataset.withdrawals {
        let _ = withdrawal.phase(today);
        assert!(dataset.operator(&withdrawal.operator).is_some());
    }
    for operator in &dataset.operators {
        for address in &operator.addresses {
            assert!(dataset.operator_for_address(*address).is_some());
            let _ = dataset.operator_for_egress(*address);
        }
    }
    let _ = dataset.markers().count();
    let _ = today.days_until(Date::new(2027, 1, 9).unwrap_or(today));
});
