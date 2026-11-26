mod csts;
mod ffi;

use common::Result;
use models::{TtdPosition, TtdSeekResult};

pub use ffi::{Position, TtdTrace};

pub fn open_trace(path: &str) -> Result<TtdTrace> {
    TtdTrace::open(path)
}

pub fn position_to_model(p: Position) -> TtdPosition {
    TtdPosition {
        sequence: p.major,
        step: p.minor,
    }
}

pub fn seek(trace: &TtdTrace, sequence: u64, step: u64) -> Result<TtdSeekResult> {
    let requested = Position {
        major: sequence,
        minor: step,
    };
    let first = trace.first_position();
    let last = trace.last_position();

    trace.set_position(requested);
    let actual = trace.current_position();

    let status = if pos_key(requested) < pos_key(first) || pos_key(requested) > pos_key(last) {
        "out_of_range"
    } else if pos_key(actual) != pos_key(requested) {
        "clamped"
    } else {
        "ok"
    };

    Ok(TtdSeekResult {
        position: position_to_model(actual),
        status: status.to_string(),
    })
}

fn pos_key(p: Position) -> (u64, u64) {
    (p.major, p.minor)
}
